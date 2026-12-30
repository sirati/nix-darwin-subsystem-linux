use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv6Addr, SocketAddr},
};
use wc_net_core::{icmp::*, netlink::*, protocol::*, sandbox_policy::*, vswitch::*, *};
fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}
fn route(dst: &str, prefix: u8, index: u32, metric: u32) -> RouteEntry {
    RouteEntry {
        dst: ip(dst),
        prefix,
        index,
        metric,
        gateway: None,
    }
}
fn msg(op: u16, data: &[u8]) -> Message {
    decode(&frame(op, 5, 71, data)).unwrap().remove(0)
}
fn setup(mode: NetPolicyMode) -> Switch {
    let mut sw = Switch::new(mode);
    sw.refresh(NetSnapshot {
        interfaces: vec![
            NetIface::new(17, "en1".into(), IfaceKind::HostNic),
            NetIface::new(92, "utun4".into(), IfaceKind::HostNic),
        ],
        routes: vec![route("0.0.0.0", 0, 92, 100), route("0.0.0.0", 0, 17, 210)],
    })
    .unwrap();
    sw
}
fn apply(sw: &mut Switch, n: u64, op: u16, b: &[u8]) {
    assert_eq!(
        sw.mutate(n, &msg(op, b), &BTreeMap::from([(8, 1), (9, 2)])),
        Ok(None)
    )
}
fn link(name: &str) -> Link {
    Link {
        name: Some(name.into()),
        ..Default::default()
    }
}
fn bridge(sw: &mut Switch) {
    apply(
        sw,
        0,
        16,
        &encode_link(&Link {
            kind: Some(IfaceKind::Bridge),
            ..link("podman1")
        }),
    );
    apply(sw, 0, 20, &encode_address(1024, ip("10.89.0.1"), 24, 128))
}
fn topology() -> Switch {
    let mut sw = setup(NetPolicyMode::ContainedVirtual);
    bridge(&mut sw);
    for n in 1..=2 {
        sw.create(n).unwrap();
        let veth = Link {
            kind: Some(IfaceKind::Veth),
            master: Some(1024),
            peer: Some(Box::new(Link {
                ns_fd: Some(n as u32 + 7),
                ..link("eth0")
            })),
            ..link(&format!("veth{n}"))
        };
        apply(&mut sw, 0, 16, &encode_link(&veth));
        let idx = 1024 + 2 * n as u32;
        apply(
            &mut sw,
            n,
            20,
            &encode_address(idx, ip(&format!("10.89.0.{}", n + 1)), 24, 0x180),
        );
        apply(
            &mut sw,
            n,
            24,
            &encode_route(&RouteEntry {
                gateway: Some(ip("10.89.0.1")),
                ..route("0.0.0.0", 0, idx, 5)
            }),
        )
    }
    sw
}
#[test]
fn netavark_gateway_without_output_interface() {
    let mut sw = topology();
    let mut body = vec![2, 0, 0, 0, 254, 4, 0, 1, 0, 0, 0, 0];
    attr(&mut body, 1, &[0; 4]);
    attr(&mut body, 5, &[10, 89, 0, 1]);
    attr(&mut body, 6, &100u32.to_ne_bytes());
    for (ns, index) in [(1, 1026), (2, 1028)] {
        apply(&mut sw, ns, RTM_NEWROUTE, &body);
        let routes = &sw.snapshot(ns).unwrap().routes;
        assert!(routes.iter().any(|r| r.metric == 100 && r.index == index));
        apply(&mut sw, ns, RTM_DELROUTE, &body);
        assert!(
            sw.snapshot(ns)
                .unwrap()
                .routes
                .iter()
                .all(|r| r.metric != 100)
        );
    }
    sw.create(3).unwrap();
    assert_eq!(
        sw.mutate(3, &msg(RTM_NEWROUTE, &body), &BTreeMap::new()),
        Err(101)
    );
}
#[test]
fn stable_projection() {
    let mut sw = setup(NetPolicyMode::AndroidVirtual);
    let s = sw.snapshot(0).unwrap();
    assert_eq!(s.iface(3).unwrap().name, "eth0");
    assert_eq!(s.iface(2).unwrap().name, "en1");
    sw.refresh(NetSnapshot {
        interfaces: vec![NetIface::new(92, "utun4".into(), IfaceKind::HostNic)],
        routes: vec![],
    })
    .unwrap();
    assert_eq!(sw.snapshot(0).unwrap().iface(3).unwrap().host, Some(92))
}
#[test]
fn longest_prefix() {
    let s = NetSnapshot {
        interfaces: vec![],
        routes: vec![
            route("::", 0, 1, 1),
            route("2001:db8::", 32, 2, 100),
            route("2001:db8::", 32, 3, 80),
            route("10.0.0.0", 8, 5, 1),
            route("10.2.0.0", 16, 6, 9),
        ],
    };
    assert_eq!(s.route(ip("2001:db8::3")).unwrap().index, 3);
    assert_eq!(s.route(ip("10.2.3.4")).unwrap().index, 6)
}
#[test]
fn bridge_egress_requires_route_and_policy_for_dual_stack_clients() {
    let mut sw = topology();
    let default = encode_route(&RouteEntry {
        gateway: Some(ip("10.89.0.1")),
        ..route("0.0.0.0", 0, 1026, 5)
    });
    for dst in ["1.1.1.1", "8.8.8.8", "::ffff:1.1.1.1", "::ffff:8.8.8.8"] {
        assert_eq!(sw.bound_path(1, ip(dst), 1026), Ok(Path::Host(3)));
    }
    assert_eq!(sw.path(1, ip("::ffff:127.0.0.1")), Ok(Path::Local(1, 1)));
    apply(&mut sw, 1, RTM_DELROUTE, &default);
    assert_eq!(sw.path(1, ip("8.8.8.8")), Err(101));
    sw.set_internal(0, 1024, true).unwrap();
    apply(&mut sw, 1, RTM_NEWROUTE, &default);
    for dst in ["1.1.1.1", "8.8.8.8", "::ffff:1.1.1.1", "::ffff:8.8.8.8"] {
        assert_eq!(sw.bound_path(1, ip(dst), 1026), Err(101));
    }
}

#[test]
fn netavark_bridge_switch_and_internal() {
    let mut sw = topology();
    assert_eq!(sw.path(1, ip("1.1.1.1")), Ok(Path::Host(3)));
    sw.set_internal(0, 1024, true).unwrap();
    assert_eq!(sw.path(1, ip("1.1.1.1")), Err(101));
    assert_eq!(sw.path(1, ip("10.89.0.3")), Ok(Path::Local(2, 1028)));
    assert_eq!(sw.path(1, ip("10.89.0.1")), Ok(Path::Local(0, 1024)));
    let dns = "10.89.0.1:53".parse().unwrap();
    sw.bind((0, Transport::Udp, dns)).unwrap();
    assert!(sw.endpoint(0, Transport::Udp, dns).is_ok());
    assert_eq!(
        sw.snapshot(1).unwrap().iface(1026).unwrap().v4[0].flags,
        0x180
    )
}
#[test]
fn loopback_isolation_and_cleanup() {
    let mut sw = topology();
    let a = "127.0.0.1:123".parse().unwrap();
    for n in 1..=2 {
        sw.bind((n, Transport::Tcp, a)).unwrap();
        assert_eq!(sw.path(n, a.ip()), Ok(Path::Local(n, 1)))
    }
    sw.forward(
        PortForwardRule {
            host: a,
            target: "10.89.0.2:80".parse().unwrap(),
            netns_id: 1,
            transport: Transport::Tcp,
        },
        true,
    )
    .unwrap();
    sw.destroy(1).unwrap();
    assert!(sw.forwards.is_empty());
    assert!(sw.snapshot(0).unwrap().iface(1025).is_none());
    assert_eq!(sw.endpoints.len(), 1)
}
#[test]
fn bad_fd_is_atomic() {
    let mut sw = setup(NetPolicyMode::SystemView);
    let m = msg(
        16,
        &encode_link(&Link {
            kind: Some(IfaceKind::Veth),
            peer: Some(Box::new(Link {
                ns_fd: Some(7),
                ..link("eth0")
            })),
            ..link("ve0")
        }),
    );
    assert_eq!(sw.mutate(0, &m, &BTreeMap::new()), Err(9));
    assert!(sw.snapshot(0).unwrap().iface(1024).is_none())
}
#[test]
fn host_plans() {
    let mut sw = setup(NetPolicyMode::SystemView);
    let mut contained = setup(NetPolicyMode::ContainedVirtual);
    for m in [
        msg(
            19,
            &encode_link(&Link {
                index: 2,
                mtu: Some(9000),
                ..Default::default()
            }),
        ),
        msg(
            16,
            &encode_link(&Link {
                index: 2,
                change: 1,
                flags: 1,
                ..Default::default()
            }),
        ),
        msg(20, &encode_address(2, ip("192.0.2.4"), 24, 128)),
        msg(21, &encode_address(2, ip("2001:db8::1"), 64, 0)),
        msg(24, &encode_route(&route("::", 0, 2, 100))),
        msg(25, &encode_route(&route("0.0.0.0", 0, 2, 5))),
    ] {
        assert_eq!(contained.mutate(0, &m, &BTreeMap::new()), Err(1));
        let plan = sw.mutate(0, &m, &BTreeMap::new()).unwrap().unwrap();
        assert_eq!(DarwinHostNetOp::decode(&plan.encode()), Ok(plan));
        if let DarwinHostNetOp::AddRoute(r) = plan {
            assert_eq!(r.index, 17)
        }
    }
    assert_eq!(sw.snapshot(0).unwrap().iface(2).unwrap().mtu, 1500)
}
#[test]
fn dumps_and_ack() {
    let sw = topology();
    for op in [18, 22, 26, 34] {
        let m = decode(&frame(op, 0x301, 10, &[0; 4])).unwrap().remove(0);
        let b = query(sw.snapshot(0).unwrap(), &m).unwrap();
        assert_eq!(&b[b.len() - 20..], done(10));
        assert_eq!(ack(&m, 1).len(), 36);
        {
            let msgs = decode(&b).unwrap();
            assert_eq!(msgs.last().unwrap().body, Body::Done)
        }
    }
}
#[test]
fn malformed_lengths() {
    let b = frame(16, 1, 1, &encode_link(&link("foo")));
    for n in 1..b.len() {
        assert!(decode(&b[..n]).is_err())
    }
    for n in [0, 1, 2, 3, 255] {
        let mut c = b.clone();
        c[32] = n;
        assert!(decode(&c).is_err())
    }
}
#[test]
fn views() {
    let sw = topology();
    let s = sw.snapshot(1).unwrap();
    assert_eq!(s.read("/sys/class/net/eth0/ifindex").unwrap(), "1026\n");
    assert!(s.read("/proc/net/route").unwrap().contains("0100590A"));
    assert!(s.read("/proc/net/if_inet6").unwrap().contains(" lo"));
    assert!(s.read("/proc/net/dev").unwrap().contains("eth0:"));
    let mut req = [0; 40];
    req[..4].copy_from_slice(b"eth0");
    assert_eq!(&s.ioctl(0x8915, &req).unwrap()[20..24], &[10, 89, 0, 2])
}
#[test]
fn ping4() {
    let reply = echo_reply(&[8, 0, 0, 0, 0, 1, 0, 2, 3], None).unwrap();
    assert_eq!(checksum(&reply), 0);
    let mut p = vec![0; 24];
    p[0] = 0x46;
    p[9] = 1;
    p.extend(reply);
    let fixed = normalize_darwin(&p, 0xabcd, false).unwrap();
    assert_eq!(&fixed[4..6], &[0xab, 0xcd]);
    assert_eq!(checksum(&fixed), 0);
    assert_eq!(normalize_darwin(&p, 1, true).unwrap().len(), 33);
    assert!(normalize_darwin(&p[..25], 1, false).is_none())
}
#[test]
fn ping6() {
    let a = Ipv6Addr::LOCALHOST;
    let r = echo_reply(&[128, 0, 0, 0, 1, 2, 3, 4], Some((a, a))).unwrap();
    assert_eq!(r[0], 129);
    assert_eq!(
        checksum(&[&a.octets()[..], &a.octets(), &[0, 0, 0, 8, 0, 0, 0, 58], &r].concat()),
        0
    )
}
#[test]
fn profiles() {
    let v = virtual_iface();
    assert!(v.contains("(deny network*)"));
    assert!(!v.contains("(allow"));
    assert!(host_iface(true).contains("localhost:*"));
    let c = coordinator("/bin/worker").unwrap();
    assert!(!c.contains("AF_INET"));
    assert!(!c.contains("(allow process-fork)"));
    assert!(!c.contains("(allow process-exec"));
    assert!(!c.contains("(allow file-"));
    assert!(c.contains("(allow sysctl-read)"));
    assert!(c.contains("AF_UNIX"));
    assert!(c.contains("AF_ROUTE"));
    assert!(coordinator("/x\"").is_none())
}
#[test]
fn framing() {
    let a = "[fe80::1%7]:42".parse().unwrap();
    assert_eq!(parse_address(&address(a)), Ok(a));
    let f = Frame {
        op: OP_NET_UDP_SEND,
        ns: 5,
        id: 91,
        data: address(a).to_vec(),
        ..Default::default()
    };
    let b = f.encode().unwrap();
    assert_eq!(Frame::decode(&b), Ok(f));
    assert!(Frame::decode(&b[..47]).is_err())
}

#[test]
fn ioctl_plans() {
    let mut sw = setup(NetPolicyMode::SystemView);
    let mut req = [0; 40];
    req[..3].copy_from_slice(b"en1");
    req[16..20].copy_from_slice(&9000u32.to_ne_bytes());
    assert!(matches!(
        sw.set_ioctl(0, 0x8922, &req),
        Ok(Some(DarwinHostNetOp::SetMtu(_, 9000)))
    ));
    assert_eq!(
        setup(NetPolicyMode::ContainedVirtual).set_ioctl(0, 0x8922, &req),
        Err(1)
    );
    let mut sw = topology();
    req[..4].copy_from_slice(b"eth0");
    req[16..18].copy_from_slice(&2u16.to_ne_bytes());
    req[20..24].copy_from_slice(&[255, 255, 255, 128]);
    sw.set_ioctl(1, 0x891c, &req).unwrap();
    assert_eq!(
        sw.snapshot(1).unwrap().iface(1026).unwrap().v4[0].prefix,
        25
    );
    req[20..24].copy_from_slice(&[255, 0, 255, 0]);
    assert_eq!(sw.set_ioctl(1, 0x891c, &req), Err(22))
}

#[test]
fn bound_device_is_namespace_local() {
    let sw = topology();
    let ip = ip("192.0.2.1");
    assert_eq!(sw.bound_path(0, ip, 2), Ok(Path::Host(2)));
    assert_eq!(sw.bound_path(1, ip, 2), Err(19));
    assert_eq!(sw.bound_path(1, ip, 1), Err(101));
    assert_eq!(sw.udp_worker(1, 1026), Ok((0, 1024)));
}

#[test]
fn system_view_multi_nic_dumps_survive_bridge_teardown() {
    let mut sw = setup(NetPolicyMode::SystemView);
    bridge(&mut sw);
    let links = |sw: &Switch| {
        let m = decode(&frame(RTM_GETLINK, 0x301, 22, &[0; 4]))
            .unwrap()
            .remove(0);
        decode(&query(sw.snapshot(0).unwrap(), &m).unwrap())
            .unwrap()
            .into_iter()
            .filter_map(|m| match m.body {
                Body::Link(l) => l.name,
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(links(&sw).len(), 4);
    apply(
        &mut sw,
        0,
        RTM_DELLINK,
        &encode_link(&Link {
            index: 1024,
            ..Default::default()
        }),
    );
    assert_eq!(links(&sw), ["lo", "en1", "utun4"]);
    assert_eq!(
        sw.snapshot(0).unwrap().read("/sys/class/net").unwrap(),
        "lo\0en1\0utun4\0"
    );
    let routes = sw.snapshot(0).unwrap().read("/proc/net/route").unwrap();
    assert!(routes.contains("utun4") && routes.contains("en1"));
}

#[test]
fn out_of_range_prefix_and_extreme_errno_do_not_panic() {
    let mut iface = NetIface::new(2, "eth0".into(), IfaceKind::HostNic);
    iface.v4.push(Ipv4AddrEntry {
        addr: "10.0.0.2".parse().unwrap(),
        prefix: 64,
        flags: 128,
    });
    let snap = NetSnapshot {
        interfaces: vec![iface],
        routes: vec![RouteEntry {
            dst: ip("10.0.0.0"),
            prefix: 99,
            gateway: None,
            index: 2,
            metric: 1,
        }],
    };
    let table = snap.read("/proc/net/route").unwrap();
    assert!(table.contains("FFFFFFFF"));
    let mut req = [0; 40];
    req[..4].copy_from_slice(b"eth0");
    assert_eq!(&snap.ioctl(0x891b, &req).unwrap()[20..24], &[255; 4]);

    let m = decode(&frame(RTM_GETLINK, 1, 7, &[0; 4])).unwrap().remove(0);
    let reply = ack(&m, i32::MIN);
    assert_eq!(reply.len(), 36);

    // Non-zero ICMP code on echo reply must be rejected.
    let mut bad_icmp = vec![0u8; 28];
    bad_icmp[0] = 0x45;
    bad_icmp[9] = 1;
    bad_icmp[20] = 0; // echo reply type
    bad_icmp[21] = 1; // invalid non-zero code
    assert!(normalize_darwin(&bad_icmp, 1, false).is_none());
}

#[test]
fn renaming_private_namespace_bridge_to_external_policy_name_preserves_isolation() {
    let mut sw = setup(NetPolicyMode::ContainedVirtual);
    sw.set_bridge_policy("podman0".into(), false);
    sw.create(1).unwrap();
    // Create a private bridge inside ns 1 (implicitly internal because bn != 0).
    apply(
        &mut sw,
        1,
        RTM_NEWLINK,
        &encode_link(&Link {
            name: Some("privbr".into()),
            kind: Some(IfaceKind::Bridge),
            ..Default::default()
        }),
    );
    apply(&mut sw, 1, RTM_NEWADDR, &encode_address(1024, ip("10.77.0.1"), 24, 128));
    apply(
        &mut sw,
        1,
        RTM_NEWLINK,
        &encode_link(&Link {
            name: Some("v0".into()),
            kind: Some(IfaceKind::Veth),
            master: Some(1024),
            peer: Some(Box::new(link("v1"))),
            ..Default::default()
        }),
    );
    apply(&mut sw, 1, RTM_NEWADDR, &encode_address(1026, ip("10.77.0.2"), 24, 128));
    apply(
        &mut sw,
        1,
        RTM_NEWROUTE,
        &encode_route(&RouteEntry {
            gateway: Some(ip("10.77.0.1")),
            ..route("0.0.0.0", 0, 1026, 5)
        }),
    );
    assert_eq!(sw.path(1, ip("1.1.1.1")), Err(101));

    // Attempt to bypass isolation by renaming the private bridge to "podman0".
    apply(
        &mut sw,
        1,
        RTM_SETLINK,
        &encode_link(&Link {
            index: 1024,
            name: Some("podman0".into()),
            ..Default::default()
        }),
    );
    assert_eq!(sw.path(1, ip("1.1.1.1")), Err(101));
}

#[test]
fn replacing_address_prefix_removes_stale_connected_route() {
    let mut sw = topology();
    assert!(
        sw.snapshot(1)
            .unwrap()
            .routes
            .iter()
            .any(|r| r.dst == ip("10.89.0.0") && r.prefix == 24 && r.gateway.is_none())
    );
    // Replace 10.89.0.2/24 with 10.89.0.2/25 without NLM_F_EXCL.
    let msg = decode(&frame(
        RTM_NEWADDR,
        5,
        1,
        &encode_address(1026, ip("10.89.0.2"), 25, 128),
    ))
    .unwrap()
    .remove(0);
    sw.mutate(1, &msg, &BTreeMap::new()).unwrap();
    let routes = &sw.snapshot(1).unwrap().routes;
    assert!(
        !routes
            .iter()
            .any(|r| r.dst == ip("10.89.0.0") && r.prefix == 24 && r.gateway.is_none()),
        "stale /24 connected route must be removed when prefix changes to /25"
    );
    assert!(
        routes
            .iter()
            .any(|r| r.dst == ip("10.89.0.0") && r.prefix == 25 && r.gateway.is_none())
    );
}

#[test]
fn refresh_capacity_error_is_atomic() {
    let mut sw = Switch::new(NetPolicyMode::ContainedVirtual);
    let too_many: Vec<_> = (10..1040u32)
        .map(|idx| NetIface::new(idx, format!("eth{idx}"), IfaceKind::HostNic))
        .collect();
    assert_eq!(
        sw.refresh(NetSnapshot {
            interfaces: too_many,
            routes: vec![],
        }),
        Err(28)
    );
    // Subsequent valid refresh must still assign index 2 (not leaked past 1024).
    sw.refresh(NetSnapshot {
        interfaces: vec![NetIface::new(42, "en0".into(), IfaceKind::HostNic)],
        routes: vec![],
    })
    .unwrap();
    assert_eq!(sw.snapshot(0).unwrap().iface(2).unwrap().host, Some(42));
}

#[test]
fn unspecified_and_mapped_loopback_stay_local_to_namespace() {
    let mut sw = topology();
    sw.set_bridge_policy("podman1".into(), false);
    // External internet still egresses through the host NIC.
    assert_eq!(sw.path(1, ip("1.1.1.1")), Ok(Path::Host(3)));
    // Unspecified and loopback addresses (including IPv4-mapped IPv6) must
    // stay on the private namespace's own loopback (never Path::Host).
    for dst in [
        "0.0.0.0",
        "::",
        "::ffff:0.0.0.0",
        "127.0.0.1",
        "127.0.0.2",
        "::1",
        "::ffff:127.0.0.1",
        "::ffff:127.42.0.9",
    ] {
        assert_eq!(
            sw.path(1, ip(dst)),
            Ok(Path::Local(1, 1)),
            "ns=1 path({dst}) must stay local"
        );
        // Even with SO_BINDTODEVICE on eth0 (index 1026), unspecified/loopback
        // must never escape to Path::Host.
        let bound = sw.bound_path(1, ip(dst), 1026);
        assert!(
            matches!(bound, Ok(Path::Local(1, 1)) | Err(101)),
            "ns=1 bound_path({dst}, eth0) returned {bound:?}"
        );
        // Host namespace (ns=0) resolves unspecified/loopback to its own loopback.
        assert_eq!(sw.path(0, ip(dst)), Ok(Path::Local(0, 1)));
    }
    // Container-internal 127.0.0.1 listener matches unspecified and mapped connects.
    let lo_ep = "127.0.0.1:8080".parse().unwrap();
    sw.bind((1, Transport::Tcp, lo_ep)).unwrap();
    for dst in [
        "0.0.0.0:8080",
        "[::ffff:0.0.0.0]:8080",
        "[::ffff:127.0.0.1]:8080",
        "127.0.0.1:8080",
    ] {
        assert_eq!(
            sw.endpoint(1, Transport::Tcp, dst.parse().unwrap()),
            Ok((1, Transport::Tcp, lo_ep))
        );
    }
}

#[test]
fn ipv4_mapped_ipv6_bind_collides_and_connects_cleanly() {
    let mut sw = Switch::new(NetPolicyMode::ContainedVirtual);
    sw.create(1).unwrap();
    let veth = encode_link(&Link {
        name: Some("veth0".into()),
        kind: Some(IfaceKind::Veth),
        peer: Some(Box::new(Link {
            name: Some("eth0".into()),
            ns_fd: Some(7),
            ..Default::default()
        })),
        ..Default::default()
    });
    let fds = BTreeMap::from([(7, 1)]);
    sw.mutate(0, &decode(&frame(RTM_NEWLINK, 0, 1, &veth)).unwrap()[0], &fds)
        .unwrap();
    let addr_msg = encode_address(1025, ip("10.10.0.2"), 24, 0);
    sw.mutate(1, &decode(&frame(RTM_NEWADDR, 0, 2, &addr_msg)).unwrap()[0], &fds)
        .unwrap();

    // Binding 10.10.0.2:8080 then [::ffff:10.10.0.2]:8080 must collide with EADDRINUSE (98).
    let v4_8080: SocketAddr = "10.10.0.2:8080".parse().unwrap();
    let mapped_8080: SocketAddr = "[::ffff:10.10.0.2]:8080".parse().unwrap();
    sw.bind((1, Transport::Tcp, v4_8080)).unwrap();
    assert_eq!(sw.bind((1, Transport::Tcp, mapped_8080)), Err(98));

    // Binding [::ffff:10.10.0.2]:8081 canonicalizes to 10.10.0.2:8081 and is reachable
    // from both IPv4 and IPv4-mapped IPv6 connect/accept lookups.
    let v4_8081: SocketAddr = "10.10.0.2:8081".parse().unwrap();
    let mapped_8081: SocketAddr = "[::ffff:10.10.0.2]:8081".parse().unwrap();
    sw.bind((1, Transport::Tcp, mapped_8081)).unwrap();
    assert_eq!(sw.bind((1, Transport::Tcp, v4_8081)), Err(98));
    assert_eq!(
        sw.endpoint(1, Transport::Tcp, v4_8081),
        Ok((1, Transport::Tcp, v4_8081))
    );
    assert_eq!(
        sw.endpoint(1, Transport::Tcp, mapped_8081),
        Ok((1, Transport::Tcp, v4_8081))
    );
}

#[test]
fn rtm_dellink_prunes_endpoints_and_forwards_for_removed_interface() {
    let mut sw = Switch::new(NetPolicyMode::ContainedVirtual);
    sw.create(1).unwrap();
    let veth = encode_link(&Link {
        name: Some("veth0".into()),
        kind: Some(IfaceKind::Veth),
        peer: Some(Box::new(Link {
            name: Some("eth0".into()),
            ns_fd: Some(7),
            ..Default::default()
        })),
        ..Default::default()
    });
    let fds = BTreeMap::from([(7, 1)]);
    sw.mutate(0, &decode(&frame(RTM_NEWLINK, 0, 1, &veth)).unwrap()[0], &fds)
        .unwrap();
    let addr_msg = encode_address(1025, ip("10.20.0.2"), 24, 0);
    sw.mutate(1, &decode(&frame(RTM_NEWADDR, 0, 2, &addr_msg)).unwrap()[0], &fds)
        .unwrap();

    let veth_tcp: SocketAddr = "10.20.0.2:8080".parse().unwrap();
    let veth_udp: SocketAddr = "10.20.0.2:9090".parse().unwrap();
    let lo_tcp: SocketAddr = "127.0.0.1:8080".parse().unwrap();
    let any_tcp: SocketAddr = "0.0.0.0:7070".parse().unwrap();
    sw.bind((1, Transport::Tcp, veth_tcp)).unwrap();
    sw.bind((1, Transport::Udp, veth_udp)).unwrap();
    sw.bind((1, Transport::Tcp, lo_tcp)).unwrap();
    sw.bind((1, Transport::Tcp, any_tcp)).unwrap();

    let fwd = PortForwardRule {
        host: "127.0.0.1:18080".parse().unwrap(),
        netns_id: 1,
        target: veth_tcp,
        transport: Transport::Tcp,
    };
    sw.forward(fwd, true).unwrap();

    // Delete eth0 (and its host peer veth0) via RTM_DELLINK.
    let del = encode_link(&Link {
        index: 1025,
        ..Default::default()
    });
    sw.mutate(1, &decode(&frame(RTM_DELLINK, 0, 3, &del)).unwrap()[0], &fds)
        .unwrap();

    // Endpoints & forwards bound exclusively to the deleted interface IP are pruned,
    // while loopback and 0.0.0.0 endpoints stay intact.
    assert!(!sw.endpoints.contains(&(1, Transport::Tcp, veth_tcp)));
    assert!(!sw.endpoints.contains(&(1, Transport::Udp, veth_udp)));
    assert!(sw.endpoints.contains(&(1, Transport::Tcp, lo_tcp)));
    assert!(sw.endpoints.contains(&(1, Transport::Tcp, any_tcp)));
    assert!(sw.forwards.is_empty());
}

#[test]
fn isolated_namespace_blocks_host_nic_and_link_local_while_preserving_bridge_gateway() {
    let mut en1 = NetIface::new(17, "en1".into(), IfaceKind::HostNic);
    en1.v4.push(Ipv4AddrEntry {
        addr: "192.168.1.50".parse().unwrap(),
        prefix: 24,
        flags: 128,
    });
    let mut utun4 = NetIface::new(92, "utun4".into(), IfaceKind::HostNic);
    utun4.v4.push(Ipv4AddrEntry {
        addr: "100.64.0.10".parse().unwrap(),
        prefix: 32,
        flags: 128,
    });
    utun4.v6.push(Ipv6AddrEntry {
        addr: "fd7a:115c:a1e0::1".parse().unwrap(),
        prefix: 128,
        flags: 128,
    });

    let mut sw = Switch::new(NetPolicyMode::ContainedVirtual);
    sw.refresh(NetSnapshot {
        interfaces: vec![en1, utun4],
        routes: vec![
            route("0.0.0.0", 0, 92, 100),
            route("::", 0, 92, 100),
            route("192.168.1.0", 24, 17, 50),
        ],
    })
    .unwrap();
    bridge(&mut sw);
    apply(&mut sw, 0, 20, &encode_address(1024, ip("fd00:89::1"), 64, 128));
    sw.create(1).unwrap();
    sw.create(2).unwrap();
    for n in 1..=2u64 {
        let veth = Link {
            kind: Some(IfaceKind::Veth),
            master: Some(1024),
            peer: Some(Box::new(Link {
                ns_fd: Some(n as u32 + 7),
                ..link("eth0")
            })),
            ..link(&format!("veth{n}"))
        };
        apply(&mut sw, 0, 16, &encode_link(&veth));
        let idx = 1024 + 2 * n as u32;
        apply(
            &mut sw,
            n,
            20,
            &encode_address(idx, ip(&format!("10.89.0.{}", n + 1)), 24, 0x180),
        );
        apply(
            &mut sw,
            n,
            20,
            &encode_address(idx, ip(&format!("fd00:89::{}", n + 1)), 64, 0x180),
        );
        apply(
            &mut sw,
            n,
            24,
            &encode_route(&RouteEntry {
                gateway: Some(ip("10.89.0.1")),
                ..route("0.0.0.0", 0, idx, 5)
            }),
        );
        apply(
            &mut sw,
            n,
            24,
            &encode_route(&RouteEntry {
                gateway: Some(ip("fd00:89::1")),
                ..route("::", 0, idx, 5)
            }),
        );
    }

    // Isolated ns=1 must be blocked from host NIC IPs (en1, utun4) and link-local addresses.
    for blocked in [
        "192.168.1.50",
        "::ffff:192.168.1.50",
        "100.64.0.10",
        "fd7a:115c:a1e0::1",
        "169.254.169.254",
        "169.254.0.1",
        "::ffff:169.254.169.254",
        "fe80::1",
        "ff02::1",
    ] {
        assert_eq!(
            sw.path(1, ip(blocked)),
            Err(101),
            "isolated ns=1 must not route to {blocked}"
        );
        assert_eq!(
            sw.bound_path(1, ip(blocked), 1026),
            Err(101),
            "isolated ns=1 bound_path must not route to {blocked}"
        );
    }

    // Podman bridge gateway (b.host == None), bridge peers, and upstream LAN/public DNS still work.
    assert_eq!(sw.path(1, ip("10.89.0.1")), Ok(Path::Local(0, 1024)));
    assert_eq!(sw.path(1, ip("10.89.0.3")), Ok(Path::Local(2, 1028)));
    assert_eq!(sw.path(1, ip("192.168.1.1")), Ok(Path::Host(2)));
    assert_eq!(sw.path(1, ip("1.1.1.1")), Ok(Path::Host(3)));
    assert_eq!(sw.path(1, ip("100.100.100.100")), Ok(Path::Host(3)));

    // Root ns=0 continues to reach its own host NIC IPs and link-local addresses normally.
    assert_eq!(sw.path(0, ip("192.168.1.50")), Ok(Path::Local(0, 2)));
    assert_eq!(sw.path(0, ip("100.64.0.10")), Ok(Path::Local(0, 3)));
    assert_eq!(sw.path(0, ip("169.254.169.254")), Ok(Path::Host(3)));
    assert_eq!(sw.path(0, ip("fe80::1")), Ok(Path::Host(3)));

    // Explicit opt-in switch allows host NIC IPs while keeping link-local blocked.
    sw.set_allow_isolated_host_nic_egress(true);
    assert_eq!(sw.path(1, ip("192.168.1.50")), Ok(Path::Host(2)));
    assert_eq!(sw.path(1, ip("169.254.169.254")), Err(101));
    assert_eq!(sw.path(1, ip("fe80::1")), Err(101));
}
