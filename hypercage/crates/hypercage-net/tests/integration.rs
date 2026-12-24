use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use hypercage_net::errno::{EACCES, EAGAIN, ECONNREFUSED, ENETUNREACH, EPERM, EPIPE};
use hypercage_net::{
    Action, DenyHostGateway, Direction, FirewallPolicy, FirewallRule, HostForwardContext,
    HostForwardDecision, HostGatewayCall, HostNetGateway, IpCidr, LinkState, NatRule, Packet,
    PacketPayload, PortRange, Protocol, RecordingHostGateway, RouteEntry, RouteOutcome,
    ShutdownHow, SockDomain, SockType, StdHostNetGateway, VirtSocketRouter, VirtSwitch,
    INITIAL_NET_NS_ID,
};

const NS_A: u64 = 1001;
const NS_B: u64 = 1002;

#[test]
fn container_a_to_b_tcp_and_udp_over_bridge_touches_zero_host_sockets() {
    let sw = VirtSwitch::setup_podman_bridge_pair(NS_A, NS_B).unwrap();
    let mut router = VirtSocketRouter::new(sw, RecordingHostGateway::new());

    // --- TCP-like stream: Container B listens on 10.88.0.3:8080, Container A connects ---
    let srv_listen = router
        .socket(NS_B, SockDomain::Inet, SockType::Stream, 6)
        .unwrap();
    let srv_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 88, 0, 3)), 8080);
    router.bind(srv_listen, srv_addr).unwrap();
    router.listen(srv_listen, 16).unwrap();

    // Non-blocking accept before connect returns EAGAIN.
    assert_eq!(router.accept(srv_listen), Err(EAGAIN));

    let cli = router
        .socket(NS_A, SockDomain::Inet, SockType::Stream, 6)
        .unwrap();
    router.connect(cli, srv_addr).unwrap();

    let (srv_conn, peer_from_b) = router.accept(srv_listen).unwrap();
    assert_eq!(peer_from_b.ip(), IpAddr::V4(Ipv4Addr::new(10, 88, 0, 2)));
    assert_eq!(router.getsockname(cli).unwrap(), peer_from_b);
    assert_eq!(router.getpeername(cli).unwrap(), srv_addr);
    assert_eq!(router.getsockname(srv_conn).unwrap(), srv_addr);
    assert_eq!(router.getpeername(srv_conn).unwrap(), peer_from_b);

    // Bidirectional stream data transfer.
    assert_eq!(router.send(cli, b"GET /health HTTP/1.1\r\n").unwrap(), 22);
    assert_eq!(
        router.recv(srv_conn, 64).unwrap(),
        b"GET /health HTTP/1.1\r\n"
    );
    assert_eq!(router.send(srv_conn, b"HTTP/1.1 200 OK\r\n").unwrap(), 17);
    assert_eq!(router.recv(cli, 64).unwrap(), b"HTTP/1.1 200 OK\r\n");

    // Half-close write from client -> server sees EOF; client cannot send more.
    router.shutdown(cli, ShutdownHow::Write).unwrap();
    assert_eq!(router.send(cli, b"late"), Err(EPIPE));
    assert_eq!(router.recv(srv_conn, 64).unwrap(), Vec::<u8>::new());

    // --- UDP datagrams: Container B binds 10.88.0.3:5353, Container A sends & receives reply ---
    let udp_b = router
        .socket(NS_B, SockDomain::Inet, SockType::Dgram, 17)
        .unwrap();
    let udp_b_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 88, 0, 3)), 5353);
    router.bind(udp_b, udp_b_addr).unwrap();

    let udp_a = router
        .socket(NS_A, SockDomain::Inet, SockType::Dgram, 17)
        .unwrap();
    assert_eq!(
        router
            .sendto(udp_a, b"ping-udp", Some(udp_b_addr))
            .unwrap(),
        8
    );

    let (dgram_req, from_a) = router.recvfrom(udp_b, 128).unwrap();
    let from_a = from_a.expect("UDP sender address");
    assert_eq!(dgram_req, b"ping-udp");
    assert_eq!(from_a.ip(), IpAddr::V4(Ipv4Addr::new(10, 88, 0, 2)));

    assert_eq!(
        router.sendto(udp_b, b"pong-udp", Some(from_a)).unwrap(),
        8
    );
    let (dgram_rep, from_b) = router.recvfrom(udp_a, 128).unwrap();
    assert_eq!(dgram_rep, b"pong-udp");
    assert_eq!(from_b, Some(udp_b_addr));

    // Verify ZERO host kernel sockets were touched!
    assert_eq!(router.gateway().call_count(), 0);
    assert_eq!(router.audit().host_forwarded, 0);
    assert!(router.audit().virtual_delivered >= 5);
    assert_eq!(router.audit().dropped, 0);
    assert_eq!(router.audit().rejected, 0);

    router.close(cli).unwrap();
    router.close(srv_conn).unwrap();
    router.close(srv_listen).unwrap();
    router.close(udp_a).unwrap();
    router.close(udp_b).unwrap();
    assert_eq!(router.gateway().call_count(), 0);
}

#[test]
fn loopback_is_isolated_per_namespace_and_never_touches_host() {
    let sw = VirtSwitch::setup_podman_bridge_pair(NS_A, NS_B).unwrap();
    let mut router = VirtSocketRouter::new(sw, DenyHostGateway::new());

    // Bind 127.0.0.1:9000 in Container A only.
    let a_srv = router
        .socket(NS_A, SockDomain::Inet, SockType::Stream, 0)
        .unwrap();
    let lo_9000 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9000);
    router.bind(a_srv, lo_9000).unwrap();
    router.listen(a_srv, 4).unwrap();

    // Container B connecting to 127.0.0.1:9000 cannot reach Container A's loopback.
    let b_cli = router
        .socket(NS_B, SockDomain::Inet, SockType::Stream, 0)
        .unwrap();
    assert_eq!(router.connect(b_cli, lo_9000), Err(ECONNREFUSED));

    // Container A connecting to its own 127.0.0.1:9000 succeeds completely in userspace.
    let a_cli = router
        .socket(NS_A, SockDomain::Inet, SockType::Stream, 0)
        .unwrap();
    router.connect(a_cli, lo_9000).unwrap();
    let (a_acc, _) = router.accept(a_srv).unwrap();
    router.send(a_cli, b"loopback-ok").unwrap();
    assert_eq!(router.recv(a_acc, 32).unwrap(), b"loopback-ok");

    // IPv6 loopback (::1) also works per namespace with zero host gateway calls.
    let v6_srv = router
        .socket(NS_B, SockDomain::Inet6, SockType::Dgram, 0)
        .unwrap();
    let v6_lo = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 7777);
    router.bind(v6_srv, v6_lo).unwrap();
    let v6_cli = router
        .socket(NS_B, SockDomain::Inet6, SockType::Dgram, 0)
        .unwrap();
    router.sendto(v6_cli, b"v6-local", Some(v6_lo)).unwrap();
    let (data, src) = router.recvfrom(v6_srv, 32).unwrap();
    assert_eq!(data, b"v6-local");
    assert_eq!(src.unwrap().ip(), IpAddr::V6(Ipv6Addr::LOCALHOST));

    assert_eq!(router.gateway().attempted_calls(), 0);
}

#[test]
fn firewall_blocks_external_egress_allows_specific_cidr_port_and_tightens_monotonically() {
    let sw = VirtSwitch::setup_podman_bridge_pair(NS_A, NS_B).unwrap();
    let mut router = VirtSocketRouter::new(sw, RecordingHostGateway::new());

    let ext_blocked = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 80);
    let ext_https = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443);
    let ext_http_same_ip = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 80);
    let ext_dns = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53);

    // 1. Default isolated netns denies all external egress with EPERM and 0 gateway calls.
    let s_block = router
        .socket(NS_A, SockDomain::Inet, SockType::Stream, 6)
        .unwrap();
    assert_eq!(router.connect(s_block, ext_blocked), Err(EPERM));
    assert_eq!(router.gateway().call_count(), 0);
    assert_eq!(router.audit().dropped, 1);

    // 2. Explicit Reject rule returns custom errno (EACCES) and bumps rejected counter.
    router
        .switch_mut()
        .namespace_mut(NS_A)
        .unwrap()
        .policy
        .add_rule(
            FirewallRule::reject("reject-rfc5737", EACCES)
                .with_direction(Direction::Egress)
                .with_dst_cidr(IpCidr::v4(Ipv4Addr::new(198, 51, 100, 0), 24)),
        );
    let s_rej = router
        .socket(NS_A, SockDomain::Inet, SockType::Stream, 6)
        .unwrap();
    assert_eq!(
        router.connect(
            s_rej,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 5)), 8080)
        ),
        Err(EACCES)
    );
    assert_eq!(router.audit().rejected, 1);
    assert_eq!(router.gateway().call_count(), 0);

    // 3. Permit specific CIDR:port rules (1.1.1.1/32 TCP:443 and 8.8.8.8/32 UDP:53).
    {
        let policy = &mut router.switch_mut().namespace_mut(NS_A).unwrap().policy;
        policy.add_rule(
            FirewallRule::forward_host("allow-cf-https", "host-eth0")
                .with_direction(Direction::Egress)
                .with_protocol(Protocol::Tcp)
                .with_dst_cidr(IpCidr::v4(Ipv4Addr::new(1, 1, 1, 1), 32))
                .with_dst_ports(PortRange::single(443))
                .with_nat(NatRule::Masquerade),
        );
        policy.add_rule(
            FirewallRule::forward_host("allow-google-dns", "host-eth0")
                .with_direction(Direction::Egress)
                .with_protocol(Protocol::Udp)
                .with_dst_cidr(IpCidr::v4(Ipv4Addr::new(8, 8, 8, 8), 32))
                .with_dst_ports(PortRange::single(53))
                .with_nat(NatRule::Masquerade),
        );
    }

    // Wrong port (1.1.1.1:80) is still blocked with EPERM and never touches HostNetGateway.
    let s_wrong_port = router
        .socket(NS_A, SockDomain::Inet, SockType::Stream, 6)
        .unwrap();
    assert_eq!(router.connect(s_wrong_port, ext_http_same_ip), Err(EPERM));
    assert_eq!(router.gateway().call_count(), 0);

    // Permitted 1.1.1.1:443 hits HostNetGateway with exact Forward context + Masquerade NAT.
    let s_https = router
        .socket(NS_A, SockDomain::Inet, SockType::Stream, 6)
        .unwrap();
    router.connect(s_https, ext_https).unwrap();
    assert_eq!(router.gateway().call_count(), 1);
    assert_eq!(
        router.gateway().calls()[0],
        HostGatewayCall::ConnectStream {
            ctx: HostForwardContext {
                ns_id: NS_A,
                device_or_socket: "host-eth0".to_string(),
                nat: NatRule::Masquerade,
            },
            remote: ext_https,
        }
    );
    router.send(s_https, b"tls-client-hello").unwrap();
    assert_eq!(router.recv(s_https, 64).unwrap(), b"tls-client-hello");

    // Permitted 8.8.8.8:53 UDP hits HostNetGateway.
    let s_dns = router
        .socket(NS_A, SockDomain::Inet, SockType::Dgram, 17)
        .unwrap();
    router.sendto(s_dns, b"dns-q", Some(ext_dns)).unwrap();
    let (dns_rep, dns_src) = router.recvfrom(s_dns, 64).unwrap();
    assert_eq!(dns_rep, b"dns-q");
    assert_eq!(dns_src, Some(ext_dns));

    // 4. Monotonic tighten(): drop 8.8.8.8:53 while keeping 1.1.1.1:443.
    let mut only_https = FirewallPolicy::isolated_container();
    only_https.add_rule(
        FirewallRule::forward_host("keep-cf-https", "host-eth0")
            .with_direction(Direction::Egress)
            .with_protocol(Protocol::Tcp)
            .with_dst_cidr(IpCidr::v4(Ipv4Addr::new(1, 1, 1, 1), 32))
            .with_dst_ports(PortRange::single(443))
            .with_nat(NatRule::Masquerade),
    );
    router
        .switch_mut()
        .namespace_mut(NS_A)
        .unwrap()
        .policy
        .tighten(only_https);

    // DNS is now blocked even on the already-created UDP socket.
    let calls_before = router.gateway().call_count();
    assert_eq!(router.sendto(s_dns, b"dns-q2", Some(ext_dns)), Err(EPERM));
    assert_eq!(router.gateway().call_count(), calls_before);

    // Attempt to weaken policy via transparent_host tighten AND base rule edits: must fail!
    {
        let policy = &mut router.switch_mut().namespace_mut(NS_A).unwrap().policy;
        policy.tighten(FirewallPolicy::transparent_host());
        policy.insert_rule(0, FirewallRule::forward_host("attempt-bypass", "host-eth0"));
        policy.set_default_external_action(Action::ForwardHost);
    }
    assert_eq!(router.sendto(s_dns, b"dns-q3", Some(ext_dns)), Err(EPERM));
    assert_eq!(router.connect(s_wrong_port, ext_blocked), Err(EPERM));
    assert_eq!(router.gateway().call_count(), calls_before);

    // 5. Monotonic tighten_deny_all_host_egress(): revokes even the already-open HTTPS stream!
    router
        .switch_mut()
        .namespace_mut(NS_A)
        .unwrap()
        .policy
        .tighten_deny_all_host_egress();
    assert_eq!(router.send(s_https, b"after-drop"), Err(EPERM));
    assert_eq!(router.gateway().call_count(), calls_before);

    // Pure userspace virtual traffic to Container B STILL works with zero host gateway calls.
    let b_udp = router
        .socket(NS_B, SockDomain::Inet, SockType::Dgram, 17)
        .unwrap();
    let b_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 88, 0, 3)), 4444);
    router.bind(b_udp, b_addr).unwrap();
    router.sendto(s_dns, b"still-virtual", Some(b_addr)).unwrap();
    let (msg, _) = router.recvfrom(b_udp, 64).unwrap();
    assert_eq!(msg, b"still-virtual");
    assert_eq!(router.gateway().call_count(), calls_before);
}

#[test]
fn internal_bridge_blocks_host_forwarding_even_with_transparent_policy() {
    let mut sw = VirtSwitch::new();
    sw.create_bridge(
        INITIAL_NET_NS_ID,
        "podman-internal",
        Some(IpCidr::v4(Ipv4Addr::new(10, 99, 0, 1), 24)),
        true,
    )
    .unwrap();
    sw.create_namespace(NS_A, "internal-a", FirewallPolicy::transparent_host())
        .unwrap();
    sw.create_namespace(NS_B, "internal-b", FirewallPolicy::transparent_host())
        .unwrap();
    sw.attach_veth_to_bridge(
        "podman-internal",
        NS_A,
        "eth0",
        IpCidr::v4(Ipv4Addr::new(10, 99, 0, 2), 24),
        Some(IpAddr::V4(Ipv4Addr::new(10, 99, 0, 1))),
    )
    .unwrap();
    sw.attach_veth_to_bridge(
        "podman-internal",
        NS_B,
        "eth0",
        IpCidr::v4(Ipv4Addr::new(10, 99, 0, 3), 24),
        Some(IpAddr::V4(Ipv4Addr::new(10, 99, 0, 1))),
    )
    .unwrap();

    let mut router = VirtSocketRouter::new(sw, RecordingHostGateway::new());

    // External egress via an internal bridge returns ENETUNREACH and touches 0 host sockets.
    let sock = router
        .socket(NS_A, SockDomain::Inet, SockType::Stream, 6)
        .unwrap();
    assert_eq!(
        router.connect(
            sock,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443)
        ),
        Err(ENETUNREACH)
    );
    assert_eq!(router.gateway().call_count(), 0);

    // Virtual packet to sibling container on the same internal bridge succeeds.
    let pkt = Packet::udp(
        IpAddr::V4(Ipv4Addr::new(10, 99, 0, 2)),
        1234,
        IpAddr::V4(Ipv4Addr::new(10, 99, 0, 3)),
        5678,
        b"internal-ok".to_vec(),
    );
    assert!(matches!(
        router.switch_mut().route_packet(NS_A, pkt).unwrap(),
        RouteOutcome::DeliveredVirtual { dst_ns: NS_B, .. }
    ));
}

#[test]
fn synthesized_proc_net_and_sys_class_net_views_match_linux_format() {
    let sw = VirtSwitch::setup_podman_bridge_pair(NS_A, NS_B).unwrap();
    let mut router = VirtSocketRouter::new(sw, RecordingHostGateway::new());

    // Create a listening TCP socket and a connected virtual stream + UDP traffic so
    // /proc/net/{dev,tcp,udp} and /sys/class/net/eth0/statistics/* show live state.
    let srv = router
        .socket(NS_B, SockDomain::Inet, SockType::Stream, 6)
        .unwrap();
    let srv_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 88, 0, 3)), 8080);
    router.bind(srv, srv_addr).unwrap();
    router.listen(srv, 8).unwrap();

    let cli = router
        .socket(NS_A, SockDomain::Inet, SockType::Stream, 6)
        .unwrap();
    router.connect(cli, srv_addr).unwrap();
    let (acc, _) = router.accept(srv).unwrap();
    router.send(cli, b"0123456789").unwrap();
    assert_eq!(router.recv(acc, 32).unwrap(), b"0123456789");

    // 1. /proc/net/dev
    let proc_dev_a = router.read_proc_or_sys(NS_A, "/proc/net/dev").unwrap();
    assert!(proc_dev_a.starts_with("Inter-|   Receive"));
    assert!(proc_dev_a.contains("    lo:"));
    assert!(proc_dev_a.contains("  eth0:"));
    // Container A transmitted SYN metadata (60B) + payload (40+10=50B) = 110 bytes, 2 packets.
    let eth0_line = proc_dev_a
        .lines()
        .find(|l| l.trim_start().starts_with("eth0:"))
        .expect("eth0 row in /proc/net/dev");
    let cols: Vec<&str> = eth0_line
        .split_once(':')
        .unwrap()
        .1
        .split_whitespace()
        .collect();
    assert_eq!(cols.len(), 16);
    assert_eq!(cols[8], "110"); // tx_bytes
    assert_eq!(cols[9], "2"); // tx_packets

    let proc_dev_b = router.read_proc_or_sys(NS_B, "/proc/net/dev").unwrap();
    let eth0_b_line = proc_dev_b
        .lines()
        .find(|l| l.trim_start().starts_with("eth0:"))
        .expect("eth0 row in /proc/net/dev for B");
    let cols_b: Vec<&str> = eth0_b_line
        .split_once(':')
        .unwrap()
        .1
        .split_whitespace()
        .collect();
    assert_eq!(cols_b[0], "110"); // rx_bytes
    assert_eq!(cols_b[1], "2"); // rx_packets

    // 2. /proc/net/route
    let proc_route_a = router.read_proc_or_sys(NS_A, "/proc/net/route").unwrap();
    assert!(proc_route_a.starts_with("Iface\tDestination\tGateway\tFlags"));
    // Connected subnet 10.88.0.0/24 -> dst 0000580A, gw 00000000, flags 0001, mask 00FFFFFF
    assert!(proc_route_a.contains("eth0\t0000580A\t00000000\t0001\t0\t0\t0\t00FFFFFF"));
    // Default route via 10.88.0.1 -> dst 00000000, gw 0100580A, flags 0003, metric 100, mask 00000000
    assert!(proc_route_a.contains("eth0\t00000000\t0100580A\t0003\t0\t0\t100\t00000000"));

    // 3. /proc/net/tcp (Container B has LISTEN 0A and ESTABLISHED 01 on 10.88.0.3:8080 -> 0300580A:1F90)
    let proc_tcp_b = router.read_proc_or_sys(NS_B, "/proc/net/tcp").unwrap();
    assert!(proc_tcp_b.contains("0300580A:1F90 00000000:0000 0A"));
    assert!(proc_tcp_b.contains("0300580A:1F90"));
    assert!(proc_tcp_b.contains(" 01 "));

    // 4. /sys/class/net/eth0/{address,mtu,operstate,carrier,statistics/*}
    let expected_mac = router
        .switch()
        .namespace(NS_A)
        .unwrap()
        .iface_by_name("eth0")
        .unwrap()
        .mac
        .to_string();
    assert_eq!(
        router
            .read_proc_or_sys(NS_A, "/sys/class/net/eth0/address")
            .unwrap(),
        format!("{expected_mac}\n")
    );
    assert_eq!(
        router
            .read_proc_or_sys(NS_A, "/sys/class/net/eth0/mtu")
            .unwrap(),
        "1500\n"
    );
    assert_eq!(
        router
            .read_proc_or_sys(NS_A, "/sys/class/net/eth0/operstate")
            .unwrap(),
        "up\n"
    );
    assert_eq!(
        router
            .read_proc_or_sys(NS_A, "/sys/class/net/eth0/carrier")
            .unwrap(),
        "1\n"
    );
    assert_eq!(
        router
            .read_proc_or_sys(NS_A, "/sys/class/net/eth0/statistics/tx_bytes")
            .unwrap(),
        "110\n"
    );
    assert_eq!(
        router
            .read_proc_or_sys(NS_A, "/sys/class/net/eth0/statistics/tx_packets")
            .unwrap(),
        "2\n"
    );

    // Lowering eth0 updates operstate -> down and carrier -> 0.
    router
        .switch_mut()
        .namespace_mut(NS_A)
        .unwrap()
        .iface_by_name_mut("eth0")
        .unwrap()
        .set_down();
    assert_eq!(
        router
            .switch()
            .namespace(NS_A)
            .unwrap()
            .iface_by_name("eth0")
            .unwrap()
            .state,
        LinkState::Down
    );
    assert_eq!(
        router
            .read_proc_or_sys(NS_A, "/sys/class/net/eth0/operstate")
            .unwrap(),
        "down\n"
    );
    assert_eq!(
        router
            .read_proc_or_sys(NS_A, "/sys/class/net/eth0/carrier")
            .unwrap(),
        "0\n"
    );

    // Zero host kernel sockets touched throughout.
    assert_eq!(router.gateway().call_count(), 0);
}

#[test]
fn direct_veth_pair_routes_without_bridge() {
    let mut sw = VirtSwitch::new();
    sw.create_namespace(NS_A, "peer-a", FirewallPolicy::isolated_container())
        .unwrap();
    sw.create_namespace(NS_B, "peer-b", FirewallPolicy::isolated_container())
        .unwrap();

    let (idx_a, idx_b) = sw.create_veth_pair(NS_A, "veth0", NS_B, "veth0").unwrap();
    {
        let ns_a = sw.namespace_mut(NS_A).unwrap();
        let ifa = ns_a.iface_by_index_mut(idx_a).unwrap();
        ifa.add_ipv4(Ipv4Addr::new(172, 16, 0, 1), 30).unwrap();
        ifa.set_up();
        ns_a.add_route(RouteEntry::connected(
            IpCidr::v4(Ipv4Addr::new(172, 16, 0, 0), 30),
            idx_a,
            0,
        ))
        .unwrap();
    }
    {
        let ns_b = sw.namespace_mut(NS_B).unwrap();
        let ifb = ns_b.iface_by_index_mut(idx_b).unwrap();
        ifb.add_ipv4(Ipv4Addr::new(172, 16, 0, 2), 30).unwrap();
        ifb.set_up();
        ns_b.add_route(RouteEntry::connected(
            IpCidr::v4(Ipv4Addr::new(172, 16, 0, 0), 30),
            idx_b,
            0,
        ))
        .unwrap();
    }

    let pkt = Packet::tcp(
        IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1)),
        40000,
        IpAddr::V4(Ipv4Addr::new(172, 16, 0, 2)),
        80,
        0x02,
        b"syn".to_vec(),
    );
    assert_eq!(
        sw.route_packet(NS_A, pkt).unwrap(),
        RouteOutcome::DeliveredVirtual {
            dst_ns: NS_B,
            dst_ifindex: idx_b
        }
    );
    let delivered = sw.pop_rx_packet(NS_B).unwrap();
    assert_eq!(
        delivered.packet.payload,
        PacketPayload::Tcp {
            src_port: 40000,
            dst_port: 80,
            flags: 0x02,
            payload: b"syn".to_vec()
        }
    );
    assert_eq!(sw.audit().virtual_delivered, 1);
    assert_eq!(sw.audit().host_forwarded, 0);
}

#[test]
fn std_host_gateway_forwards_when_explicitly_invoked() {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
        return;
    };
    let addr = listener.local_addr().unwrap();

    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 16];
        let n = stream.read(&mut buf).unwrap();
        stream.write_all(&buf[..n]).unwrap();
    });

    let mut gw = StdHostNetGateway::new();
    let ctx = HostForwardContext {
        ns_id: INITIAL_NET_NS_ID,
        device_or_socket: hypercage_net::DEFAULT_HOST_DEVICE.to_string(),
        nat: NatRule::None,
    };
    let (handle, _local) = gw.connect_stream(&ctx, addr).unwrap();
    assert_eq!(gw.send_stream(handle, b"host-ok").unwrap(), 7);

    // Poll briefly for non-blocking loopback echo.
    let mut received = Vec::new();
    for _ in 0..200 {
        match gw.recv_stream(handle, 32) {
            Ok(chunk) if !chunk.is_empty() => {
                received.extend(chunk);
                if received.len() >= 7 {
                    break;
                }
            }
            Ok(_) => break,
            Err(e) if e == EAGAIN => std::thread::sleep(std::time::Duration::from_millis(2)),
            Err(e) => panic!("unexpected recv error {e}"),
        }
    }
    assert_eq!(received, b"host-ok");
    gw.shutdown(handle, ShutdownHow::Both).unwrap();
    gw.close(handle).unwrap();
    assert!(gw.call_count() >= 4);
    server.join().unwrap();

    // Ensure transparent host policy returns Forward for external destinations.
    let tp = FirewallPolicy::transparent_host();
    let d = tp.evaluate(&hypercage_net::PacketMeta {
        direction: Direction::Egress,
        protocol: Protocol::Tcp,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
        src_port: Some(50000),
        dst_port: Some(443),
        is_virtual_destination: false,
    });
    assert!(matches!(d, HostForwardDecision::Forward { .. }));
}

#[test]
fn tighten_deny_all_blocks_virtual_and_destroy_namespace_cleans_topology() {
    let mut sw = VirtSwitch::setup_podman_bridge_pair(NS_A, NS_B).unwrap();
    sw.namespace_mut(NS_A).unwrap().policy.tighten_deny_all();
    // Re-enabling via transparent_host fails monotonically.
    sw.namespace_mut(NS_A)
        .unwrap()
        .policy
        .tighten(FirewallPolicy::transparent_host());

    let pkt = Packet::udp(
        IpAddr::V4(Ipv4Addr::new(10, 88, 0, 2)),
        5000,
        IpAddr::V4(Ipv4Addr::new(10, 88, 0, 3)),
        5001,
        b"blocked".to_vec(),
    );
    assert_eq!(sw.route_packet(NS_A, pkt).unwrap(), RouteOutcome::Dropped);
    assert_eq!(sw.audit().dropped, 1);

    // Destroying NS_A removes its bridge port and peer host veth cleanly.
    sw.destroy_namespace(NS_A).unwrap();
    assert!(sw.namespace(NS_A).is_none());
    let bridge = sw.bridge("podman0").unwrap();
    assert_eq!(bridge.ports.len(), 1);
    assert_eq!(bridge.ports[0].peer_ns_id, NS_B);
}
