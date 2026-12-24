//! Pure-Rust userspace L2/L3 packet router and `veth` / `VirtBridge` switch.
//!
//! Routes IPv4/IPv6 TCP, UDP, and ICMP packets between virtual network
//! namespaces in userspace memory with zero host kernel syscalls, enforcing
//! `FirewallPolicy` on egress and ingress and maintaining exact audit counters.

use std::collections::{BTreeMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr};

use crate::errno::{EEXIST, EINVAL, ENETDOWN, ENETUNREACH, ENODEV, ENOENT, EPERM};
use crate::firewall::{Direction, FirewallPolicy, HostForwardDecision, PacketMeta, Protocol};
use crate::iface::{
    BridgePort, IfaceKind, IpCidr, LinkState, MacAddr, NetNsId, RouteEntry, VirtBridge, VirtIface,
    VirtNetNs, INITIAL_NET_NS_ID,
};

/// Exact packet/connection audit counters recorded by `VirtSwitch`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct AuditCounters {
    pub virtual_delivered: u64,
    pub host_forwarded: u64,
    pub dropped: u64,
    pub rejected: u64,
}

/// Payload carried by a userspace `Packet`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PacketPayload {
    Tcp {
        src_port: u16,
        dst_port: u16,
        flags: u8,
        payload: Vec<u8>,
    },
    Udp {
        src_port: u16,
        dst_port: u16,
        payload: Vec<u8>,
    },
    IcmpEchoRequest {
        id: u16,
        seq: u16,
        data: Vec<u8>,
    },
    IcmpEchoReply {
        id: u16,
        seq: u16,
        data: Vec<u8>,
    },
    Raw {
        protocol: Protocol,
        payload: Vec<u8>,
    },
}

impl PacketPayload {
    pub const fn protocol(&self) -> Protocol {
        match self {
            Self::Tcp { .. } => Protocol::Tcp,
            Self::Udp { .. } => Protocol::Udp,
            Self::IcmpEchoRequest { .. } | Self::IcmpEchoReply { .. } => Protocol::Icmp,
            Self::Raw { protocol, .. } => *protocol,
        }
    }

    pub const fn src_port(&self) -> Option<u16> {
        match self {
            Self::Tcp { src_port, .. } | Self::Udp { src_port, .. } => Some(*src_port),
            _ => None,
        }
    }

    pub const fn dst_port(&self) -> Option<u16> {
        match self {
            Self::Tcp { dst_port, .. } | Self::Udp { dst_port, .. } => Some(*dst_port),
            _ => None,
        }
    }

    /// Estimated on-the-wire L3+L4 byte length for interface RX/TX accounting.
    pub fn wire_len(&self) -> usize {
        match self {
            Self::Tcp { payload, .. } => 40 + payload.len(),
            Self::Udp { payload, .. } => 28 + payload.len(),
            Self::IcmpEchoRequest { data, .. } | Self::IcmpEchoReply { data, .. } => {
                28 + data.len()
            }
            Self::Raw { payload, .. } => 20 + payload.len(),
        }
    }
}

/// L3/L4 packet routed through `VirtSwitch`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub payload: PacketPayload,
}

impl Packet {
    pub fn udp(
        src_ip: IpAddr,
        src_port: u16,
        dst_ip: IpAddr,
        dst_port: u16,
        payload: Vec<u8>,
    ) -> Self {
        Self {
            src_ip,
            dst_ip,
            payload: PacketPayload::Udp {
                src_port,
                dst_port,
                payload,
            },
        }
    }

    pub fn tcp(
        src_ip: IpAddr,
        src_port: u16,
        dst_ip: IpAddr,
        dst_port: u16,
        flags: u8,
        payload: Vec<u8>,
    ) -> Self {
        Self {
            src_ip,
            dst_ip,
            payload: PacketPayload::Tcp {
                src_port,
                dst_port,
                flags,
                payload,
            },
        }
    }

    pub fn icmp_echo_request(src_ip: IpAddr, dst_ip: IpAddr, id: u16, seq: u16, data: Vec<u8>) -> Self {
        Self {
            src_ip,
            dst_ip,
            payload: PacketPayload::IcmpEchoRequest { id, seq, data },
        }
    }
}

/// Packet delivered into a destination `VirtNetNs` RX queue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveredPacket {
    pub src_ns: NetNsId,
    pub dst_ns: NetNsId,
    pub dst_ifindex: u32,
    pub packet: Packet,
}

/// Resolved virtual destination inside `VirtSwitch`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VirtualRouteTarget {
    pub src_ifindex: u32,
    pub dst_ns: NetNsId,
    pub dst_ifindex: u32,
    pub via_bridge: Option<String>,
    pub is_loopback: bool,
}

/// Result of routing a packet through `VirtSwitch`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteOutcome {
    DeliveredVirtual {
        dst_ns: NetNsId,
        dst_ifindex: u32,
    },
    ForwardToHost {
        decision: HostForwardDecision,
        packet: Packet,
    },
    Dropped,
    Rejected {
        errno: i32,
    },
}

/// Userspace virtual switch managing `VirtNetNs` namespaces, `veth` pairs, and `VirtBridge`s.
#[derive(Debug, Clone)]
pub struct VirtSwitch {
    namespaces: BTreeMap<NetNsId, VirtNetNs>,
    bridges: BTreeMap<String, VirtBridge>,
    rx_queues: BTreeMap<NetNsId, VecDeque<DeliveredPacket>>,
    audit: AuditCounters,
    next_veth_seq: u32,
}

impl Default for VirtSwitch {
    fn default() -> Self {
        Self::new()
    }
}

impl VirtSwitch {
    /// Create a switch pre-populated with the initial transparent host namespace
    /// (`INITIAL_NET_NS_ID = 0xF000_0006`, matching `wc-hl-container::ns`).
    pub fn new() -> Self {
        let mut namespaces = BTreeMap::new();
        namespaces.insert(
            INITIAL_NET_NS_ID,
            VirtNetNs::transparent(INITIAL_NET_NS_ID, "host"),
        );
        let mut rx_queues = BTreeMap::new();
        rx_queues.insert(INITIAL_NET_NS_ID, VecDeque::new());
        Self {
            namespaces,
            bridges: BTreeMap::new(),
            rx_queues,
            audit: AuditCounters::default(),
            next_veth_seq: 0,
        }
    }

    /// Create an empty switch without pre-creating the initial namespace.
    pub fn empty() -> Self {
        Self {
            namespaces: BTreeMap::new(),
            bridges: BTreeMap::new(),
            rx_queues: BTreeMap::new(),
            audit: AuditCounters::default(),
            next_veth_seq: 0,
        }
    }

    pub const fn audit(&self) -> AuditCounters {
        self.audit
    }

    pub fn audit_mut(&mut self) -> &mut AuditCounters {
        &mut self.audit
    }

    pub fn create_namespace(
        &mut self,
        id: NetNsId,
        name: impl Into<String>,
        policy: FirewallPolicy,
    ) -> Result<&mut VirtNetNs, i32> {
        if self.namespaces.contains_key(&id) {
            return Err(EEXIST);
        }
        self.namespaces.insert(id, VirtNetNs::new(id, name, policy));
        self.rx_queues.insert(id, VecDeque::new());
        Ok(self.namespaces.get_mut(&id).expect("just inserted"))
    }

    pub fn destroy_namespace(&mut self, id: NetNsId) -> Result<(), i32> {
        if id == INITIAL_NET_NS_ID {
            return Err(EPERM);
        }
        let ns = self.namespaces.remove(&id).ok_or(ENOENT)?;
        self.rx_queues.remove(&id);

        // Detach peer veth interfaces in other namespaces and prune bridge ports.
        for iface in &ns.interfaces {
            if let Some((peer_ns, peer_idx)) = iface.peer {
                if let Some(other) = self.namespaces.get_mut(&peer_ns) {
                    other.remove_interface(peer_idx);
                }
            }
        }
        for bridge in self.bridges.values_mut() {
            bridge.ports.retain(|p| p.peer_ns_id != id && p.host_ns_id != id);
            bridge.fdb.retain(|_, (target_ns, _)| *target_ns != id);
        }
        self.bridges.retain(|_, b| b.ns_id != id);
        Ok(())
    }

    pub fn namespace(&self, id: NetNsId) -> Option<&VirtNetNs> {
        self.namespaces.get(&id)
    }

    pub fn namespace_mut(&mut self, id: NetNsId) -> Option<&mut VirtNetNs> {
        self.namespaces.get_mut(&id)
    }

    pub fn bridge(&self, name: &str) -> Option<&VirtBridge> {
        self.bridges.get(name)
    }

    /// Create a `VirtBridge` inside `host_ns_id` (e.g. `"podman0"` at `10.88.0.1/24`).
    pub fn create_bridge(
        &mut self,
        host_ns_id: NetNsId,
        bridge_name: impl Into<String>,
        gateway_cidr: Option<IpCidr>,
        internal: bool,
    ) -> Result<u32, i32> {
        let bridge_name = bridge_name.into();
        if self.bridges.contains_key(&bridge_name) {
            return Err(EEXIST);
        }
        let ns = self.namespaces.get_mut(&host_ns_id).ok_or(ENOENT)?;
        let iface = ns.add_interface(bridge_name.clone(), IfaceKind::Bridge)?;
        let ifindex = iface.index;
        let mac = iface.mac;
        iface.set_up();
        if let Some(cidr) = gateway_cidr {
            iface.add_cidr(cidr)?;
            ns.add_route(RouteEntry::connected(cidr, ifindex, 0))?;
        }
        self.bridges.insert(
            bridge_name.clone(),
            VirtBridge::new(bridge_name, host_ns_id, ifindex, mac, gateway_cidr, internal),
        );
        Ok(ifindex)
    }

    /// Create a linked `veth` pair directly connecting `ns_a` and `ns_b`.
    pub fn create_veth_pair(
        &mut self,
        ns_a: NetNsId,
        name_a: impl Into<String>,
        ns_b: NetNsId,
        name_b: impl Into<String>,
    ) -> Result<(u32, u32), i32> {
        if !self.namespaces.contains_key(&ns_a) || !self.namespaces.contains_key(&ns_b) {
            return Err(ENOENT);
        }
        let name_a = name_a.into();
        let name_b = name_b.into();
        if ns_a == ns_b && name_a == name_b {
            return Err(EEXIST);
        }

        let idx_a = {
            let ns = self.namespaces.get_mut(&ns_a).ok_or(ENOENT)?;
            ns.add_interface(name_a, IfaceKind::Veth)?.index
        };
        let idx_b = match self
            .namespaces
            .get_mut(&ns_b)
            .ok_or(ENOENT)?
            .add_interface(name_b, IfaceKind::Veth)
        {
            Ok(iface) => iface.index,
            Err(e) => {
                if let Some(ns) = self.namespaces.get_mut(&ns_a) {
                    ns.remove_interface(idx_a);
                }
                return Err(e);
            }
        };

        if let Some(iface_a) = self
            .namespaces
            .get_mut(&ns_a)
            .and_then(|n| n.iface_by_index_mut(idx_a))
        {
            iface_a.peer = Some((ns_b, idx_b));
        }
        if let Some(iface_b) = self
            .namespaces
            .get_mut(&ns_b)
            .and_then(|n| n.iface_by_index_mut(idx_b))
        {
            iface_b.peer = Some((ns_a, idx_a));
        }
        Ok((idx_a, idx_b))
    }

    /// Attach a container namespace to an existing `VirtBridge` using a `veth` pair,
    /// bringing both sides UP and installing connected + optional default routes.
    ///
    /// Returns `(host_veth_ifindex, container_ifindex)`.
    pub fn attach_veth_to_bridge(
        &mut self,
        bridge_name: &str,
        container_ns_id: NetNsId,
        container_ifname: impl Into<String>,
        container_cidr: IpCidr,
        default_gateway: Option<IpAddr>,
    ) -> Result<(u32, u32), i32> {
        let host_ns_id = self.bridges.get(bridge_name).ok_or(ENODEV)?.ns_id;
        let veth_host_name = format!("veth{}", self.next_veth_seq);
        self.next_veth_seq = self.next_veth_seq.saturating_add(1);

        let (host_idx, container_idx) = self.create_veth_pair(
            host_ns_id,
            veth_host_name,
            container_ns_id,
            container_ifname,
        )?;

        if let Some(host_veth) = self
            .namespaces
            .get_mut(&host_ns_id)
            .and_then(|n| n.iface_by_index_mut(host_idx))
        {
            host_veth.master_bridge = Some(bridge_name.to_string());
            host_veth.set_up();
        }

        let peer_mac = {
            let cns = self.namespaces.get_mut(&container_ns_id).ok_or(ENOENT)?;
            let cif = cns.iface_by_index_mut(container_idx).ok_or(ENODEV)?;
            cif.add_cidr(container_cidr)?;
            cif.set_up();
            let mac = cif.mac;

            cns.add_route(RouteEntry::connected(container_cidr, container_idx, 0))?;
            if let Some(gw) = default_gateway {
                let route = match gw {
                    IpAddr::V4(v4) => RouteEntry::default_v4(v4, container_idx, 100),
                    IpAddr::V6(v6) => RouteEntry::default_v6(v6, container_idx, 100),
                };
                cns.add_route(route)?;
            }
            mac
        };

        if let Some(bridge) = self.bridges.get_mut(bridge_name) {
            bridge.ports.push(BridgePort {
                host_ns_id,
                host_ifindex: host_idx,
                peer_ns_id: container_ns_id,
                peer_ifindex: container_idx,
                peer_mac,
            });
            bridge.learn_mac(peer_mac, (container_ns_id, container_idx));
        }

        Ok((host_idx, container_idx))
    }

    /// Resolve whether `dst_ip` from `src_ns` reaches a virtual interface inside
    /// `VirtSwitch` (loopback, direct `veth` peer, or `VirtBridge` peer).
    pub fn resolve_virtual_target(
        &self,
        src_ns: NetNsId,
        dst_ip: IpAddr,
    ) -> Option<VirtualRouteTarget> {
        let ns = self.namespaces.get(&src_ns)?;

        // 1. Local interface or loopback inside `src_ns` (never leaks across namespaces).
        if let Some(local_iface) = ns.iface_owning_ip(dst_ip) {
            return Some(VirtualRouteTarget {
                src_ifindex: local_iface.index,
                dst_ns: src_ns,
                dst_ifindex: local_iface.index,
                via_bridge: None,
                is_loopback: dst_ip.is_loopback() || local_iface.kind == IfaceKind::Loopback,
            });
        }
        if dst_ip.is_loopback() {
            return None;
        }

        // 2. Consult routing table in `src_ns` to find the egress interface.
        let route = ns.lookup_route(dst_ip)?;
        let egress_iface: &VirtIface = ns.iface_by_index(route.ifindex)?;
        if !egress_iface.is_up() {
            return None;
        }

        // 2a. If egress interface is a bridge itself (e.g. host namespace -> container on bridge).
        if egress_iface.kind == IfaceKind::Bridge {
            if let Some(bridge) = self.bridges.get(&egress_iface.name) {
                if bridge.state == LinkState::Up {
                    for port in &bridge.ports {
                        if let Some(peer_ns) = self.namespaces.get(&port.peer_ns_id) {
                            if let Some(dst_iface) = peer_ns.iface_by_index(port.peer_ifindex) {
                                if dst_iface.is_up() && dst_iface.owns_ip(dst_ip) {
                                    return Some(VirtualRouteTarget {
                                        src_ifindex: egress_iface.index,
                                        dst_ns: port.peer_ns_id,
                                        dst_ifindex: dst_iface.index,
                                        via_bridge: Some(bridge.name.clone()),
                                        is_loopback: false,
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }

        // 2b. If egress interface is a `veth`, inspect its peer (and any bridge it is attached to).
        if let Some((peer_ns_id, peer_ifindex)) = egress_iface.peer {
            let peer_ns = self.namespaces.get(&peer_ns_id)?;
            let peer_iface = peer_ns.iface_by_index(peer_ifindex)?;
            if !peer_iface.is_up() {
                return None;
            }

            // Direct veth peer owns `dst_ip`.
            if peer_iface.owns_ip(dst_ip) {
                return Some(VirtualRouteTarget {
                    src_ifindex: egress_iface.index,
                    dst_ns: peer_ns_id,
                    dst_ifindex: peer_ifindex,
                    via_bridge: None,
                    is_loopback: false,
                });
            }

            // Peer veth is enslaved to a `VirtBridge`.
            if let Some(bridge_name) = &peer_iface.master_bridge {
                let bridge = self.bridges.get(bridge_name)?;
                if bridge.state != LinkState::Up {
                    return None;
                }

                // Target might be the bridge's own gateway IP in `bridge.ns_id`.
                if let Some(bridge_ns) = self.namespaces.get(&bridge.ns_id) {
                    if let Some(bridge_iface) = bridge_ns.iface_by_index(bridge.ifindex) {
                        if bridge_iface.is_up() && bridge_iface.owns_ip(dst_ip) {
                            return Some(VirtualRouteTarget {
                                src_ifindex: egress_iface.index,
                                dst_ns: bridge.ns_id,
                                dst_ifindex: bridge.ifindex,
                                via_bridge: Some(bridge.name.clone()),
                                is_loopback: false,
                            });
                        }
                    }
                }

                // Target might be another container attached to the same `VirtBridge`.
                for port in &bridge.ports {
                    if port.peer_ns_id == src_ns && port.peer_ifindex == egress_iface.index {
                        continue;
                    }
                    let Some(host_port_iface) = self
                        .namespaces
                        .get(&port.host_ns_id)
                        .and_then(|n| n.iface_by_index(port.host_ifindex))
                    else {
                        continue;
                    };
                    if !host_port_iface.is_up() {
                        continue;
                    }
                    if let Some(target_ns) = self.namespaces.get(&port.peer_ns_id) {
                        if let Some(target_iface) = target_ns.iface_by_index(port.peer_ifindex) {
                            if target_iface.is_up() && target_iface.owns_ip(dst_ip) {
                                return Some(VirtualRouteTarget {
                                    src_ifindex: egress_iface.index,
                                    dst_ns: port.peer_ns_id,
                                    dst_ifindex: target_iface.index,
                                    via_bridge: Some(bridge.name.clone()),
                                    is_loopback: false,
                                });
                            }
                        }
                    }
                }
            }
        }

        None
    }

    /// True if `src_ns`'s route to `dst_ip` exits through a bridge marked `internal = true`.
    pub fn is_egress_via_internal_bridge(&self, src_ns: NetNsId, dst_ip: IpAddr) -> bool {
        let Some(ns) = self.namespaces.get(&src_ns) else {
            return false;
        };
        let Some(route) = ns.lookup_route(dst_ip) else {
            return false;
        };
        let Some(iface) = ns.iface_by_index(route.ifindex) else {
            return false;
        };
        if iface.kind == IfaceKind::Bridge {
            return self
                .bridges
                .get(&iface.name)
                .is_some_and(|b| b.internal);
        }
        if let Some((peer_ns_id, peer_ifindex)) = iface.peer {
            if let Some(bridge_name) = self
                .namespaces
                .get(&peer_ns_id)
                .and_then(|n| n.iface_by_index(peer_ifindex))
                .and_then(|i| i.master_bridge.as_deref())
            {
                return self.bridges.get(bridge_name).is_some_and(|b| b.internal);
            }
        }
        false
    }

    /// Evaluate firewall rules for an external destination from `src_ns` and update audit counters.
    pub(crate) fn evaluate_external_egress(
        &mut self,
        src_ns: NetNsId,
        meta: &PacketMeta,
    ) -> Result<HostForwardDecision, i32> {
        if self.is_egress_via_internal_bridge(src_ns, meta.dst_ip) {
            self.audit.dropped = self.audit.dropped.saturating_add(1);
            return Err(ENETUNREACH);
        }
        let decision = self
            .namespaces
            .get(&src_ns)
            .ok_or(ENOENT)?
            .policy
            .evaluate(meta);
        match decision {
            HostForwardDecision::Forward { .. } => {
                self.audit.host_forwarded = self.audit.host_forwarded.saturating_add(1);
                Ok(decision)
            }
            HostForwardDecision::Reject { errno } => {
                self.audit.rejected = self.audit.rejected.saturating_add(1);
                Err(errno)
            }
            HostForwardDecision::Drop | HostForwardDecision::AllowVirtual => {
                self.audit.dropped = self.audit.dropped.saturating_add(1);
                Err(EPERM)
            }
        }
    }

    /// Evaluate egress + ingress firewall policies for a virtual destination and record stats.
    pub(crate) fn evaluate_virtual_flow(
        &mut self,
        src_ns: NetNsId,
        target: &VirtualRouteTarget,
        meta: PacketMeta,
        wire_bytes: usize,
    ) -> Result<(), i32> {
        let egress_meta = PacketMeta {
            direction: Direction::Egress,
            is_virtual_destination: true,
            ..meta
        };
        let egress_decision = self
            .namespaces
            .get(&src_ns)
            .ok_or(ENOENT)?
            .policy
            .evaluate(&egress_meta);
        match egress_decision {
            HostForwardDecision::AllowVirtual | HostForwardDecision::Forward { .. } => {}
            HostForwardDecision::Drop => {
                self.audit.dropped = self.audit.dropped.saturating_add(1);
                if let Some(iface) = self
                    .namespaces
                    .get_mut(&src_ns)
                    .and_then(|n| n.iface_by_index_mut(target.src_ifindex))
                {
                    iface.stats.tx_dropped = iface.stats.tx_dropped.saturating_add(1);
                }
                return Err(EPERM);
            }
            HostForwardDecision::Reject { errno } => {
                self.audit.rejected = self.audit.rejected.saturating_add(1);
                if let Some(iface) = self
                    .namespaces
                    .get_mut(&src_ns)
                    .and_then(|n| n.iface_by_index_mut(target.src_ifindex))
                {
                    iface.stats.tx_errors = iface.stats.tx_errors.saturating_add(1);
                }
                return Err(errno);
            }
        }

        let ingress_meta = PacketMeta {
            direction: Direction::Ingress,
            ..egress_meta
        };
        let ingress_decision = self
            .namespaces
            .get(&target.dst_ns)
            .ok_or(ENOENT)?
            .policy
            .evaluate(&ingress_meta);
        match ingress_decision {
            HostForwardDecision::AllowVirtual | HostForwardDecision::Forward { .. } => {}
            HostForwardDecision::Drop => {
                self.audit.dropped = self.audit.dropped.saturating_add(1);
                if let Some(iface) = self
                    .namespaces
                    .get_mut(&target.dst_ns)
                    .and_then(|n| n.iface_by_index_mut(target.dst_ifindex))
                {
                    iface.stats.rx_dropped = iface.stats.rx_dropped.saturating_add(1);
                }
                return Err(EPERM);
            }
            HostForwardDecision::Reject { errno } => {
                self.audit.rejected = self.audit.rejected.saturating_add(1);
                if let Some(iface) = self
                    .namespaces
                    .get_mut(&target.dst_ns)
                    .and_then(|n| n.iface_by_index_mut(target.dst_ifindex))
                {
                    iface.stats.rx_errors = iface.stats.rx_errors.saturating_add(1);
                }
                return Err(errno);
            }
        }

        self.record_virtual_transfer(src_ns, target, wire_bytes);
        Ok(())
    }

    pub(crate) fn record_virtual_transfer(
        &mut self,
        src_ns: NetNsId,
        target: &VirtualRouteTarget,
        wire_bytes: usize,
    ) {
        let src_mac = self
            .namespaces
            .get_mut(&src_ns)
            .and_then(|n| n.iface_by_index_mut(target.src_ifindex))
            .map(|iface| {
                iface.stats.record_tx(wire_bytes);
                iface.mac
            })
            .unwrap_or(MacAddr::ZERO);

        if let Some(bridge_name) = &target.via_bridge {
            if let Some(bridge) = self.bridges.get_mut(bridge_name) {
                bridge.learn_mac(src_mac, (src_ns, target.src_ifindex));
                let b_ns = bridge.ns_id;
                let b_idx = bridge.ifindex;
                if let Some(b_iface) = self
                    .namespaces
                    .get_mut(&b_ns)
                    .and_then(|n| n.iface_by_index_mut(b_idx))
                {
                    b_iface.stats.record_rx(wire_bytes);
                    b_iface.stats.record_tx(wire_bytes);
                }
            }
        }

        if let Some(dst_iface) = self
            .namespaces
            .get_mut(&target.dst_ns)
            .and_then(|n| n.iface_by_index_mut(target.dst_ifindex))
        {
            dst_iface.stats.record_rx(wire_bytes);
        }

        self.audit.virtual_delivered = self.audit.virtual_delivered.saturating_add(1);
    }

    pub(crate) fn record_host_tx(&mut self, src_ns: NetNsId, dst_ip: IpAddr, wire_bytes: usize) {
        if let Some(ns) = self.namespaces.get_mut(&src_ns) {
            if let Some(ifindex) = ns.lookup_route(dst_ip).map(|r| r.ifindex) {
                if let Some(iface) = ns.iface_by_index_mut(ifindex) {
                    iface.stats.record_tx(wire_bytes);
                }
            }
        }
    }

    /// Route an L3/L4 packet emitted by `src_ns` through the virtual switch.
    ///
    /// Virtual destinations stay 100% in userspace memory; external destinations
    /// return `RouteOutcome::ForwardToHost` only when permitted by `FirewallPolicy`.
    pub fn route_packet(&mut self, src_ns: NetNsId, packet: Packet) -> Result<RouteOutcome, i32> {
        if !self.namespaces.contains_key(&src_ns) {
            return Err(ENOENT);
        }
        if packet.src_ip.is_ipv4() != packet.dst_ip.is_ipv4() {
            return Err(EINVAL);
        }

        let wire_bytes = packet.payload.wire_len();
        let protocol = packet.payload.protocol();
        let src_port = packet.payload.src_port();
        let dst_port = packet.payload.dst_port();

        if let Some(target) = self.resolve_virtual_target(src_ns, packet.dst_ip) {
            let flow_meta = PacketMeta {
                direction: Direction::Egress,
                protocol,
                src_ip: packet.src_ip,
                dst_ip: packet.dst_ip,
                src_port,
                dst_port,
                is_virtual_destination: true,
            };
            match self.evaluate_virtual_flow(src_ns, &target, flow_meta, wire_bytes) {
                Ok(()) => {}
                Err(errno) => {
                    // Distinguish Drop vs Reject by inspecting which counter moved;
                    // re-evaluate cleanly without mutating counters.
                    let egress = self.namespaces[&src_ns].policy.evaluate(&PacketMeta {
                        direction: Direction::Egress,
                        protocol,
                        src_ip: packet.src_ip,
                        dst_ip: packet.dst_ip,
                        src_port,
                        dst_port,
                        is_virtual_destination: true,
                    });
                    let ingress = self.namespaces[&target.dst_ns].policy.evaluate(&PacketMeta {
                        direction: Direction::Ingress,
                        protocol,
                        src_ip: packet.src_ip,
                        dst_ip: packet.dst_ip,
                        src_port,
                        dst_port,
                        is_virtual_destination: true,
                    });
                    if matches!(egress, HostForwardDecision::Drop)
                        || matches!(ingress, HostForwardDecision::Drop)
                    {
                        return Ok(RouteOutcome::Dropped);
                    }
                    return Ok(RouteOutcome::Rejected { errno });
                }
            }

            // Synthesize automatic userspace ICMP Echo Reply when pinging a virtual IP.
            let icmp_reply = if let PacketPayload::IcmpEchoRequest { id, seq, ref data } =
                packet.payload
            {
                Some(Packet {
                    src_ip: packet.dst_ip,
                    dst_ip: packet.src_ip,
                    payload: PacketPayload::IcmpEchoReply {
                        id,
                        seq,
                        data: data.clone(),
                    },
                })
            } else {
                None
            };

            self.rx_queues
                .entry(target.dst_ns)
                .or_default()
                .push_back(DeliveredPacket {
                    src_ns,
                    dst_ns: target.dst_ns,
                    dst_ifindex: target.dst_ifindex,
                    packet,
                });

            if let Some(reply) = icmp_reply {
                let _ = self.route_packet(target.dst_ns, reply);
            }

            return Ok(RouteOutcome::DeliveredVirtual {
                dst_ns: target.dst_ns,
                dst_ifindex: target.dst_ifindex,
            });
        }

        // Loopback with `lo` down returns ENETDOWN.
        if packet.dst_ip.is_loopback() {
            return Err(ENETDOWN);
        }

        // External (non-virtual) destination: consult firewall before allowing host forward.
        if self.is_egress_via_internal_bridge(src_ns, packet.dst_ip) {
            self.audit.dropped = self.audit.dropped.saturating_add(1);
            return Ok(RouteOutcome::Dropped);
        }

        let meta = PacketMeta {
            direction: Direction::Egress,
            protocol,
            src_ip: packet.src_ip,
            dst_ip: packet.dst_ip,
            src_port,
            dst_port,
            is_virtual_destination: false,
        };
        let decision = self.namespaces[&src_ns].policy.evaluate(&meta);
        match decision {
            HostForwardDecision::Forward { .. } => {
                self.record_host_tx(src_ns, packet.dst_ip, wire_bytes);
                self.audit.host_forwarded = self.audit.host_forwarded.saturating_add(1);
                Ok(RouteOutcome::ForwardToHost { decision, packet })
            }
            HostForwardDecision::Reject { errno } => {
                self.audit.rejected = self.audit.rejected.saturating_add(1);
                Ok(RouteOutcome::Rejected { errno })
            }
            HostForwardDecision::Drop | HostForwardDecision::AllowVirtual => {
                self.audit.dropped = self.audit.dropped.saturating_add(1);
                Ok(RouteOutcome::Dropped)
            }
        }
    }

    /// Pop the next virtual packet delivered to `ns_id`.
    pub fn pop_rx_packet(&mut self, ns_id: NetNsId) -> Option<DeliveredPacket> {
        self.rx_queues.get_mut(&ns_id)?.pop_front()
    }

    /// Number of queued virtual packets waiting in `ns_id`.
    pub fn rx_queue_len(&self, ns_id: NetNsId) -> usize {
        self.rx_queues.get(&ns_id).map_or(0, VecDeque::len)
    }

    /// Convenience helper for setting up a two-container virtual bridge subnet
    /// (`10.88.0.1/24` bridge, `10.88.0.2` Container A, `10.88.0.3` Container B).
    pub fn setup_podman_bridge_pair(
        ns_a: NetNsId,
        ns_b: NetNsId,
    ) -> Result<Self, i32> {
        let mut sw = Self::new();
        sw.create_bridge(
            INITIAL_NET_NS_ID,
            "podman0",
            Some(IpCidr::v4(Ipv4Addr::new(10, 88, 0, 1), 24)),
            false,
        )?;
        sw.create_namespace(ns_a, "container-a", FirewallPolicy::isolated_container())?;
        sw.create_namespace(ns_b, "container-b", FirewallPolicy::isolated_container())?;
        sw.attach_veth_to_bridge(
            "podman0",
            ns_a,
            "eth0",
            IpCidr::v4(Ipv4Addr::new(10, 88, 0, 2), 24),
            Some(IpAddr::V4(Ipv4Addr::new(10, 88, 0, 1))),
        )?;
        sw.attach_veth_to_bridge(
            "podman0",
            ns_b,
            "eth0",
            IpCidr::v4(Ipv4Addr::new(10, 88, 0, 3), 24),
            Some(IpAddr::V4(Ipv4Addr::new(10, 88, 0, 1))),
        )?;
        Ok(sw)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::firewall::{FirewallRule, NatRule, PortRange};

    #[test]
    fn bridge_routes_packets_between_containers_and_pings_in_userspace() {
        let mut sw = VirtSwitch::setup_podman_bridge_pair(100, 200).unwrap();

        let pkt = Packet::udp(
            IpAddr::V4(Ipv4Addr::new(10, 88, 0, 2)),
            5000,
            IpAddr::V4(Ipv4Addr::new(10, 88, 0, 3)),
            9000,
            b"hello-b".to_vec(),
        );
        let outcome = sw.route_packet(100, pkt).unwrap();
        assert!(matches!(
            outcome,
            RouteOutcome::DeliveredVirtual { dst_ns: 200, .. }
        ));
        assert_eq!(sw.audit().virtual_delivered, 1);
        assert_eq!(sw.audit().host_forwarded, 0);

        let delivered = sw.pop_rx_packet(200).unwrap();
        assert_eq!(delivered.src_ns, 100);
        assert_eq!(
            delivered.packet.payload,
            PacketPayload::Udp {
                src_port: 5000,
                dst_port: 9000,
                payload: b"hello-b".to_vec()
            }
        );

        // ICMP ping across the bridge generates an automatic userspace echo reply.
        let ping = Packet::icmp_echo_request(
            IpAddr::V4(Ipv4Addr::new(10, 88, 0, 2)),
            IpAddr::V4(Ipv4Addr::new(10, 88, 0, 3)),
            42,
            1,
            b"ping".to_vec(),
        );
        let ping_outcome = sw.route_packet(100, ping).unwrap();
        assert!(matches!(
            ping_outcome,
            RouteOutcome::DeliveredVirtual { dst_ns: 200, .. }
        ));
        let reply = sw.pop_rx_packet(100).unwrap();
        assert_eq!(reply.src_ns, 200);
        assert_eq!(
            reply.packet.payload,
            PacketPayload::IcmpEchoReply {
                id: 42,
                seq: 1,
                data: b"ping".to_vec()
            }
        );
    }

    #[test]
    fn firewall_controls_external_forwarding_and_audit_counters() {
        let mut sw = VirtSwitch::setup_podman_bridge_pair(100, 200).unwrap();

        // Isolated container blocks external traffic by default.
        let ext_blocked = Packet::udp(
            IpAddr::V4(Ipv4Addr::new(10, 88, 0, 2)),
            40000,
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            53,
            b"q".to_vec(),
        );
        assert_eq!(sw.route_packet(100, ext_blocked).unwrap(), RouteOutcome::Dropped);
        assert_eq!(sw.audit().dropped, 1);
        assert_eq!(sw.audit().host_forwarded, 0);

        // Explicitly allow 1.1.1.1:53 via ForwardHost with masquerade NAT.
        sw.namespace_mut(100).unwrap().policy.add_rule(
            FirewallRule::forward_host("allow-dns", "host-eth0")
                .with_direction(Direction::Egress)
                .with_protocol(Protocol::Udp)
                .with_dst_cidr(IpCidr::v4(Ipv4Addr::new(1, 1, 1, 1), 32))
                .with_dst_ports(PortRange::single(53))
                .with_nat(NatRule::Masquerade),
        );
        let ext_allowed = Packet::udp(
            IpAddr::V4(Ipv4Addr::new(10, 88, 0, 2)),
            40001,
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            53,
            b"q2".to_vec(),
        );
        match sw.route_packet(100, ext_allowed).unwrap() {
            RouteOutcome::ForwardToHost { decision, .. } => {
                assert_eq!(
                    decision,
                    HostForwardDecision::Forward {
                        device_or_socket: "host-eth0".to_string(),
                        nat: NatRule::Masquerade,
                    }
                );
            }
            other => panic!("expected ForwardToHost, got {other:?}"),
        }
        assert_eq!(sw.audit().host_forwarded, 1);
    }
}
