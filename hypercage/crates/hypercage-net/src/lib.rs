//! Unified 100% pure-Rust userspace virtual networking and firewall engine for
//! HyperCage (Linux `/dev/kvm`) and HyperLinux (macOS `Hypervisor.framework`).
//!
//! Virtual interfaces (`lo`, `eth0`, `veth`, `VirtBridge`), virtual network
//! namespaces (`VirtNetNs`), L2/L3 packet switching (`VirtSwitch`), and virtual
//! TCP/UDP socket channels (`VirtSocketRouter`) run completely inside userspace
//! Rust without touching the host kernel network stack. Traffic crosses to a
//! host OS socket or device only when `FirewallPolicy` returns
//! `HostForwardDecision::Forward`.

#![forbid(unsafe_code)]

pub mod errno;
pub mod firewall;
pub mod iface;
pub mod netdev_ioctl;
pub mod socket_broker;
pub mod switch;
pub mod wire;

pub use firewall::{
    Action, Direction, FirewallPolicy, FirewallRule, HostForwardDecision, NatRule, PacketMeta,
    PortRange, Protocol,
};
pub use iface::{
    IfaceKind, IfaceStats, IpCidr, Ipv4AddrEntry, Ipv6AddrEntry, LinkState, MacAddr, NetNsId,
    ProcSocketEntry, ProcSocketState, RouteEntry, VirtBridge, VirtIface, VirtNetNs,
    INITIAL_NET_NS_ID,
};
pub use netdev_ioctl::{
    handle_netdev_ifreq_ioctl, handle_siocgifconf, ifreq_name, NetfilterFamily, NetfilterState,
    NetfilterTable, IFF_NOARP, IFNAMSIZ, IFREQ_SIZE, IP6T_SO_GET_ENTRIES, IP6T_SO_GET_INFO,
    IP6T_SO_GET_REVISION_MATCH, IP6T_SO_GET_REVISION_TARGET, IP6T_SO_SET_ADD_COUNTERS,
    IP6T_SO_SET_REPLACE, IPT_SO_GET_ENTRIES, IPT_SO_GET_INFO, IPT_SO_GET_REVISION_MATCH,
    IPT_SO_GET_REVISION_TARGET, IPT_SO_SET_ADD_COUNTERS, IPT_SO_SET_REPLACE, SIOCGIFADDR,
    SIOCGIFCONF, SIOCGIFFLAGS, SIOCGIFHWADDR, SIOCGIFINDEX, SIOCGIFMTU, SIOCGIFNETMASK,
    SIOCSIFFLAGS, SOL_IP, SOL_IPV6, XT_GETINFO_SIZE, XT_TABLE_MAXNAMELEN,
};
pub use socket_broker::{
    is_loopback_or_unspecified_ip, DenyHostGateway, HostForwardContext, HostGatewayCall,
    HostNetGateway, HostSocketHandle, RecordingHostGateway, ShutdownHow, SockDomain, SockType,
    StdHostNetGateway, VirtDatagram, VirtSockId, VirtSocketRouter, VirtStream,
};
pub use switch::{
    AuditCounters, DeliveredPacket, Packet, PacketPayload, RouteOutcome, VirtSwitch,
    VirtualRouteTarget,
};
pub use wire::{
    parse_arp, parse_ethernet_frame, parse_ipv4_packet, parse_ipv6_packet, parse_tcp_segment,
    ArpPacket, EthernetFrame, EthernetPayload, TcpReassembler, TcpSegment, WireError,
    ETHERTYPE_ARP, ETHERTYPE_IPV4, ETHERTYPE_IPV6, ETHERTYPE_QINQ, ETHERTYPE_VLAN,
};

/// Active host OS platform identifier for `#[cfg(target_os)]` bridge alignment.
#[cfg(target_os = "linux")]
pub const HOST_PLATFORM: &str = "linux";

/// Active host OS platform identifier for `#[cfg(target_os)]` bridge alignment.
#[cfg(target_os = "macos")]
pub const HOST_PLATFORM: &str = "macos";

/// Active host OS platform identifier for other targets.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub const HOST_PLATFORM: &str = "other";

/// Default host egress device label used by transparent host forwarding rules.
#[cfg(target_os = "linux")]
pub const DEFAULT_HOST_DEVICE: &str = "host-linux-socket";

/// Default host egress device label used by transparent host forwarding rules.
#[cfg(target_os = "macos")]
pub const DEFAULT_HOST_DEVICE: &str = "host-darwin-socket";

/// Default host egress device label on other targets.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub const DEFAULT_HOST_DEVICE: &str = "host-socket";
