//! Declarative pure-Rust firewall and egress policy engine with monotonic
//! `tighten()` narrowing.
//!
//! Pure userspace virtual-to-virtual traffic (loopback and container-to-container
//! traffic across `veth`/`VirtBridge`) stays inside userspace Rust without
//! touching the host kernel network stack. Traffic crosses to a host OS socket
//! or device only when `FirewallPolicy::evaluate` returns
//! `HostForwardDecision::Forward`.

use std::net::{IpAddr, SocketAddr};

use crate::errno::EPERM;
use crate::iface::IpCidr;
use crate::DEFAULT_HOST_DEVICE;

/// Packet or connection direction relative to a `VirtNetNs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Direction {
    Ingress,
    Egress,
}

/// Transport or network protocol matched by a `FirewallRule`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Protocol {
    Any,
    Tcp,
    Udp,
    Icmp,
    IcmpV6,
}

impl Protocol {
    pub const fn matches(self, other: Self) -> bool {
        matches!(self, Self::Any) || self as u8 == other as u8
    }
}

/// Inclusive TCP/UDP port range (`0..=65535` matches any port, including portless protocols).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PortRange {
    pub start: u16,
    pub end: u16,
}

impl PortRange {
    pub const fn any() -> Self {
        Self {
            start: 0,
            end: u16::MAX,
        }
    }

    pub const fn single(port: u16) -> Self {
        Self {
            start: port,
            end: port,
        }
    }

    pub const fn range(start: u16, end: u16) -> Self {
        if start <= end {
            Self { start, end }
        } else {
            Self {
                start: end,
                end: start,
            }
        }
    }

    pub const fn is_any(self) -> bool {
        self.start == 0 && self.end == u16::MAX
    }

    pub const fn matches(self, port: Option<u16>) -> bool {
        if self.is_any() {
            return true;
        }
        match port {
            Some(p) => p >= self.start && p <= self.end,
            None => false,
        }
    }
}

impl Default for PortRange {
    fn default() -> Self {
        Self::any()
    }
}

/// Firewall rule action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Action {
    /// Permit traffic strictly within the userspace virtual switch/namespaces.
    AllowVirtual,
    /// Permit traffic to cross to a host kernel socket or network device.
    ForwardHost,
    /// Silently drop traffic (socket callers observe `-EPERM`).
    Drop,
    /// Explicitly reject traffic with a Linux errno (default `EPERM`).
    Reject,
}

/// Address translation applied when forwarding traffic to the host stack.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum NatRule {
    #[default]
    None,
    Masquerade,
    Snat(IpAddr),
    Dnat(SocketAddr),
}

/// Concrete policy evaluation output for a packet or socket operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostForwardDecision {
    /// Deliver strictly inside userspace virtual networking (zero host kernel calls).
    AllowVirtual,
    /// Forward to the host kernel network stack via `device_or_socket` with `nat`.
    Forward {
        device_or_socket: String,
        nat: NatRule,
    },
    /// Drop the packet or deny the connection (`-EPERM` at socket layer).
    Drop,
    /// Reject the packet or connection with the specified positive Linux errno.
    Reject { errno: i32 },
}

impl HostForwardDecision {
    pub const fn is_allowed_virtual(&self) -> bool {
        matches!(self, Self::AllowVirtual)
    }

    pub const fn is_forward(&self) -> bool {
        matches!(self, Self::Forward { .. })
    }

    pub const fn is_denied(&self) -> bool {
        matches!(self, Self::Drop | Self::Reject { .. })
    }
}

/// Metadata evaluated against `FirewallPolicy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketMeta {
    pub direction: Direction,
    pub protocol: Protocol,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    /// True when the destination is loopback or a virtual IP reachable inside `VirtSwitch`.
    pub is_virtual_destination: bool,
}

/// Single declarative rule in a `FirewallPolicy`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirewallRule {
    pub name: String,
    pub direction: Option<Direction>,
    pub protocol: Protocol,
    pub src_cidr: Option<IpCidr>,
    pub dst_cidr: Option<IpCidr>,
    pub src_ports: PortRange,
    pub dst_ports: PortRange,
    pub action: Action,
    pub host_device: Option<String>,
    pub nat: NatRule,
    pub reject_errno: i32,
}

impl FirewallRule {
    /// Create a rule with default wildcard matchers.
    pub fn new(name: impl Into<String>, action: Action) -> Self {
        Self {
            name: name.into(),
            direction: None,
            protocol: Protocol::Any,
            src_cidr: None,
            dst_cidr: None,
            src_ports: PortRange::any(),
            dst_ports: PortRange::any(),
            action,
            host_device: None,
            nat: NatRule::None,
            reject_errno: EPERM,
        }
    }

    pub fn allow_virtual(name: impl Into<String>) -> Self {
        Self::new(name, Action::AllowVirtual)
    }

    pub fn forward_host(name: impl Into<String>, device_or_socket: impl Into<String>) -> Self {
        let mut r = Self::new(name, Action::ForwardHost);
        r.host_device = Some(device_or_socket.into());
        r
    }

    pub fn drop_rule(name: impl Into<String>) -> Self {
        Self::new(name, Action::Drop)
    }

    pub fn reject(name: impl Into<String>, errno: i32) -> Self {
        let mut r = Self::new(name, Action::Reject);
        r.reject_errno = errno;
        r
    }

    pub fn with_direction(mut self, dir: Direction) -> Self {
        self.direction = Some(dir);
        self
    }

    pub fn with_protocol(mut self, protocol: Protocol) -> Self {
        self.protocol = protocol;
        self
    }

    pub fn with_src_cidr(mut self, cidr: IpCidr) -> Self {
        self.src_cidr = Some(cidr);
        self
    }

    pub fn with_dst_cidr(mut self, cidr: IpCidr) -> Self {
        self.dst_cidr = Some(cidr);
        self
    }

    pub fn with_src_ports(mut self, range: PortRange) -> Self {
        self.src_ports = range;
        self
    }

    pub fn with_dst_ports(mut self, range: PortRange) -> Self {
        self.dst_ports = range;
        self
    }

    pub fn with_host_device(mut self, device: impl Into<String>) -> Self {
        self.host_device = Some(device.into());
        self
    }

    pub fn with_nat(mut self, nat: NatRule) -> Self {
        self.nat = nat;
        self
    }

    pub fn with_reject_errno(mut self, errno: i32) -> Self {
        self.reject_errno = errno;
        self
    }

    /// True if every configured matcher on this rule matches `meta`.
    pub fn matches(&self, meta: &PacketMeta) -> bool {
        if let Some(dir) = self.direction {
            if dir != meta.direction {
                return false;
            }
        }
        if !self.protocol.matches(meta.protocol) {
            return false;
        }
        if let Some(src) = self.src_cidr {
            if !src.contains(meta.src_ip) {
                return false;
            }
        }
        if let Some(dst) = self.dst_cidr {
            if !dst.contains(meta.dst_ip) {
                return false;
            }
        }
        if !self.src_ports.matches(meta.src_port) {
            return false;
        }
        if !self.dst_ports.matches(meta.dst_port) {
            return false;
        }
        true
    }

    fn to_decision(&self, meta: &PacketMeta, default_device: &str) -> HostForwardDecision {
        match self.action {
            Action::AllowVirtual => {
                if meta.is_virtual_destination {
                    HostForwardDecision::AllowVirtual
                } else {
                    // Virtual-only allowance never crosses to the host kernel stack.
                    HostForwardDecision::Drop
                }
            }
            Action::ForwardHost => {
                if meta.is_virtual_destination {
                    HostForwardDecision::AllowVirtual
                } else {
                    HostForwardDecision::Forward {
                        device_or_socket: self
                            .host_device
                            .clone()
                            .unwrap_or_else(|| default_device.to_string()),
                        nat: self.nat,
                    }
                }
            }
            Action::Drop => HostForwardDecision::Drop,
            Action::Reject => HostForwardDecision::Reject {
                errno: self.reject_errno,
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PolicyLayer {
    rules: Vec<FirewallRule>,
    default_virtual_action: Action,
    default_external_action: Action,
    default_host_device: String,
    default_nat: NatRule,
    default_reject_errno: i32,
}

impl PolicyLayer {
    fn evaluate(&self, meta: &PacketMeta) -> HostForwardDecision {
        for rule in &self.rules {
            if rule.matches(meta) {
                return rule.to_decision(meta, &self.default_host_device);
            }
        }
        let action = if meta.is_virtual_destination {
            self.default_virtual_action
        } else {
            self.default_external_action
        };
        match action {
            Action::AllowVirtual => {
                if meta.is_virtual_destination {
                    HostForwardDecision::AllowVirtual
                } else {
                    HostForwardDecision::Drop
                }
            }
            Action::ForwardHost => {
                if meta.is_virtual_destination {
                    HostForwardDecision::AllowVirtual
                } else {
                    HostForwardDecision::Forward {
                        device_or_socket: self.default_host_device.clone(),
                        nat: self.default_nat,
                    }
                }
            }
            Action::Drop => HostForwardDecision::Drop,
            Action::Reject => HostForwardDecision::Reject {
                errno: self.default_reject_errno,
            },
        }
    }
}

/// Combine two policy layer decisions, keeping the strictly more restrictive one.
///
/// Restrictiveness order: `Drop` > `Reject` > `AllowVirtual` > `Forward`.
fn intersect_decisions(a: HostForwardDecision, b: HostForwardDecision) -> HostForwardDecision {
    use HostForwardDecision::{AllowVirtual, Drop, Forward, Reject};
    match (a, b) {
        (Drop, _) | (_, Drop) => Drop,
        (_, Reject { errno }) => Reject { errno },
        (Reject { errno }, _) => Reject { errno },
        (AllowVirtual, _) | (_, AllowVirtual) => AllowVirtual,
        (
            Forward { .. },
            Forward {
                device_or_socket,
                nat,
            },
        ) => Forward {
            device_or_socket,
            nat,
        },
    }
}

/// Declarative firewall policy with irrevocable monotonic `tighten()` stacking.
///
/// Once `tighten()` is called, the pre-tighten base policy and every tightened
/// layer are sealed and intersected on every evaluation. Later `add_rule()` calls
/// or subsequent `tighten()` calls with looser rules can never re-enable dropped
/// network access.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirewallPolicy {
    base: PolicyLayer,
    tightened_layers: Vec<PolicyLayer>,
    sealed: bool,
}

impl FirewallPolicy {
    /// Transparent host mode: virtual traffic stays in userspace (`AllowVirtual`),
    /// external traffic defaults to `ForwardHost` unless restricted by rules or `tighten()`.
    pub fn transparent_host() -> Self {
        Self {
            base: PolicyLayer {
                rules: Vec::new(),
                default_virtual_action: Action::AllowVirtual,
                default_external_action: Action::ForwardHost,
                default_host_device: DEFAULT_HOST_DEVICE.to_string(),
                default_nat: NatRule::None,
                default_reject_errno: EPERM,
            },
            tightened_layers: Vec::new(),
            sealed: false,
        }
    }

    /// Isolated container / Podman netns mode: virtual traffic stays in userspace
    /// (`AllowVirtual`), external host traffic is denied (`Drop` -> `-EPERM`) unless
    /// explicitly allowed by a `ForwardHost` rule.
    pub fn isolated_container() -> Self {
        Self {
            base: PolicyLayer {
                rules: Vec::new(),
                default_virtual_action: Action::AllowVirtual,
                default_external_action: Action::Drop,
                default_host_device: DEFAULT_HOST_DEVICE.to_string(),
                default_nat: NatRule::Masquerade,
                default_reject_errno: EPERM,
            },
            tightened_layers: Vec::new(),
            sealed: false,
        }
    }

    /// Deny all traffic (both virtual and host) unless explicitly matched.
    pub fn deny_all() -> Self {
        Self {
            base: PolicyLayer {
                rules: Vec::new(),
                default_virtual_action: Action::Drop,
                default_external_action: Action::Drop,
                default_host_device: DEFAULT_HOST_DEVICE.to_string(),
                default_nat: NatRule::None,
                default_reject_errno: EPERM,
            },
            tightened_layers: Vec::new(),
            sealed: false,
        }
    }

    /// Append a rule to the base policy layer (first matching rule wins within a layer).
    ///
    /// Note: if `tighten()` has already sealed this policy, adding permissive rules
    /// here cannot widen any restriction already enforced by sealed layers.
    pub fn add_rule(&mut self, rule: FirewallRule) -> &mut Self {
        self.base.rules.push(rule);
        self
    }

    /// Insert a rule at `index` in the base policy layer.
    pub fn insert_rule(&mut self, index: usize, rule: FirewallRule) -> &mut Self {
        let idx = index.min(self.base.rules.len());
        self.base.rules.insert(idx, rule);
        self
    }

    /// Override the default action for external (non-virtual) traffic in the base layer.
    ///
    /// Cannot weaken restrictions already locked in by `tighten()`.
    pub fn set_default_external_action(&mut self, action: Action) -> &mut Self {
        self.base.default_external_action = action;
        self
    }

    /// Override the default action for virtual traffic in the base layer.
    ///
    /// Cannot weaken restrictions already locked in by `tighten()`.
    pub fn set_default_virtual_action(&mut self, action: Action) -> &mut Self {
        self.base.default_virtual_action = action;
        self
    }

    /// Inspect rules currently in the base layer.
    pub fn base_rules(&self) -> &[FirewallRule] {
        &self.base.rules
    }

    /// True if `tighten()` has been applied at least once.
    pub const fn is_sealed(&self) -> bool {
        self.sealed
    }

    /// Number of irrevocable policy layers stacked via `tighten()`.
    pub fn tightened_layer_count(&self) -> usize {
        self.tightened_layers.len()
    }

    /// Monotonically tighten this policy by intersecting it with `stricter`.
    ///
    /// Every future `evaluate()` intersects the sealed pre-tighten snapshot,
    /// `stricter`, and all previously stacked layers, so dropped network access
    /// can never be re-enabled.
    pub fn tighten(&mut self, stricter: FirewallPolicy) {
        if !self.sealed {
            self.tightened_layers.push(self.base.clone());
            self.sealed = true;
        }
        self.tightened_layers.push(stricter.base);
        self.tightened_layers.extend(stricter.tightened_layers);
    }

    /// Irrevocably disable all host egress/ingress forwarding while keeping
    /// userspace virtual networking allowed where previously permitted.
    pub fn tighten_deny_all_host_egress(&mut self) {
        self.tighten(Self::isolated_container());
    }

    /// Irrevocably deny all virtual and host network traffic.
    pub fn tighten_deny_all(&mut self) {
        self.tighten(Self::deny_all());
    }

    /// Evaluate the policy against `meta`.
    pub fn evaluate(&self, meta: &PacketMeta) -> HostForwardDecision {
        let mut decision = self.base.evaluate(meta);
        for layer in &self.tightened_layers {
            let layer_decision = layer.evaluate(meta);
            decision = intersect_decisions(decision, layer_decision);
        }
        // Extra safety invariant: non-virtual traffic may never return AllowVirtual.
        if !meta.is_virtual_destination && matches!(decision, HostForwardDecision::AllowVirtual) {
            return HostForwardDecision::Drop;
        }
        decision
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn meta_ext(dst: Ipv4Addr, port: u16, proto: Protocol) -> PacketMeta {
        PacketMeta {
            direction: Direction::Egress,
            protocol: proto,
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 88, 0, 2)),
            dst_ip: IpAddr::V4(dst),
            src_port: Some(40000),
            dst_port: Some(port),
            is_virtual_destination: false,
        }
    }

    fn meta_virt(dst: Ipv4Addr, port: u16) -> PacketMeta {
        PacketMeta {
            direction: Direction::Egress,
            protocol: Protocol::Tcp,
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 88, 0, 2)),
            dst_ip: IpAddr::V4(dst),
            src_port: Some(40000),
            dst_port: Some(port),
            is_virtual_destination: true,
        }
    }

    #[test]
    fn transparent_vs_isolated_defaults() {
        let transparent = FirewallPolicy::transparent_host();
        let isolated = FirewallPolicy::isolated_container();

        let ext = meta_ext(Ipv4Addr::new(1, 1, 1, 1), 443, Protocol::Tcp);
        let virt = meta_virt(Ipv4Addr::new(10, 88, 0, 3), 8080);

        assert!(transparent.evaluate(&ext).is_forward());
        assert_eq!(
            transparent.evaluate(&virt),
            HostForwardDecision::AllowVirtual
        );

        assert_eq!(isolated.evaluate(&ext), HostForwardDecision::Drop);
        assert_eq!(isolated.evaluate(&virt), HostForwardDecision::AllowVirtual);
    }

    #[test]
    fn monotonic_tighten_cannot_be_widened() {
        let mut policy = FirewallPolicy::isolated_container();
        policy.add_rule(
            FirewallRule::forward_host("allow-cf-443", "eth0")
                .with_direction(Direction::Egress)
                .with_protocol(Protocol::Tcp)
                .with_dst_cidr(IpCidr::v4(Ipv4Addr::new(1, 1, 1, 1), 32))
                .with_dst_ports(PortRange::single(443))
                .with_nat(NatRule::Masquerade),
        );
        policy.add_rule(
            FirewallRule::forward_host("allow-dns-53", "eth0")
                .with_direction(Direction::Egress)
                .with_protocol(Protocol::Udp)
                .with_dst_cidr(IpCidr::v4(Ipv4Addr::new(8, 8, 8, 8), 32))
                .with_dst_ports(PortRange::single(53)),
        );

        let cf_443 = meta_ext(Ipv4Addr::new(1, 1, 1, 1), 443, Protocol::Tcp);
        let dns_53 = meta_ext(Ipv4Addr::new(8, 8, 8, 8), 53, Protocol::Udp);
        let virt = meta_virt(Ipv4Addr::new(10, 88, 0, 3), 80);

        assert_eq!(
            policy.evaluate(&cf_443),
            HostForwardDecision::Forward {
                device_or_socket: "eth0".to_string(),
                nat: NatRule::Masquerade,
            }
        );
        assert!(policy.evaluate(&dns_53).is_forward());

        // Tighten so only 1.1.1.1:443 remains permitted for host egress.
        let mut only_cf = FirewallPolicy::isolated_container();
        only_cf.add_rule(
            FirewallRule::forward_host("keep-cf-443", "eth0")
                .with_direction(Direction::Egress)
                .with_protocol(Protocol::Tcp)
                .with_dst_cidr(IpCidr::v4(Ipv4Addr::new(1, 1, 1, 1), 32))
                .with_dst_ports(PortRange::single(443))
                .with_nat(NatRule::Masquerade),
        );
        policy.tighten(only_cf);

        assert!(policy.evaluate(&cf_443).is_forward());
        assert_eq!(policy.evaluate(&dns_53), HostForwardDecision::Drop);
        assert_eq!(policy.evaluate(&virt), HostForwardDecision::AllowVirtual);

        // Attempting to re-enable DNS via transparent tighten OR base rule mutation fails.
        policy.tighten(FirewallPolicy::transparent_host());
        policy.insert_rule(0, FirewallRule::forward_host("re-enable-all", "eth0"));
        policy.set_default_external_action(Action::ForwardHost);

        assert_eq!(policy.evaluate(&dns_53), HostForwardDecision::Drop);
        assert!(policy.evaluate(&cf_443).is_forward());

        // Now drop all host egress permanently.
        policy.tighten_deny_all_host_egress();
        assert_eq!(policy.evaluate(&cf_443), HostForwardDecision::Drop);
        assert_eq!(policy.evaluate(&virt), HostForwardDecision::AllowVirtual);
    }
}
