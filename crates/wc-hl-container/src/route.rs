//! Cross-process `NETLINK_ROUTE` multicast broadcaster (`RouteBroker`) for
//! `wc-hl-manager`.
//!
//! Guest processes subscribing to `NETLINK_ROUTE` multicast groups (via
//! `bind(nl_groups != 0)` or `setsockopt(SOL_NETLINK, NETLINK_ADD_MEMBERSHIP)`)
//! send `OP_ROUTE_SUBSCRIBE` carrying their existing local `socketpair` write
//! end (`reply_fd`) over `SCM_RIGHTS`. That keeps the guest's `host_fd`
//! untouched for `epoll`/`kqueue` while allowing a single netlink socket to
//! receive both synchronous `RTM_GET*` dumps and cross-process multicast
//! updates (`RTM_NEWADDR`/`DELADDR`, `RTM_NEWLINK`/`DELLINK`,
//! `RTM_NEWROUTE`/`DELROUTE`).

#![forbid(unsafe_code)]

use std::os::fd::OwnedFd;
#[cfg(test)]
use std::os::unix::net::UnixDatagram;

use crate::daemon::QuotaOwner;
use crate::drm::set_nonblock_cloexec;
use crate::uevent::{is_disconnected_errno, is_peer_closed, send_datagram};

/// `RTMGRP_LINK` (`1 << 0`).
pub const RTMGRP_LINK: u32 = 1 << 0;
/// `RTMGRP_IPV4_IFADDR` (`1 << 4`).
pub const RTMGRP_IPV4_IFADDR: u32 = 1 << 4;
/// `RTMGRP_IPV4_ROUTE` (`1 << 6`).
pub const RTMGRP_IPV4_ROUTE: u32 = 1 << 6;
/// `RTMGRP_IPV6_IFADDR` (`1 << 8`).
pub const RTMGRP_IPV6_IFADDR: u32 = 1 << 8;
/// `RTMGRP_IPV6_ROUTE` (`1 << 10`).
pub const RTMGRP_IPV6_ROUTE: u32 = 1 << 10;

pub const MAX_ROUTE_SUBSCRIBERS: usize = 256;
pub const ROOT_RESERVED_ROUTE_SUBS: usize = 32;
pub const MAX_UNPRIV_ROUTE_SUBS_PER_OWNER: usize = 32;

struct RouteSubscriber {
    id: u64,
    write_fd: OwnedFd,
    nl_groups: u32,
    net_ns: u64,
    owner: QuotaOwner,
}

/// Broadcasts `NETLINK_ROUTE` multicast datagrams across container processes.
pub struct RouteBroker {
    subscribers: Vec<RouteSubscriber>,
    next_id: u64,
}

impl Default for RouteBroker {
    fn default() -> Self {
        Self::new()
    }
}

fn configure_write_fd(fd: &OwnedFd) -> Result<(), i32> {
    set_nonblock_cloexec(fd).map_err(|e| -e.raw_os_error().unwrap_or(libc::EIO))?;
    crate::protocol::tune_datagram(fd, true);
    Ok(())
}

impl RouteBroker {
    pub fn new() -> Self {
        Self {
            subscribers: Vec::new(),
            next_id: 1,
        }
    }

    /// Number of currently registered `NETLINK_ROUTE` multicast subscribers.
    pub fn subscriber_count(&self) -> usize {
        self.subscribers.len()
    }

    /// Returns `true` if `sub_id` is currently registered.
    pub fn has_subscriber(&self, sub_id: u64) -> bool {
        self.subscribers.iter().any(|s| s.id == sub_id)
    }

    /// Drop subscribers whose peer read socket has already closed.
    pub fn prune_closed(&mut self) {
        self.subscribers.retain(|sub| !is_peer_closed(&sub.write_fd));
    }

    /// Active fallback probe used only when the subscriber table hits
    /// `MAX_ROUTE_SUBSCRIBERS`: `AF_UNIX` `SOCK_DGRAM` socketpairs on Linux do
    /// not report `POLLHUP`/`POLLERR` on peer close until a non-blocking send
    /// is attempted.
    fn prune_dead_by_probe(&mut self) {
        self.subscribers.retain(|sub| {
            !matches!(send_datagram(&sub.write_fd, &[]), Err(e) if is_disconnected_errno(e))
        });
    }

    /// Unregister and close a subscriber by its assigned ID.
    pub fn unsubscribe(&mut self, sub_id: u64) {
        if let Some(pos) = self.subscribers.iter().position(|s| s.id == sub_id) {
            self.subscribers.swap_remove(pos);
        }
    }

    /// Register a new `NETLINK_ROUTE` subscriber (`sub_id == 0`) or update an
    /// existing subscriber's `nl_groups` mask (`sub_id != 0`) scoped to `net_ns`.
    ///
    /// Updating with `nl_groups == 0` removes the subscription and returns `0`.
    pub fn subscribe(
        &mut self,
        sub_id: u64,
        nl_groups: u32,
        net_ns: u64,
        write_fd: Option<OwnedFd>,
    ) -> Result<u64, i32> {
        self.subscribe_with_owner(
            sub_id,
            nl_groups,
            net_ns,
            write_fd,
            QuotaOwner::Privileged,
        )
    }

    /// Register or update a `NETLINK_ROUTE` subscriber under `owner`,
    /// reserving `ROOT_RESERVED_ROUTE_SUBS` slots for privileged callers and
    /// enforcing `MAX_UNPRIV_ROUTE_SUBS_PER_OWNER` per owner.
    pub fn subscribe_with_owner(
        &mut self,
        sub_id: u64,
        nl_groups: u32,
        net_ns: u64,
        write_fd: Option<OwnedFd>,
        owner: QuotaOwner,
    ) -> Result<u64, i32> {
        self.prune_closed();
        if sub_id != 0 {
            if let Some(idx) = self.subscribers.iter().position(|s| s.id == sub_id) {
                if nl_groups == 0 {
                    self.subscribers.swap_remove(idx);
                    return Ok(0);
                }
                if let Some(fd) = write_fd {
                    configure_write_fd(&fd)?;
                    self.subscribers[idx].write_fd = fd;
                }
                self.subscribers[idx].nl_groups = nl_groups;
                return Ok(sub_id);
            }
            if nl_groups == 0 || write_fd.is_none() {
                return Ok(0);
            }
        }
        if nl_groups == 0 {
            return Ok(0);
        }
        let global_cap = if owner == QuotaOwner::Privileged {
            MAX_ROUTE_SUBSCRIBERS
        } else {
            MAX_ROUTE_SUBSCRIBERS.saturating_sub(ROOT_RESERVED_ROUTE_SUBS)
        };
        let over_owner = owner != QuotaOwner::Privileged
            && self.subscribers.iter().filter(|s| s.owner == owner).count()
                >= MAX_UNPRIV_ROUTE_SUBS_PER_OWNER;
        if self.subscribers.len() >= global_cap || over_owner {
            self.prune_dead_by_probe();
        }
        if self.subscribers.len() >= global_cap {
            return Err(-libc::EMFILE);
        }
        if owner != QuotaOwner::Privileged
            && self.subscribers.iter().filter(|s| s.owner == owner).count()
                >= MAX_UNPRIV_ROUTE_SUBS_PER_OWNER
        {
            return Err(-libc::EMFILE);
        }
        let fd = write_fd.ok_or(-libc::EINVAL)?;
        configure_write_fd(&fd)?;
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        self.subscribers.push(RouteSubscriber {
            id,
            write_fd: fd,
            nl_groups,
            net_ns,
            owner,
        });
        Ok(id)
    }

    /// Broadcast a raw `NETLINK_ROUTE` datagram to every subscriber in `net_ns`
    /// whose `nl_groups` mask includes `group_bit`, pruning subscribers whose
    /// peer socket has closed.
    pub fn broadcast(&mut self, net_ns: u64, group_bit: u32, payload: &[u8]) -> usize {
        if group_bit == 0 || payload.is_empty() || self.subscribers.is_empty() {
            return 0;
        }
        let mut delivered = 0usize;
        self.subscribers.retain(|sub| {
            if sub.net_ns != net_ns || (sub.nl_groups & group_bit) == 0 {
                return true;
            }
            match send_datagram(&sub.write_fd, payload) {
                Ok(()) => {
                    delivered += 1;
                    true
                }
                Err(e) if is_disconnected_errno(e) => false,
                Err(_) => true,
            }
        });
        delivered
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dgram_pair() -> (UnixDatagram, OwnedFd) {
        let (reader, writer) = UnixDatagram::pair().unwrap();
        reader.set_nonblocking(true).unwrap();
        (reader, writer.into())
    }

    fn recv_nonblock(fd: &UnixDatagram) -> Option<Vec<u8>> {
        let mut buf = vec![0; 2048];
        let n = fd.recv(&mut buf).ok()?;
        buf.truncate(n);
        Some(buf)
    }

    #[test]
    fn route_broker_filters_groups_updates_mask_and_prunes_closed_peers() {
        const NS_ROOT: u64 = 0xF000_0006;
        let mut broker = RouteBroker::new();
        let (r_addr, w_addr) = dgram_pair();
        let (r_link, w_link) = dgram_pair();

        let id_addr = broker
            .subscribe(0, RTMGRP_IPV4_IFADDR, NS_ROOT, Some(w_addr))
            .unwrap();
        let id_link = broker
            .subscribe(0, RTMGRP_LINK, NS_ROOT, Some(w_link))
            .unwrap();
        assert!(id_addr > 0 && id_link > 0 && id_addr != id_link);
        assert_eq!(broker.subscriber_count(), 2);

        let pkt_addr = [0x24u8, 0, 0, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(broker.broadcast(NS_ROOT, RTMGRP_IPV4_IFADDR, &pkt_addr), 1);
        assert_eq!(recv_nonblock(&r_addr).as_deref(), Some(&pkt_addr[..]));
        assert_eq!(recv_nonblock(&r_link), None);

        // Update link subscriber via NETLINK_ADD_MEMBERSHIP path (no new fd needed).
        assert_eq!(
            broker
                .subscribe(id_link, RTMGRP_LINK | RTMGRP_IPV4_IFADDR, NS_ROOT, None)
                .unwrap(),
            id_link
        );
        assert_eq!(broker.broadcast(NS_ROOT, RTMGRP_IPV4_IFADDR, &pkt_addr), 2);
        assert_eq!(recv_nonblock(&r_addr).as_deref(), Some(&pkt_addr[..]));
        assert_eq!(recv_nonblock(&r_link).as_deref(), Some(&pkt_addr[..]));

        // Closing one read end prunes that subscriber on the next matching broadcast.
        drop(r_addr);
        assert_eq!(broker.broadcast(NS_ROOT, RTMGRP_IPV4_IFADDR, &pkt_addr), 1);
        assert_eq!(broker.subscriber_count(), 1);
        assert_eq!(recv_nonblock(&r_link).as_deref(), Some(&pkt_addr[..]));

        // Dropping all memberships removes the remaining subscriber cleanly.
        assert_eq!(broker.subscribe(id_link, 0, NS_ROOT, None).unwrap(), 0);
        assert_eq!(broker.subscriber_count(), 0);
    }

    #[test]
    fn route_broker_isolates_broadcasts_by_net_ns() {
        const NS_ROOT: u64 = 0xF000_0006;
        const NS_ISOLATED: u64 = 0xF000_0105;
        let mut broker = RouteBroker::new();
        let (r_root, w_root) = dgram_pair();
        let (r_iso, w_iso) = dgram_pair();

        let _id_root = broker
            .subscribe(0, RTMGRP_IPV4_IFADDR, NS_ROOT, Some(w_root))
            .unwrap();
        let _id_iso = broker
            .subscribe(0, RTMGRP_IPV4_IFADDR, NS_ISOLATED, Some(w_iso))
            .unwrap();

        let pkt = [0x24u8, 0, 0, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(broker.broadcast(NS_ROOT, RTMGRP_IPV4_IFADDR, &pkt), 1);
        assert_eq!(recv_nonblock(&r_root).as_deref(), Some(&pkt[..]));
        assert_eq!(recv_nonblock(&r_iso), None);

        assert_eq!(broker.broadcast(NS_ISOLATED, RTMGRP_IPV4_IFADDR, &pkt), 1);
        assert_eq!(recv_nonblock(&r_iso).as_deref(), Some(&pkt[..]));
        assert_eq!(recv_nonblock(&r_root), None);
    }
}
