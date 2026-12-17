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

use std::io;
use std::os::fd::{AsRawFd, OwnedFd};

use crate::drm::set_nonblock_cloexec;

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

struct RouteSubscriber {
    id: u64,
    write_fd: OwnedFd,
    nl_groups: u32,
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

fn send_datagram(fd: i32, payload: &[u8]) -> Result<(), i32> {
    #[cfg(target_os = "linux")]
    let flags = libc::MSG_NOSIGNAL;
    #[cfg(not(target_os = "linux"))]
    let flags = 0;

    loop {
        // SAFETY: valid fd and readable payload slice.
        let n = unsafe { libc::send(fd, payload.as_ptr().cast(), payload.len(), flags) };
        if n >= 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO);
        if err == libc::EINTR {
            continue;
        }
        return Err(err);
    }
}

fn is_disconnected_errno(err: i32) -> bool {
    matches!(
        err,
        libc::EPIPE | libc::ECONNRESET | libc::ECONNREFUSED | libc::ENOTCONN | libc::EBADF
    )
}

fn configure_write_fd(fd: i32) -> Result<(), i32> {
    set_nonblock_cloexec(fd).map_err(|e| -e.raw_os_error().unwrap_or(libc::EIO))?;
    let buf_sz: libc::c_int = 65536;
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_SNDBUF,
            (&buf_sz as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
    #[cfg(target_os = "macos")]
    unsafe {
        let one: libc::c_int = 1;
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_NOSIGPIPE,
            (&one as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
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

    /// Register a new `NETLINK_ROUTE` subscriber (`sub_id == 0`) or update an
    /// existing subscriber's `nl_groups` mask (`sub_id != 0`).
    ///
    /// Updating with `nl_groups == 0` removes the subscription and returns `0`.
    pub fn subscribe(
        &mut self,
        sub_id: u64,
        nl_groups: u32,
        write_fd: Option<OwnedFd>,
    ) -> Result<u64, i32> {
        if sub_id != 0 {
            if let Some(idx) = self.subscribers.iter().position(|s| s.id == sub_id) {
                if nl_groups == 0 {
                    self.subscribers.swap_remove(idx);
                    return Ok(0);
                }
                if let Some(fd) = write_fd {
                    configure_write_fd(fd.as_raw_fd())?;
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
        let fd = write_fd.ok_or(-libc::EINVAL)?;
        configure_write_fd(fd.as_raw_fd())?;
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        self.subscribers.push(RouteSubscriber {
            id,
            write_fd: fd,
            nl_groups,
        });
        Ok(id)
    }

    /// Broadcast a raw `NETLINK_ROUTE` datagram to every subscriber whose
    /// `nl_groups` mask includes `group_bit`, pruning subscribers whose peer
    /// socket has closed.
    pub fn broadcast(&mut self, group_bit: u32, payload: &[u8]) -> usize {
        if group_bit == 0 || payload.is_empty() || self.subscribers.is_empty() {
            return 0;
        }
        let mut delivered = 0usize;
        self.subscribers.retain(|sub| {
            if (sub.nl_groups & group_bit) == 0 {
                return true;
            }
            match send_datagram(sub.write_fd.as_raw_fd(), payload) {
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
    use std::os::fd::FromRawFd;

    fn dgram_pair() -> (OwnedFd, OwnedFd) {
        let mut fds = [-1i32; 2];
        assert_eq!(
            unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, fds.as_mut_ptr()) },
            0
        );
        unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
    }

    fn recv_nonblock(fd: i32) -> Option<Vec<u8>> {
        let mut buf = vec![0u8; 2048];
        let n = unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), libc::MSG_DONTWAIT) };
        if n > 0 {
            buf.truncate(n as usize);
            Some(buf)
        } else {
            None
        }
    }

    #[test]
    fn route_broker_filters_groups_updates_mask_and_prunes_closed_peers() {
        let mut broker = RouteBroker::new();
        let (r_addr, w_addr) = dgram_pair();
        let (r_link, w_link) = dgram_pair();

        let id_addr = broker
            .subscribe(0, RTMGRP_IPV4_IFADDR, Some(w_addr))
            .unwrap();
        let id_link = broker.subscribe(0, RTMGRP_LINK, Some(w_link)).unwrap();
        assert!(id_addr > 0 && id_link > 0 && id_addr != id_link);
        assert_eq!(broker.subscriber_count(), 2);

        let pkt_addr = [0x24u8, 0, 0, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(broker.broadcast(RTMGRP_IPV4_IFADDR, &pkt_addr), 1);
        assert_eq!(recv_nonblock(r_addr.as_raw_fd()).as_deref(), Some(&pkt_addr[..]));
        assert_eq!(recv_nonblock(r_link.as_raw_fd()), None);

        // Update link subscriber via NETLINK_ADD_MEMBERSHIP path (no new fd needed).
        assert_eq!(
            broker
                .subscribe(id_link, RTMGRP_LINK | RTMGRP_IPV4_IFADDR, None)
                .unwrap(),
            id_link
        );
        assert_eq!(broker.broadcast(RTMGRP_IPV4_IFADDR, &pkt_addr), 2);
        assert_eq!(recv_nonblock(r_addr.as_raw_fd()).as_deref(), Some(&pkt_addr[..]));
        assert_eq!(recv_nonblock(r_link.as_raw_fd()).as_deref(), Some(&pkt_addr[..]));

        // Closing one read end prunes that subscriber on the next matching broadcast.
        drop(r_addr);
        assert_eq!(broker.broadcast(RTMGRP_IPV4_IFADDR, &pkt_addr), 1);
        assert_eq!(broker.subscriber_count(), 1);
        assert_eq!(recv_nonblock(r_link.as_raw_fd()).as_deref(), Some(&pkt_addr[..]));

        // Dropping all memberships removes the remaining subscriber cleanly.
        assert_eq!(broker.subscribe(id_link, 0, None).unwrap(), 0);
        assert_eq!(broker.subscriber_count(), 0);
    }
}
