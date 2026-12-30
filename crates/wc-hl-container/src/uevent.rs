//! Virtual `NETLINK_KOBJECT_UEVENT` hotplug broadcaster (`UeventBroker`) for
//! `wc-hl-manager`.
//!
//! Guest processes subscribing to `NETLINK_KOBJECT_UEVENT` (`nl_groups = 1`
//! for kernel uevents or `nl_groups = 2` for `libudev` / `sd-device` monitor
//! packets) call `OP_UEVENT_SUBSCRIBE` and receive the read end of a
//! non-blocking `AF_UNIX` `SOCK_DGRAM` socketpair. [`UeventBroker::broadcast_uevent`]
//! broadcasts generic kernel + `libudev` (`0xfeedcafe` MurmurHash2) uevents for
//! `drm`, `power_supply` (`AC`, `BAT0`), `backlight` (`apple-panel-bl`), and
//! `input` (`event2`, `event3`), with [`UeventBroker::broadcast_drm_hotplug`] as
//! a thin wrapper for `/dev/dri/card0` hotplugs.

#![forbid(unsafe_code)]

use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::UnixDatagram;

use crate::daemon::QuotaOwner;

/// Netlink multicast group bit for raw kernel uevents (`UDEV_MONITOR_KERNEL`).
pub const UEVENT_GROUP_KERNEL: u32 = 1;
/// Netlink multicast group bit for `libudev` / `sd-device` uevents (`UDEV_MONITOR_UDEV`).
pub const UEVENT_GROUP_UDEV: u32 = 2;

/// Network-byte-order magic in `struct udev_monitor_netlink_header`.
pub const UDEV_MONITOR_MAGIC: u32 = 0xfeed_cafe;

/// Fixed 40-byte `struct udev_monitor_netlink_header` size.
pub const UDEV_MONITOR_HEADER_SIZE: usize = 40;

const DRM_CARD0_DEVPATH: &str = "/devices/pci0000:00/0000:00:02.0/drm/card0";
pub const MAX_UEVENT_SUBSCRIBERS: usize = 256;
pub const ROOT_RESERVED_UEVENT_SUBS: usize = 32;
pub const MAX_UNPRIV_UEVENT_SUBS_PER_OWNER: usize = 32;

struct Subscriber {
    id: u64,
    write_fd: OwnedFd,
    nl_groups: u32,
    owner: QuotaOwner,
}

/// Broadcasts virtual kernel / `libudev` hotplug uevents to subscribed guest
/// netlink sockets.
pub struct UeventBroker {
    subscribers: Vec<Subscriber>,
    next_id: u64,
    seqnum: u64,
}

impl Default for UeventBroker {
    fn default() -> Self {
        Self::new()
    }
}

/// MurmurHash2 (32-bit, seed 0) matching systemd's `murmur_hash2` used by
/// `libudev` / `sd-device` netlink socket filters.
pub fn murmur_hash2(data: &[u8], seed: u32) -> u32 {
    const M: u32 = 0x5bd1_e995;
    const R: u32 = 24;

    let mut h: u32 = seed ^ (data.len() as u32);
    let mut chunks = data.chunks_exact(4);
    for chunk in &mut chunks {
        let mut k = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        k = k.wrapping_mul(M);
        k ^= k >> R;
        k = k.wrapping_mul(M);
        h = h.wrapping_mul(M);
        h ^= k;
    }

    let rem = chunks.remainder();
    if rem.len() == 3 {
        h ^= u32::from(rem[2]) << 16;
    }
    if rem.len() >= 2 {
        h ^= u32::from(rem[1]) << 8;
    }
    if !rem.is_empty() {
        h ^= u32::from(rem[0]);
        h = h.wrapping_mul(M);
    }

    h ^= h >> 13;
    h = h.wrapping_mul(M);
    h ^= h >> 15;
    h
}

/// 64-bit bloom filter bitmask matching systemd's `string_bloom64` for udev
/// tag matching (`filter_tag_bloom_hi` / `filter_tag_bloom_lo`).
pub fn udev_string_bloom64(tag: &str) -> u64 {
    let hash = murmur_hash2(tag.as_bytes(), 0);
    let mut bits = 0u64;
    bits |= 1u64 << (hash & 63);
    bits |= 1u64 << ((hash >> 6) & 63);
    bits |= 1u64 << ((hash >> 12) & 63);
    bits |= 1u64 << ((hash >> 18) & 63);
    bits
}

fn is_udev_only_prop(key: &str) -> bool {
    matches!(key, "TAGS" | "CURRENT_TAGS" | "UDEV_DATABASE_VERSION") || key.starts_with("ID_")
}

fn is_reserved_core_prop(key: &str) -> bool {
    matches!(key, "ACTION" | "DEVPATH" | "SUBSYSTEM" | "SEQNUM")
}

/// Build a raw kernel ASCII `NETLINK_KOBJECT_UEVENT` datagram.
pub fn build_kernel_uevent_datagram(
    action: &str,
    devpath: &str,
    subsystem: &str,
    extra_props: &[(&str, &str)],
    seqnum: u64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(action.as_bytes());
    out.push(b'@');
    out.extend_from_slice(devpath.as_bytes());
    out.push(0);

    for (k, v) in [
        ("ACTION", action),
        ("DEVPATH", devpath),
        ("SUBSYSTEM", subsystem),
    ] {
        out.extend_from_slice(k.as_bytes());
        out.push(b'=');
        out.extend_from_slice(v.as_bytes());
        out.push(0);
    }

    for &(k, v) in extra_props {
        if is_reserved_core_prop(k) || is_udev_only_prop(k) {
            continue;
        }
        let val = if k == "DEVNAME" {
            v.strip_prefix("/dev/").unwrap_or(v)
        } else {
            v
        };
        out.extend_from_slice(k.as_bytes());
        out.push(b'=');
        out.extend_from_slice(val.as_bytes());
        out.push(0);
    }

    let seq = format!("SEQNUM={seqnum}");
    out.extend_from_slice(seq.as_bytes());
    out.push(0);
    out
}

/// Build a 40-byte `libudev` (`0xfeedcafe` MurmurHash2) monitor datagram.
pub fn build_udev_uevent_datagram(
    action: &str,
    devpath: &str,
    subsystem: &str,
    extra_props: &[(&str, &str)],
    seqnum: u64,
) -> Vec<u8> {
    let mut props = Vec::with_capacity(320);
    // systemd 261 device_update_properties_bufs() prefixes the database
    // version before the device properties. Version 1 includes CURRENT_TAGS.
    props.extend_from_slice(b"UDEV_DATABASE_VERSION=1\0");
    for (k, v) in [
        ("ACTION", action),
        ("DEVPATH", devpath),
        ("SUBSYSTEM", subsystem),
    ] {
        props.extend_from_slice(k.as_bytes());
        props.push(b'=');
        props.extend_from_slice(v.as_bytes());
        props.push(0);
    }

    let mut devtype: Option<&str> = None;
    let mut tag_bloom: u64 = 0;

    for &(k, v) in extra_props {
        if is_reserved_core_prop(k) || k == "UDEV_DATABASE_VERSION" {
            continue;
        }
        if k == "DEVTYPE" {
            devtype = Some(v);
        }
        if k == "TAGS" || k == "CURRENT_TAGS" {
            for tag in v.split(':').filter(|t| !t.is_empty()) {
                tag_bloom |= udev_string_bloom64(tag);
            }
        }
        props.extend_from_slice(k.as_bytes());
        props.push(b'=');
        if k == "DEVNAME" && !v.starts_with('/') {
            props.extend_from_slice(b"/dev/");
        }
        props.extend_from_slice(v.as_bytes());
        props.push(0);
    }

    let seq = format!("SEQNUM={seqnum}");
    props.extend_from_slice(seq.as_bytes());
    props.push(0);

    let subsystem_hash = murmur_hash2(subsystem.as_bytes(), 0);
    let devtype_hash = devtype.map_or(0, |dt| murmur_hash2(dt.as_bytes(), 0));
    let tag_bloom_hi = (tag_bloom >> 32) as u32;
    let tag_bloom_lo = (tag_bloom & 0xffff_ffff) as u32;

    let mut msg = Vec::with_capacity(UDEV_MONITOR_HEADER_SIZE + props.len());
    // 0..8: prefix "libudev\0"
    msg.extend_from_slice(b"libudev\0");
    // 8..12: magic (network byte order)
    msg.extend_from_slice(&UDEV_MONITOR_MAGIC.to_be_bytes());
    // 12..16: header_size (host/guest little-endian)
    msg.extend_from_slice(&(UDEV_MONITOR_HEADER_SIZE as u32).to_le_bytes());
    // 16..20: properties_off
    msg.extend_from_slice(&(UDEV_MONITOR_HEADER_SIZE as u32).to_le_bytes());
    // 20..24: properties_len
    msg.extend_from_slice(&(props.len() as u32).to_le_bytes());
    // 24..28: filter_subsystem_hash (network byte order)
    msg.extend_from_slice(&subsystem_hash.to_be_bytes());
    // 28..32: filter_devtype_hash (network byte order)
    msg.extend_from_slice(&devtype_hash.to_be_bytes());
    // 32..36: filter_tag_bloom_hi (network byte order)
    msg.extend_from_slice(&tag_bloom_hi.to_be_bytes());
    // 36..40: filter_tag_bloom_lo (network byte order)
    msg.extend_from_slice(&tag_bloom_lo.to_be_bytes());
    debug_assert_eq!(msg.len(), UDEV_MONITOR_HEADER_SIZE);
    msg.extend_from_slice(&props);
    msg
}

pub(crate) fn send_datagram(fd: &OwnedFd, payload: &[u8]) -> Result<(), i32> {
    wc_unix_ipc::send_with_fds(fd.as_fd(), payload, &[])
        .map(|_| ())
        .map_err(|err| err.raw_os_error().unwrap_or(libc::EIO))
}

pub(crate) fn is_disconnected_errno(err: i32) -> bool {
    matches!(
        err,
        libc::EPIPE | libc::ECONNRESET | libc::ECONNREFUSED | libc::ENOTCONN | libc::EBADF
    )
}

pub(crate) fn is_peer_closed(fd: &OwnedFd) -> bool {
    let mut pfd = [wc_unix_ipc::PollEntry::new(fd.as_fd(), 0)];
    match wc_unix_ipc::poll_fds(&mut pfd, 0) {
        Ok(_) => (pfd[0].revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0,
        Err(_) => false,
    }
}

impl UeventBroker {
    pub fn new() -> Self {
        Self {
            subscribers: Vec::new(),
            next_id: 1,
            seqnum: 1,
        }
    }

    /// Number of currently registered netlink uevent subscribers.
    pub fn subscriber_count(&self) -> usize {
        self.subscribers.len()
    }

    /// Drop subscribers whose peer read socket has already closed.
    pub fn prune_closed(&mut self) {
        self.subscribers.retain(|sub| !is_peer_closed(&sub.write_fd));
    }

    /// Active fallback probe used only when the subscriber table hits
    /// `MAX_UEVENT_SUBSCRIBERS`: `AF_UNIX` `SOCK_DGRAM` socketpairs on Linux do
    /// not report `POLLHUP`/`POLLERR` on peer close until a non-blocking send
    /// is attempted.
    fn prune_dead_by_probe(&mut self) {
        self.subscribers.retain(|sub| {
            !matches!(send_datagram(&sub.write_fd, &[]), Err(e) if is_disconnected_errno(e))
        });
    }

    /// Unregister and close a subscriber by its assigned ID.
    pub fn unsubscribe(&mut self, id: u64) {
        if let Some(pos) = self.subscribers.iter().position(|s| s.id == id) {
            self.subscribers.swap_remove(pos);
        }
    }

    /// Register a new `NETLINK_KOBJECT_UEVENT` subscriber for `nl_groups`,
    /// returning `(subscriber_id, read_fd)`.
    pub fn subscribe_with_id(&mut self, nl_groups: u32) -> Result<(u64, OwnedFd), i32> {
        self.subscribe_with_owner(nl_groups, QuotaOwner::Privileged)
    }

    /// Register a new `NETLINK_KOBJECT_UEVENT` subscriber for `nl_groups` under
    /// `owner`, reserving `ROOT_RESERVED_UEVENT_SUBS` slots for privileged
    /// callers and enforcing `MAX_UNPRIV_UEVENT_SUBS_PER_OWNER` per owner.
    pub fn subscribe_with_owner(
        &mut self,
        nl_groups: u32,
        owner: QuotaOwner,
    ) -> Result<(u64, OwnedFd), i32> {
        self.prune_closed();
        let global_cap = if owner == QuotaOwner::Privileged {
            MAX_UEVENT_SUBSCRIBERS
        } else {
            MAX_UEVENT_SUBSCRIBERS.saturating_sub(ROOT_RESERVED_UEVENT_SUBS)
        };
        let over_owner = owner != QuotaOwner::Privileged
            && self.subscribers.iter().filter(|s| s.owner == owner).count()
                >= MAX_UNPRIV_UEVENT_SUBS_PER_OWNER;
        if self.subscribers.len() >= global_cap || over_owner {
            self.prune_dead_by_probe();
        }
        if self.subscribers.len() >= global_cap {
            return Err(-libc::EMFILE);
        }
        if owner != QuotaOwner::Privileged
            && self.subscribers.iter().filter(|s| s.owner == owner).count()
                >= MAX_UNPRIV_UEVENT_SUBS_PER_OWNER
        {
            return Err(-libc::EMFILE);
        }
        let (read_fd, write_fd) =
            UnixDatagram::pair().map_err(|e| -e.raw_os_error().unwrap_or(libc::EMFILE))?;
        for socket in [&read_fd, &write_fd] {
            socket
                .set_nonblocking(true)
                .map_err(|e| -e.raw_os_error().unwrap_or(libc::EIO))?;
        }

        crate::protocol::tune_datagram(&write_fd, true);
        crate::protocol::tune_datagram(&read_fd, false);

        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        self.subscribers.push(Subscriber {
            id,
            write_fd: write_fd.into(),
            nl_groups,
            owner,
        });
        Ok((id, read_fd.into()))
    }

    /// Register a new `NETLINK_KOBJECT_UEVENT` subscriber for `nl_groups`.
    ///
    /// Returns the non-blocking `AF_UNIX` `SOCK_DGRAM` read end that receives
    /// broadcast hotplug datagrams.
    pub fn subscribe(&mut self, nl_groups: u32) -> Result<OwnedFd, i32> {
        self.subscribe_with_id(nl_groups).map(|(_, fd)| fd)
    }

    /// Broadcast an arbitrary `action`/`devpath`/`subsystem` uevent with
    /// `extra_props` to all matching subscribers (`nl_groups & 1` receives
    /// kernel ASCII format; explicit `nl_groups & 2` receives the 40-byte
    /// `libudev` `0xfeedcafe` header with MurmurHash2 subsystem/devtype/tag
    /// hashes). Prunes subscribers whose peer has closed.
    ///
    /// Returns the number of datagrams successfully queued.
    pub fn broadcast_uevent(
        &mut self,
        action: &str,
        devpath: &str,
        subsystem: &str,
        extra_props: &[(&str, &str)],
    ) -> usize {
        if self.subscribers.is_empty() {
            return 0;
        }
        let seq = self.seqnum;
        self.seqnum = self.seqnum.wrapping_add(1).max(1);

        let kernel_msg = build_kernel_uevent_datagram(action, devpath, subsystem, extra_props, seq);
        let udev_msg = build_udev_uevent_datagram(action, devpath, subsystem, extra_props, seq);

        let mut delivered = 0usize;
        self.subscribers.retain(|sub| {
            let fd = &sub.write_fd;
            if (sub.nl_groups & UEVENT_GROUP_KERNEL) != 0 {
                match send_datagram(fd, &kernel_msg) {
                    Ok(()) => delivered += 1,
                    Err(e) if is_disconnected_errno(e) => return false,
                    Err(_) => {}
                }
            }
            // Only send binary libudev frames to explicit udev subscribers
            // (groups 2 or 3). Wildcard kernel listeners such as Android netd
            // and vold bind with nl_groups = 0xffffffff and expect ASCII
            // kernel uevents only.
            let wants_udev = (sub.nl_groups & UEVENT_GROUP_UDEV) != 0
                && (sub.nl_groups & !(UEVENT_GROUP_KERNEL | UEVENT_GROUP_UDEV)) == 0;
            if wants_udev {
                match send_datagram(fd, &udev_msg) {
                    Ok(()) => delivered += 1,
                    Err(e) if is_disconnected_errno(e) => return false,
                    Err(_) => {}
                }
            }
            true
        });
        delivered
    }

    /// Broadcast a `/dev/dri/card0` `HOTPLUG=1` `change` uevent to all
    /// matching subscribers. Thin wrapper over [`Self::broadcast_uevent`].
    pub fn broadcast_drm_hotplug(&mut self) -> usize {
        self.broadcast_uevent(
            "change",
            DRM_CARD0_DEVPATH,
            "drm",
            &[
                ("DEVNAME", "/dev/dri/card0"),
                ("DEVTYPE", "drm_minor"),
                ("MAJOR", "226"),
                ("MINOR", "0"),
                ("HOTPLUG", "1"),
                ("ID_SEAT", "seat0"),
                ("TAGS", ":seat:master-of-seat:"),
                ("CURRENT_TAGS", ":seat:master-of-seat:"),
            ],
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn recv_dgram(fd: &OwnedFd) -> Vec<u8> {
        let mut buf = vec![0; 4096];
        let (n, _) = wc_unix_ipc::recv_with_fds(fd.as_fd(), &mut buf, 0).unwrap();
        assert!(n > 0);
        buf.truncate(n);
        buf
    }

    #[test]
    fn uevent_drm_matches_systemd_261_monitor_wire_format() {
        let mut broker = UeventBroker::new();
        let fd = broker.subscribe(UEVENT_GROUP_UDEV).unwrap();
        assert_eq!(broker.broadcast_drm_hotplug(), 1);

        // Independent vectors from libudev 261.3 MurmurHash2(str, strlen(str), 0).
        // Sizes are native little-endian, magic, hashes and bloom are big-endian.
        let expected = b"libudev\0\xfe\xed\xca\xfe\x28\0\0\0\x28\0\0\0\x01\x01\0\0\
            \x16\x66\x41\x79\x1c\xa6\x54\x1e\x02\x1a\x01\x08\x00\x40\x00\x01\
            UDEV_DATABASE_VERSION=1\0ACTION=change\0\
            DEVPATH=/devices/pci0000:00/0000:00:02.0/drm/card0\0SUBSYSTEM=drm\0\
            DEVNAME=/dev/dri/card0\0DEVTYPE=drm_minor\0MAJOR=226\0MINOR=0\0\
            HOTPLUG=1\0ID_SEAT=seat0\0TAGS=:seat:master-of-seat:\0\
            CURRENT_TAGS=:seat:master-of-seat:\0SEQNUM=1\0";
        assert_eq!(recv_dgram(&fd).as_slice(), expected);
    }

    #[test]
    fn uevent_broadcasts_kernel_and_libudev_hotplug_and_prunes_closed() {
        let mut broker = UeventBroker::new();
        let kfd = broker.subscribe(UEVENT_GROUP_KERNEL).unwrap();
        let ufd = broker.subscribe(UEVENT_GROUP_UDEV).unwrap();
        assert_eq!(broker.subscriber_count(), 2);

        assert_eq!(broker.broadcast_drm_hotplug(), 2);

        let kmsg = recv_dgram(&kfd);
        let ktext = String::from_utf8_lossy(&kmsg);
        assert!(ktext.starts_with("change@/devices/pci0000:00/0000:00:02.0/drm/card0\0"));
        assert!(ktext.contains("ACTION=change\0"));
        assert!(ktext.contains("SUBSYSTEM=drm\0"));
        assert!(ktext.contains("DEVNAME=dri/card0\0"));
        assert!(ktext.contains("DEVTYPE=drm_minor\0"));
        assert!(ktext.contains("MAJOR=226\0"));
        assert!(ktext.contains("MINOR=0\0"));
        assert!(ktext.contains("HOTPLUG=1\0"));
        assert!(ktext.contains("SEQNUM=1\0"));

        let umsg = recv_dgram(&ufd);
        assert!(umsg.len() > UDEV_MONITOR_HEADER_SIZE);
        assert_eq!(&umsg[0..8], b"libudev\0");
        assert_eq!(
            u32::from_be_bytes(umsg[8..12].try_into().unwrap()),
            UDEV_MONITOR_MAGIC
        );
        assert_eq!(u32::from_le_bytes(umsg[12..16].try_into().unwrap()), 40);
        assert_eq!(u32::from_le_bytes(umsg[16..20].try_into().unwrap()), 40);
        let props_len = u32::from_le_bytes(umsg[20..24].try_into().unwrap()) as usize;
        assert_eq!(UDEV_MONITOR_HEADER_SIZE + props_len, umsg.len());
        assert_eq!(
            u32::from_be_bytes(umsg[24..28].try_into().unwrap()),
            murmur_hash2(b"drm", 0)
        );
        assert_eq!(
            u32::from_be_bytes(umsg[28..32].try_into().unwrap()),
            murmur_hash2(b"drm_minor", 0)
        );
        let expected_bloom = udev_string_bloom64("seat") | udev_string_bloom64("master-of-seat");
        assert_eq!(
            u32::from_be_bytes(umsg[32..36].try_into().unwrap()),
            (expected_bloom >> 32) as u32
        );
        assert_eq!(
            u32::from_be_bytes(umsg[36..40].try_into().unwrap()),
            (expected_bloom & 0xffff_ffff) as u32
        );
        let props = String::from_utf8_lossy(&umsg[40..]);
        assert!(props.contains("ACTION=change\0"));
        assert!(props.contains("DEVNAME=/dev/dri/card0\0"));
        assert!(props.contains("HOTPLUG=1\0"));
        assert!(props.contains("ID_SEAT=seat0\0"));
        assert!(props.contains("TAGS=:seat:master-of-seat:\0"));
        assert!(props.contains("CURRENT_TAGS=:seat:master-of-seat:\0"));

        // Dropping kfd causes the next broadcast to prune it cleanly.
        drop(kfd);
        assert_eq!(broker.broadcast_drm_hotplug(), 1);
        assert_eq!(broker.subscriber_count(), 1);
        let umsg2 = recv_dgram(&ufd);
        let props2 = String::from_utf8_lossy(&umsg2[40..]);
        assert!(props2.contains("SEQNUM=2\0"));
    }

    #[test]
    fn wildcard_android_netlink_listener_receives_only_kernel_uevents() {
        let mut broker = UeventBroker::new();
        // Android netd/vold bind NETLINK_KOBJECT_UEVENT with nl_groups = 0xffffffff.
        let wild = broker.subscribe(u32::MAX).unwrap();
        let udev = broker.subscribe(UEVENT_GROUP_UDEV).unwrap();
        let both = broker
            .subscribe(UEVENT_GROUP_KERNEL | UEVENT_GROUP_UDEV)
            .unwrap();

        // 1 (wild kernel) + 1 (udev) + 2 (both kernel + udev) = 4 datagrams.
        assert_eq!(broker.broadcast_drm_hotplug(), 4);

        let wmsg = recv_dgram(&wild);
        assert!(!wmsg.starts_with(b"libudev\0"));
        assert!(String::from_utf8_lossy(&wmsg).contains("ACTION=change\0"));

        // Ensure no second binary libudev frame was queued to the wildcard listener.
        let mut extra = [0u8; 64];
        let err = wc_unix_ipc::recv_with_fds(wild.as_fd(), &mut extra, 0).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock);

        let umsg = recv_dgram(&udev);
        assert!(umsg.starts_with(b"libudev\0"));

        let b1 = recv_dgram(&both);
        let b2 = recv_dgram(&both);
        assert!(String::from_utf8_lossy(&b1).contains("ACTION=change\0"));
        assert!(b2.starts_with(b"libudev\0"));
    }

    #[test]
    fn uevent_broadcast_power_supply_and_backlight_and_input_hashes() {
        let mut broker = UeventBroker::new();
        let kfd = broker.subscribe(UEVENT_GROUP_KERNEL).unwrap();
        let ufd = broker.subscribe(UEVENT_GROUP_UDEV).unwrap();

        // 1. power_supply (BAT0)
        let delivered = broker.broadcast_uevent(
            "change",
            "/devices/LNXSYSTM:00/LNXSYBUS:00/PNP0C0A:00/power_supply/BAT0",
            "power_supply",
            &[
                ("DEVTYPE", "power_supply"),
                ("POWER_SUPPLY_NAME", "BAT0"),
                ("POWER_SUPPLY_STATUS", "Discharging"),
                ("POWER_SUPPLY_CAPACITY", "82"),
            ],
        );
        assert_eq!(delivered, 2);

        let kmsg = recv_dgram(&kfd);
        let ktext = String::from_utf8_lossy(&kmsg);
        assert!(
            ktext.starts_with(
                "change@/devices/LNXSYSTM:00/LNXSYBUS:00/PNP0C0A:00/power_supply/BAT0\0"
            )
        );
        assert!(ktext.contains("SUBSYSTEM=power_supply\0"));
        assert!(ktext.contains("POWER_SUPPLY_NAME=BAT0\0"));
        assert!(ktext.contains("POWER_SUPPLY_CAPACITY=82\0"));
        assert!(ktext.contains("SEQNUM=1\0"));

        let umsg = recv_dgram(&ufd);
        assert_eq!(&umsg[0..8], b"libudev\0");
        assert_eq!(
            u32::from_be_bytes(umsg[8..12].try_into().unwrap()),
            UDEV_MONITOR_MAGIC
        );
        assert_eq!(
            u32::from_be_bytes(umsg[24..28].try_into().unwrap()),
            murmur_hash2(b"power_supply", 0)
        );
        assert_eq!(
            u32::from_be_bytes(umsg[28..32].try_into().unwrap()),
            murmur_hash2(b"power_supply", 0)
        );
        assert_eq!(u32::from_be_bytes(umsg[32..36].try_into().unwrap()), 0);
        assert_eq!(u32::from_be_bytes(umsg[36..40].try_into().unwrap()), 0);
        let uprops = String::from_utf8_lossy(&umsg[40..]);
        assert!(uprops.contains("POWER_SUPPLY_STATUS=Discharging\0"));

        // 2. backlight (apple-panel-bl)
        let delivered = broker.broadcast_uevent(
            "change",
            "/devices/virtual/backlight/apple-panel-bl",
            "backlight",
            &[("TAGS", ":seat:"), ("CURRENT_TAGS", ":seat:")],
        );
        assert_eq!(delivered, 2);

        let kmsg = recv_dgram(&kfd);
        let ktext = String::from_utf8_lossy(&kmsg);
        assert!(ktext.starts_with("change@/devices/virtual/backlight/apple-panel-bl\0"));
        assert!(ktext.contains("SUBSYSTEM=backlight\0"));
        assert!(!ktext.contains("TAGS="));

        let umsg = recv_dgram(&ufd);
        assert_eq!(
            u32::from_be_bytes(umsg[24..28].try_into().unwrap()),
            murmur_hash2(b"backlight", 0)
        );
        assert_eq!(u32::from_be_bytes(umsg[28..32].try_into().unwrap()), 0);
        let seat_bloom = udev_string_bloom64("seat");
        assert_eq!(
            u32::from_be_bytes(umsg[32..36].try_into().unwrap()),
            (seat_bloom >> 32) as u32
        );
        assert_eq!(
            u32::from_be_bytes(umsg[36..40].try_into().unwrap()),
            (seat_bloom & 0xffff_ffff) as u32
        );

        // 3. input (event2 touchpad) verifies DEVNAME normalization
        let delivered = broker.broadcast_uevent(
            "add",
            "/devices/virtual/input/input2/event2",
            "input",
            &[
                ("DEVNAME", "/dev/input/event2"),
                ("MAJOR", "13"),
                ("MINOR", "66"),
                ("TAGS", ":seat:power-switch:"),
            ],
        );
        assert_eq!(delivered, 2);

        let kmsg = recv_dgram(&kfd);
        let ktext = String::from_utf8_lossy(&kmsg);
        assert!(ktext.contains("DEVNAME=input/event2\0"));
        let umsg = recv_dgram(&ufd);
        assert_eq!(
            u32::from_be_bytes(umsg[24..28].try_into().unwrap()),
            murmur_hash2(b"input", 0)
        );
        let expected_bloom = udev_string_bloom64("seat") | udev_string_bloom64("power-switch");
        assert_eq!(
            u32::from_be_bytes(umsg[32..36].try_into().unwrap()),
            (expected_bloom >> 32) as u32
        );
        assert_eq!(
            u32::from_be_bytes(umsg[36..40].try_into().unwrap()),
            (expected_bloom & 0xffff_ffff) as u32
        );
        assert!(String::from_utf8_lossy(&umsg[40..]).contains("DEVNAME=/dev/input/event2\0"));
    }
}
