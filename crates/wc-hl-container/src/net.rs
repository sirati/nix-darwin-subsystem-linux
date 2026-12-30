//! The manager owns the pathname. The sandboxed broker only sees its inherited
//! stream. One request per connection avoids interleaving across fork/exec.
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, Read, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    os::{
        fd::{AsFd, OwnedFd},
        unix::{
            fs::{FileTypeExt, PermissionsExt},
            net::{UnixListener, UnixStream},
        },
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use crate::daemon::{ContainerProcAuth, ContainerProcInfo, NetPeerAuth};
use wc_unix_ipc::{current_euid, get_peer_cred, recv_with_fds, send_with_fds, verify_same_uid};

const MAX_CONCURRENT_NET_CLIENTS: usize = 64;
const CLIENT_IO_TIMEOUT: Duration = Duration::from_millis(650);
const CLIENT_REQUEST_DEADLINE: Duration = Duration::from_secs(2);
const DEAD_OWNER_SWEEP_INTERVAL: Duration = Duration::from_millis(250);
const DEAD_OWNER_SWEEP_ENTRY_THRESHOLD: usize = 32;
// Mirror `wc_net_core::vswitch::MAX_NAMESPACES` (1024 including root ns 0) and
// reserve half of the table for initial-userns root (e.g. Podman) while capping
// each non-initial `user_ns` so unprivileged CLONE_NEWUSER guests cannot exhaust
// the global broker namespace table.
const MAX_BROKER_NAMESPACES: usize = 1024;
const MAX_NON_INIT_USER_NS_NAMESPACES_TOTAL: usize = MAX_BROKER_NAMESPACES / 2;
const MAX_NAMESPACES_PER_NON_INIT_USER_NS: usize = 32;
// Upper bound on the leading `(fd: u32, target_ns: u64)` entries carried in an
// `OP_NET_MUTATE` netlink payload (e.g. `IFLA_NET_NS_FD`).
const MAX_NETLINK_NS_FDS: usize = 256;

// Complete set of WCN1 opcodes mirrored from `wc_net_core::protocol` so
// `WC_NET_BROKER_SOCK` enforces per-process ownership and fails closed on
// unknown opcodes without altering the public WCN1 wire format.
const OP_NET_QUERY: u16 = 1;
const OP_NET_MUTATE: u16 = 2;
const OP_NET_IOCTL: u16 = 3;
const OP_NET_VFS_READ: u16 = 4;
const OP_NET_NS_CREATE: u16 = 5;
const OP_NET_NS_DESTROY: u16 = 6;
const OP_NET_TCP_LISTEN: u16 = 7;
const OP_NET_TCP_CONNECT: u16 = 8;
const OP_NET_TCP_ACCEPT: u16 = 9;
const OP_NET_UDP_OPEN: u16 = 10;
const OP_NET_UDP_SEND: u16 = 11;
const OP_NET_UDP_RECV: u16 = 12;
const OP_NET_ICMP_OPEN: u16 = 13;
const OP_NET_PORT_FWD_ADD: u16 = 14;
const OP_NET_PORT_FWD_DEL: u16 = 15;
const OP_NET_HOST_REFRESH: u16 = 16;
const OP_NET_INTERNAL: u16 = 17;
const OP_NET_CLOSE: u16 = 18;
const OP_NET_CHECK_BIND: u16 = 19;
const OP_NET_PATH: u16 = 20;
const OP_NET_BRIDGE_POLICY: u16 = 21;
const OP_NET_UDP_CONNECT: u16 = 22;
const OP_NET_UDP_SOCKET: u16 = 23;

// Ordered by `port` first so `BTreeMap` range scans inspect only entries
// sharing the exact `(ns, proto, port)` tuple.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct CanonicalAddr {
    port: u16,
    ip: IpAddr,
}

fn ips_overlap(a: IpAddr, b: IpAddr) -> bool {
    a == b
        || a == IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        || b == IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        || (a == IpAddr::V4(Ipv4Addr::UNSPECIFIED) && b.is_ipv4())
        || (b == IpAddr::V4(Ipv4Addr::UNSPECIFIED) && a.is_ipv4())
}

fn parse_canonical_addr(bytes: &[u8]) -> Option<CanonicalAddr> {
    if bytes.len() < 24 {
        return None;
    }
    let port = u16::from_be_bytes([bytes[2], bytes[3]]);
    let ip = match bytes[0] {
        2 => IpAddr::V4(Ipv4Addr::new(bytes[4], bytes[5], bytes[6], bytes[7])),
        10 => {
            let octets: [u8; 16] = bytes[4..20].try_into().ok()?;
            IpAddr::V6(Ipv6Addr::from(octets)).to_canonical()
        }
        _ => return None,
    };
    Some(CanonicalAddr { port, ip })
}

fn encode_canonical_addr(addr: CanonicalAddr) -> [u8; 24] {
    let mut b = [0u8; 24];
    b[2..4].copy_from_slice(&addr.port.to_be_bytes());
    match addr.ip {
        IpAddr::V4(v4) => {
            b[0] = 2;
            b[4..8].copy_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            b[0] = 10;
            b[4..20].copy_from_slice(&v6.octets());
        }
    }
    b
}

fn os_pid_is_alive(pid: i32) -> bool {
    if pid <= 0 {
        return false;
    }
    // SAFETY: `kill(pid, 0)` only probes process existence without sending a signal.
    let rc = unsafe { libc::kill(pid, 0) };
    if rc != 0 {
        let err = io::Error::last_os_error().raw_os_error().unwrap_or(0);
        if err == libc::ESRCH {
            return false;
        }
    }
    #[cfg(target_os = "linux")]
    if let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat"))
        && let Some(after_comm) = stat.rsplit_once(')').map(|(_, tail)| tail.trim_start())
        && matches!(after_comm.as_bytes().first(), Some(b'Z' | b'X' | b'x'))
    {
        return false;
    }
    true
}

#[cfg(target_os = "linux")]
fn peer_exe_path(pid: i32) -> Option<PathBuf> {
    if pid <= 0 {
        return None;
    }
    fs::canonicalize(format!("/proc/{pid}/exe")).ok()
}

#[cfg(target_os = "macos")]
fn peer_exe_path(pid: i32) -> Option<PathBuf> {
    use std::ffi::c_void;
    const PROC_PIDPATHINFO_MAXSIZE: u32 = 4096;
    unsafe extern "C" {
        fn proc_pidpath(pid: libc::c_int, buffer: *mut c_void, buffersize: u32) -> libc::c_int;
    }
    if pid <= 0 {
        return None;
    }
    let mut buf = [0u8; PROC_PIDPATHINFO_MAXSIZE as usize];
    // SAFETY: `buf` is writable for `PROC_PIDPATHINFO_MAXSIZE` bytes.
    let n = unsafe {
        proc_pidpath(
            pid as libc::c_int,
            buf.as_mut_ptr().cast(),
            PROC_PIDPATHINFO_MAXSIZE,
        )
    };
    if n <= 0 {
        return None;
    }
    let s = std::str::from_utf8(&buf[..(n as usize).min(buf.len())]).ok()?;
    fs::canonicalize(s).ok()
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn peer_exe_path(_pid: i32) -> Option<PathBuf> {
    None
}

fn trusted_net_broker_exe() -> Option<PathBuf> {
    let cur = std::env::current_exe().ok()?;
    fs::canonicalize(cur.with_file_name("wc-net-broker")).ok()
}

fn is_trusted_bridge_policy_caller(peer_pid: i32, trusted_broker_exe: Option<&Path>) -> bool {
    if peer_pid == std::process::id() as i32 {
        return true;
    }
    let Some(expected) = trusted_broker_exe else {
        return false;
    };
    peer_exe_path(peer_pid).is_some_and(|actual| actual == expected)
}

#[derive(Clone, Copy, Debug)]
struct ForwardEntry {
    owner: i32,
    ns: u64,
    target: CanonicalAddr,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct NsOwner {
    creator_pid: i32,
    owner_user_ns: Option<u64>,
    owner_top_user_ns: Option<u64>,
    owner_net_ns: Option<u64>,
}

#[derive(Default)]
struct ReapedResources {
    forwards: Vec<(u64, CanonicalAddr, CanonicalAddr)>,
    endpoints: Vec<(u64, u8, CanonicalAddr)>,
    namespaces: Vec<u64>,
}

impl ReapedResources {
    fn is_empty(&self) -> bool {
        self.forwards.is_empty() && self.endpoints.is_empty() && self.namespaces.is_empty()
    }
}

struct NetOwnership {
    ns_owners: BTreeMap<u64, NsOwner>,
    endpoint_owners: BTreeMap<(u64, u8, CanonicalAddr), i32>,
    forward_entries: BTreeMap<CanonicalAddr, ForwardEntry>,
    forward_targets: BTreeMap<(u64, CanonicalAddr, CanonicalAddr), i32>,
    pid_alive: fn(i32) -> bool,
    last_reap: Instant,
}

impl Default for NetOwnership {
    fn default() -> Self {
        Self::with_liveness(os_pid_is_alive)
    }
}

impl NetOwnership {
    fn with_liveness(pid_alive: fn(i32) -> bool) -> Self {
        Self {
            ns_owners: BTreeMap::new(),
            endpoint_owners: BTreeMap::new(),
            forward_entries: BTreeMap::new(),
            forward_targets: BTreeMap::new(),
            pid_alive,
            last_reap: Instant::now(),
        }
    }

    fn tracked_entries(&self) -> usize {
        self.endpoint_owners.len() + self.forward_entries.len()
    }

    fn non_init_ns_count(&self, proc_auth: Option<&ContainerProcAuth>) -> usize {
        let Some(auth) = proc_auth else {
            return 0;
        };
        self.ns_owners
            .values()
            .filter(|o| {
                o.owner_user_ns
                    .is_some_and(|uns| uns != auth.initial_user_ns)
            })
            .count()
    }

    fn should_sweep(&self, proc_auth: Option<&ContainerProcAuth>) -> bool {
        let count = self.tracked_entries() + self.non_init_ns_count(proc_auth);
        count > 0
            && (count >= DEAD_OWNER_SWEEP_ENTRY_THRESHOLD
                || self.last_reap.elapsed() >= DEAD_OWNER_SWEEP_INTERVAL)
    }

    fn reap_dead(&mut self, proc_auth: Option<&ContainerProcAuth>) -> ReapedResources {
        self.last_reap = Instant::now();
        let mut reaped = ReapedResources::default();

        // 1. Reap non-initial `user_ns` network namespaces once their owning
        //    `user_ns` has zero live container processes, preventing
        //    CLONE_NEWUSER guests from leaking broker namespaces indefinitely.
        //    Never reap `initial_ns.user` namespaces (such as Podman's
        //    `/run/netns/netns-*` for detached `podman run -d` containers),
        //    which must persist across creator exit until explicit
        //    `OP_NET_NS_DESTROY` or container shutdown (RC #7).
        if let Some(auth) = proc_auth {
            let dead_non_init_ns: Vec<u64> = self
                .ns_owners
                .iter()
                .filter(|&(&ns, owner)| {
                    ns != 0
                        && owner.owner_user_ns.is_some_and(|uns| {
                            uns != auth.initial_user_ns && !auth.has_live_procs_in_user_ns(uns)
                        })
                })
                .map(|(&ns, _)| ns)
                .collect();
            for ns in dead_non_init_ns {
                self.ns_owners.remove(&ns);
                self.endpoint_owners.retain(|&(kns, _, _), _| kns != ns);
                self.forward_entries.retain(|_, e| e.ns != ns);
                self.forward_targets.retain(|&(kns, _, _), _| kns != ns);
                reaped.namespaces.push(ns);
            }
        }

        if self.tracked_entries() == 0 {
            return reaped;
        }
        // 2. Reap ephemeral sockets and port-forwards owned by dead host PIDs.
        let mut unique_pids = BTreeSet::new();
        unique_pids.extend(self.endpoint_owners.values().copied());
        unique_pids.extend(self.forward_entries.values().map(|e| e.owner));

        let mut dead_pids = BTreeSet::new();
        for pid in unique_pids {
            if !(self.pid_alive)(pid) {
                dead_pids.insert(pid);
            }
        }
        if dead_pids.is_empty() {
            return reaped;
        }

        let dead_fwds: Vec<CanonicalAddr> = self
            .forward_entries
            .iter()
            .filter(|&(_, e)| dead_pids.contains(&e.owner))
            .map(|(&addr, _)| addr)
            .collect();
        for host in dead_fwds {
            if let Some(entry) = self.forward_entries.remove(&host) {
                self.forward_targets
                    .remove(&(entry.ns, entry.target, host));
                reaped.forwards.push((entry.ns, host, entry.target));
            }
        }

        let dead_eps: Vec<(u64, u8, CanonicalAddr)> = self
            .endpoint_owners
            .iter()
            .filter(|&(_, o)| dead_pids.contains(o))
            .map(|(&k, _)| k)
            .collect();
        for key in dead_eps {
            self.endpoint_owners.remove(&key);
            reaped.endpoints.push(key);
        }

        reaped
    }

    fn has_foreign_endpoint_owner(
        &self,
        ns: u64,
        proto: u8,
        addr: CanonicalAddr,
        owner: i32,
    ) -> bool {
        let lo = (
            ns,
            proto,
            CanonicalAddr {
                port: addr.port,
                ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            },
        );
        let hi = (
            ns,
            proto,
            CanonicalAddr {
                port: addr.port,
                ip: IpAddr::V6(Ipv6Addr::from([0xff; 16])),
            },
        );
        self.endpoint_owners
            .range(lo..=hi)
            .any(|(&(_, _, existing), &o)| o != owner && ips_overlap(addr.ip, existing.ip))
    }

    fn has_foreign_forward_owner(&self, host: CanonicalAddr, owner: i32) -> bool {
        let lo = CanonicalAddr {
            port: host.port,
            ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        };
        let hi = CanonicalAddr {
            port: host.port,
            ip: IpAddr::V6(Ipv6Addr::from([0xff; 16])),
        };
        self.forward_entries
            .range(lo..=hi)
            .any(|(&existing, e)| e.owner != owner && ips_overlap(host.ip, existing.ip))
    }

    fn has_foreign_forward_target_owner(&self, ns: u64, target: CanonicalAddr, owner: i32) -> bool {
        let lo = (
            ns,
            CanonicalAddr {
                port: target.port,
                ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            },
            CanonicalAddr {
                port: 0,
                ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            },
        );
        let hi = (
            ns,
            CanonicalAddr {
                port: target.port,
                ip: IpAddr::V6(Ipv6Addr::from([0xff; 16])),
            },
            CanonicalAddr {
                port: u16::MAX,
                ip: IpAddr::V6(Ipv6Addr::from([0xff; 16])),
            },
        );
        self.forward_targets
            .range(lo..=hi)
            .any(|(&(_, existing_target, _), &o)| {
                o != owner && ips_overlap(target.ip, existing_target.ip)
            })
    }

    fn caller_is_init_net_admin(c: &ContainerProcInfo) -> bool {
        c.is_running
            && (c.is_initial_userns_root || c.has_net_admin_in_init || c.has_sys_admin_in_init)
    }

    fn caller_has_own_net_admin(c: &ContainerProcInfo) -> bool {
        c.is_running && (c.has_cap_net_admin || c.has_cap_sys_admin)
    }

    /// Authorize read/socket/data-plane operations in `ns` (queries, `/proc/net`
    /// reads, read-only ioctls, TCP/UDP/ICMP sockets).
    ///
    /// - For `ns == 0`: allows `HostTrusted`, `ExternalHost`, running
    ///   `LiveContainer` callers still in `auth.initial_net_ns` or holding
    ///   initial-userns net/sys admin, and `ContainerDescendant` only if
    ///   initial-userns root/admin (matching `check_ns_admin`). Rejects
    ///   `ExitedContainer`, non-init `ContainerDescendant`, and isolated
    ///   containers whose `net_ns != auth.initial_net_ns`.
    /// - For `ns != 0`: resolves peer auth before inspecting `self.ns_owners`,
    ///   failing closed for `ExitedContainer`, unprivileged `ContainerDescendant`,
    ///   and non-init-admin `LiveContainer` when `ns` is absent from `ns_owners`.
    fn check_ns_access(
        &self,
        owner: i32,
        ns: u64,
        proc_auth: Option<&ContainerProcAuth>,
    ) -> Result<(), i16> {
        let Some(auth) = proc_auth else {
            if ns == 0 {
                return Ok(());
            }
            return match self.ns_owners.get(&ns) {
                Some(&ns_owner) if ns_owner.creator_pid != owner => Err(-(libc::EPERM as i16)),
                _ => Ok(()),
            };
        };

        match auth.resolve_net_peer(owner) {
            NetPeerAuth::HostTrusted => Ok(()),
            NetPeerAuth::ExitedContainer => Err(-(libc::EPERM as i16)),
            NetPeerAuth::ExternalHost => {
                if ns == 0 {
                    Ok(())
                } else if self
                    .ns_owners
                    .get(&ns)
                    .is_some_and(|ns_owner| ns_owner.creator_pid != owner)
                {
                    Err(-(libc::EPERM as i16))
                } else {
                    Ok(())
                }
            }
            NetPeerAuth::ContainerDescendant {
                info: None,
                is_initial_userns_root,
            } => {
                if is_initial_userns_root {
                    Ok(())
                } else {
                    Err(-(libc::EPERM as i16))
                }
            }
            NetPeerAuth::LiveContainer(caller) => {
                if !caller.is_running {
                    return Err(-(libc::EPERM as i16));
                }
                if Self::caller_is_init_net_admin(&caller) {
                    return Ok(());
                }
                if ns == 0 {
                    return if caller.net_ns == auth.initial_net_ns {
                        Ok(())
                    } else {
                        Err(-(libc::EPERM as i16))
                    };
                }
                let Some(&ns_owner) = self.ns_owners.get(&ns) else {
                    return Err(-(libc::EPERM as i16));
                };
                if ns_owner.creator_pid == owner {
                    return Ok(());
                }
                if let Some(owner_uns) = ns_owner.owner_user_ns
                    && auth.is_net_admin_in_user_ns(&caller, owner_uns)
                {
                    return Ok(());
                }
                if let Some(owner_net) = ns_owner.owner_net_ns
                    && owner_net != 0
                    && owner_net != auth.initial_net_ns
                    && caller.net_ns == owner_net
                {
                    return Ok(());
                }
                Err(-(libc::EPERM as i16))
            }
            NetPeerAuth::ContainerDescendant {
                info: Some(caller), ..
            } => {
                if !caller.is_running {
                    return Err(-(libc::EPERM as i16));
                }
                if Self::caller_is_init_net_admin(&caller) {
                    return Ok(());
                }
                if ns == 0 {
                    return Err(-(libc::EPERM as i16));
                }
                let Some(&ns_owner) = self.ns_owners.get(&ns) else {
                    return Err(-(libc::EPERM as i16));
                };
                if let Some(owner_uns) = ns_owner.owner_user_ns
                    && auth.is_net_admin_in_user_ns(&caller, owner_uns)
                {
                    return Ok(());
                }
                if let Some(owner_net) = ns_owner.owner_net_ns
                    && owner_net != 0
                    && owner_net != auth.initial_net_ns
                    && caller.net_ns == owner_net
                {
                    return Ok(());
                }
                Err(-(libc::EPERM as i16))
            }
        }
    }

    /// Authorize administrative / mutating network operations (`OP_NET_MUTATE`,
    /// `OP_NET_NS_DESTROY`, `OP_NET_HOST_REFRESH`, `OP_NET_INTERNAL`, mutating
    /// `OP_NET_IOCTL`, and `OP_NET_PORT_FWD_{ADD,DEL}`).
    ///
    /// - For `ns == 0`: requires initial-userns root or `CAP_NET_ADMIN` /
    ///   `CAP_SYS_ADMIN` in `initial_ns.user`.
    /// - For `ns != 0`: requires initial-userns net admin or `CAP_NET_ADMIN` /
    ///   `CAP_SYS_ADMIN` in the namespace's owning (or ancestor) `user_ns`.
    ///   Merely sharing `owner_net_ns` without `CAP_NET_ADMIN` is denied.
    fn check_ns_admin(
        &self,
        owner: i32,
        ns: u64,
        proc_auth: Option<&ContainerProcAuth>,
    ) -> Result<(), i16> {
        let Some(auth) = proc_auth else {
            if ns == 0 {
                return Ok(());
            }
            return match self.ns_owners.get(&ns) {
                Some(&ns_owner) if ns_owner.creator_pid != owner => Err(-(libc::EPERM as i16)),
                _ => Ok(()),
            };
        };

        match auth.resolve_net_peer(owner) {
            NetPeerAuth::HostTrusted => Ok(()),
            NetPeerAuth::ExitedContainer => Err(-(libc::EPERM as i16)),
            NetPeerAuth::ExternalHost => {
                if ns == 0 {
                    Ok(())
                } else if self
                    .ns_owners
                    .get(&ns)
                    .is_some_and(|ns_owner| ns_owner.creator_pid != owner)
                {
                    Err(-(libc::EPERM as i16))
                } else {
                    Ok(())
                }
            }
            NetPeerAuth::ContainerDescendant {
                info: None,
                is_initial_userns_root,
            } => {
                if is_initial_userns_root {
                    Ok(())
                } else {
                    Err(-(libc::EPERM as i16))
                }
            }
            NetPeerAuth::LiveContainer(caller)
            | NetPeerAuth::ContainerDescendant {
                info: Some(caller), ..
            } => {
                if !caller.is_running {
                    return Err(-(libc::EPERM as i16));
                }
                if ns == 0 {
                    return if Self::caller_is_init_net_admin(&caller) {
                        Ok(())
                    } else {
                        Err(-(libc::EPERM as i16))
                    };
                }
                if Self::caller_is_init_net_admin(&caller) {
                    return Ok(());
                }
                let Some(&ns_owner) = self.ns_owners.get(&ns) else {
                    return if Self::caller_has_own_net_admin(&caller) {
                        Ok(())
                    } else {
                        Err(-(libc::EPERM as i16))
                    };
                };
                if let Some(owner_uns) = ns_owner.owner_user_ns
                    && auth.is_net_admin_in_user_ns(&caller, owner_uns)
                {
                    return Ok(());
                }
                Err(-(libc::EPERM as i16))
            }
        }
    }

    /// Authorize `OP_NET_NS_CREATE`: requires `CAP_NET_ADMIN`/`CAP_SYS_ADMIN`
    /// in the caller's `user_ns` (or initial `user_ns`), reserves headroom for
    /// initial-userns root (`podman`), and caps per-`user_ns` and aggregate
    /// non-initial `user_ns` namespaces.
    fn check_ns_create(
        &self,
        owner: i32,
        ns: u64,
        proc_auth: Option<&ContainerProcAuth>,
    ) -> Result<(), i16> {
        if ns == 0 {
            return self.check_ns_admin(owner, 0, proc_auth);
        }
        // Idempotent create on an existing tracked namespace requires admin over it.
        if self.ns_owners.contains_key(&ns) {
            return self.check_ns_admin(owner, ns, proc_auth);
        }
        let Some(auth) = proc_auth else {
            return if self.ns_owners.len() >= MAX_BROKER_NAMESPACES - 1 {
                Err(-(libc::ENOSPC as i16))
            } else {
                Ok(())
            };
        };

        match auth.resolve_net_peer(owner) {
            NetPeerAuth::HostTrusted | NetPeerAuth::ExternalHost => {
                if self.ns_owners.len() >= MAX_BROKER_NAMESPACES - 1 {
                    Err(-(libc::ENOSPC as i16))
                } else {
                    Ok(())
                }
            }
            NetPeerAuth::ExitedContainer => Err(-(libc::EPERM as i16)),
            NetPeerAuth::ContainerDescendant {
                info: None,
                is_initial_userns_root,
            } => {
                if !is_initial_userns_root {
                    return Err(-(libc::EPERM as i16));
                }
                if self.ns_owners.len() >= MAX_BROKER_NAMESPACES - 1 {
                    Err(-(libc::ENOSPC as i16))
                } else {
                    Ok(())
                }
            }
            NetPeerAuth::LiveContainer(caller)
            | NetPeerAuth::ContainerDescendant {
                info: Some(caller), ..
            } => {
                if !(Self::caller_is_init_net_admin(&caller)
                    || Self::caller_has_own_net_admin(&caller))
                {
                    return Err(-(libc::EPERM as i16));
                }
                if caller.user_ns != auth.initial_user_ns {
                    let caller_top_uns = if caller.top_non_init_user_ns != 0 {
                        caller.top_non_init_user_ns
                    } else {
                        auth.top_non_init_user_ns(caller.user_ns)
                    };
                    let per_user_ns = self
                        .ns_owners
                        .values()
                        .filter(|o| {
                            let entry_top = o.owner_top_user_ns.or_else(|| {
                                o.owner_user_ns.map(|u| auth.top_non_init_user_ns(u))
                            });
                            entry_top == Some(caller_top_uns)
                        })
                        .count();
                    if per_user_ns >= MAX_NAMESPACES_PER_NON_INIT_USER_NS {
                        return Err(-(libc::ENOSPC as i16));
                    }
                    if self.non_init_ns_count(Some(auth)) >= MAX_NON_INIT_USER_NS_NAMESPACES_TOTAL {
                        return Err(-(libc::ENOSPC as i16));
                    }
                }
                if self.ns_owners.len() >= MAX_BROKER_NAMESPACES - 1 {
                    return Err(-(libc::ENOSPC as i16));
                }
                Ok(())
            }
        }
    }

    /// Parse the leading `fds` map (`[count: u32 LE][{fd: u32 LE, target_ns: u64 LE}; count]`)
    /// of an `OP_NET_MUTATE` payload and enforce `check_ns_admin` on EVERY mapped
    /// `target_ns` (blocking cross-namespace `IFLA_NET_NS_FD` injection into `ns=0`
    /// or another container's namespace).
    fn check_net_mutate_fds(
        &self,
        owner: i32,
        frame_ns: u64,
        data: &[u8],
        proc_auth: Option<&ContainerProcAuth>,
    ) -> Result<(), i16> {
        let count_bytes: [u8; 4] = data
            .get(..4)
            .and_then(|b| b.try_into().ok())
            .ok_or(-(libc::EINVAL as i16))?;
        let count = u32::from_le_bytes(count_bytes) as usize;
        if count > MAX_NETLINK_NS_FDS {
            return Err(-(libc::EINVAL as i16));
        }
        let map_end = count
            .checked_mul(12)
            .and_then(|n| n.checked_add(4))
            .ok_or(-(libc::EINVAL as i16))?;
        if map_end > data.len() {
            return Err(-(libc::EINVAL as i16));
        }
        for entry in data[4..map_end].chunks_exact(12) {
            let target_ns = u64::from_le_bytes(
                entry[4..12]
                    .try_into()
                    .map_err(|_| -(libc::EINVAL as i16))?,
            );
            if target_ns != frame_ns {
                self.check_ns_admin(owner, target_ns, proc_auth)?;
            }
        }
        Ok(())
    }

    fn authorize(
        &self,
        owner: i32,
        header: &[u8; 24],
        data: &[u8],
        allow_bridge_policy: bool,
        proc_auth: Option<&ContainerProcAuth>,
    ) -> Result<(), i16> {
        let op = u16::from_le_bytes([header[4], header[5]]);
        let ns = u64::from_le_bytes(header[16..24].try_into().unwrap_or([0; 8]));
        match op {
            OP_NET_QUERY
            | OP_NET_VFS_READ
            | OP_NET_TCP_CONNECT
            | OP_NET_ICMP_OPEN
            | OP_NET_PATH
            | OP_NET_UDP_CONNECT
            | OP_NET_UDP_SOCKET => self.check_ns_access(owner, ns, proc_auth),
            OP_NET_IOCTL => {
                // `SIOCSIFFLAGS` (0x8914), `SIOCSIFADDR` (0x8916),
                // `SIOCSIFNETMASK` (0x891c), `SIOCSIFMTU` (0x8922) mutate
                // interface configuration and require CAP_NET_ADMIN; all other
                // ioctls are read-only queries.
                let ioctl_op = data
                    .get(..4)
                    .and_then(|b| b.try_into().ok())
                    .map(u32::from_le_bytes);
                if matches!(ioctl_op, Some(0x8914 | 0x8916 | 0x891c | 0x8922)) {
                    self.check_ns_admin(owner, ns, proc_auth)
                } else {
                    self.check_ns_access(owner, ns, proc_auth)
                }
            }
            OP_NET_MUTATE => {
                self.check_ns_admin(owner, ns, proc_auth)?;
                self.check_net_mutate_fds(owner, ns, data, proc_auth)
            }
            OP_NET_NS_DESTROY | OP_NET_INTERNAL => self.check_ns_admin(owner, ns, proc_auth),
            OP_NET_HOST_REFRESH => {
                self.check_ns_admin(owner, 0, proc_auth)?;
                if ns != 0 {
                    self.check_ns_admin(owner, ns, proc_auth)?;
                }
                Ok(())
            }
            OP_NET_NS_CREATE => self.check_ns_create(owner, ns, proc_auth),
            OP_NET_BRIDGE_POLICY => {
                if ns == 0 && allow_bridge_policy {
                    Ok(())
                } else {
                    Err(-(libc::EPERM as i16))
                }
            }
            OP_NET_CHECK_BIND => {
                self.check_ns_access(owner, ns, proc_auth)?;
                if let Some(&proto @ (6 | 17)) = data.get(24)
                    && data.len() == 25
                    && let Some(addr) = parse_canonical_addr(data)
                    && addr.port != 0
                    && (self.has_foreign_endpoint_owner(ns, proto, addr, owner)
                        || (proto == 6
                            && (self.has_foreign_forward_target_owner(ns, addr, owner)
                                || (ns == 0 && self.has_foreign_forward_owner(addr, owner)))))
                {
                    return Err(-(libc::EPERM as i16));
                }
                Ok(())
            }
            OP_NET_TCP_LISTEN => {
                self.check_ns_access(owner, ns, proc_auth)?;
                if let Some(addr) = parse_canonical_addr(data)
                    && addr.port != 0
                    && (self.has_foreign_endpoint_owner(ns, 6, addr, owner)
                        || self.has_foreign_forward_target_owner(ns, addr, owner)
                        || (ns == 0 && self.has_foreign_forward_owner(addr, owner)))
                {
                    return Err(-(libc::EPERM as i16));
                }
                Ok(())
            }
            OP_NET_TCP_ACCEPT => {
                self.check_ns_access(owner, ns, proc_auth)?;
                if let Some(addr) = parse_canonical_addr(data)
                    && (self.has_foreign_endpoint_owner(ns, 6, addr, owner)
                        || self.has_foreign_forward_target_owner(ns, addr, owner)
                        || (ns == 0 && self.has_foreign_forward_owner(addr, owner)))
                {
                    return Err(-(libc::EPERM as i16));
                }
                Ok(())
            }
            OP_NET_UDP_OPEN => {
                self.check_ns_access(owner, ns, proc_auth)?;
                if let Some(addr) = parse_canonical_addr(data)
                    && addr.port != 0
                    && self.has_foreign_endpoint_owner(ns, 17, addr, owner)
                {
                    return Err(-(libc::EPERM as i16));
                }
                Ok(())
            }
            OP_NET_UDP_SEND | OP_NET_UDP_RECV => {
                self.check_ns_access(owner, ns, proc_auth)?;
                if let Some(addr) = parse_canonical_addr(data)
                    && self.has_foreign_endpoint_owner(ns, 17, addr, owner)
                {
                    return Err(-(libc::EPERM as i16));
                }
                Ok(())
            }
            OP_NET_PORT_FWD_ADD => {
                // Port forwarding binds a host (ns=0) port and forwards into
                // `target_ns`, so require admin privilege on both ns=0 and
                // `target_ns`. Accepts both 48-byte (`target_ns = frame.ns`) and
                // 56-byte (`[host:24][target:24][target_ns:8 LE]`) payloads.
                let target_ns = port_forward_target_ns(ns, data)?;
                self.check_ns_admin(owner, 0, proc_auth)?;
                if target_ns != 0 {
                    self.check_ns_admin(owner, target_ns, proc_auth)?;
                }
                if let Some(host) = parse_canonical_addr(data)
                    && (self.has_foreign_forward_owner(host, owner)
                        || self.has_foreign_endpoint_owner(0, 6, host, owner))
                {
                    return Err(-(libc::EPERM as i16));
                }
                if let Some(target) = parse_canonical_addr(&data[24..])
                    && (self.has_foreign_endpoint_owner(target_ns, 6, target, owner)
                        || self.has_foreign_forward_target_owner(target_ns, target, owner))
                {
                    return Err(-(libc::EPERM as i16));
                }
                Ok(())
            }
            OP_NET_PORT_FWD_DEL => {
                let target_ns = port_forward_target_ns(ns, data)?;
                self.check_ns_admin(owner, 0, proc_auth)?;
                if target_ns != 0 {
                    self.check_ns_admin(owner, target_ns, proc_auth)?;
                }
                if let Some(host) = parse_canonical_addr(data)
                    && self.has_foreign_forward_owner(host, owner)
                {
                    return Err(-(libc::EPERM as i16));
                }
                if let Some(target) = parse_canonical_addr(&data[24..])
                    && self.has_foreign_forward_target_owner(target_ns, target, owner)
                {
                    return Err(-(libc::EPERM as i16));
                }
                Ok(())
            }
            OP_NET_CLOSE => {
                self.check_ns_access(owner, ns, proc_auth)?;
                let proto = if data.get(24) == Some(&17) { 17 } else { 6 };
                if let Some(addr) = parse_canonical_addr(data)
                    && (self.has_foreign_endpoint_owner(ns, proto, addr, owner)
                        || (proto == 6
                            && (self.has_foreign_forward_target_owner(ns, addr, owner)
                                || (ns == 0 && self.has_foreign_forward_owner(addr, owner)))))
                {
                    return Err(-(libc::EPERM as i16));
                }
                Ok(())
            }
            _ => Err(-(libc::EPERM as i16)),
        }
    }

    fn record_success(
        &mut self,
        owner: i32,
        req_header: &[u8; 24],
        req_data: &[u8],
        reply_header: &[u8; 24],
        reply_data: &[u8],
        proc_auth: Option<&ContainerProcAuth>,
    ) {
        let status = i16::from_le_bytes([reply_header[6], reply_header[7]]);
        if status < 0 {
            return;
        }
        let op = u16::from_le_bytes([req_header[4], req_header[5]]);
        let ns = u64::from_le_bytes(req_header[16..24].try_into().unwrap_or([0; 8]));
        match op {
            OP_NET_NS_CREATE if ns != 0 => {
                let (owner_user_ns, owner_top_user_ns, owner_net_ns) = match proc_auth
                    .map(|a| (a, a.resolve_net_peer(owner)))
                {
                    Some((auth, NetPeerAuth::LiveContainer(c)))
                    | Some((auth, NetPeerAuth::ContainerDescendant { info: Some(c), .. })) => {
                        let top = if c.top_non_init_user_ns != 0 {
                            c.top_non_init_user_ns
                        } else {
                            auth.top_non_init_user_ns(c.user_ns)
                        };
                        (Some(c.user_ns), Some(top), Some(c.net_ns))
                    }
                    Some((
                        auth,
                        NetPeerAuth::ContainerDescendant {
                            info: None,
                            is_initial_userns_root: true,
                        },
                    )) => (Some(auth.initial_user_ns), Some(auth.initial_user_ns), None),
                    _ => (None, None, None),
                };
                let entry = NsOwner {
                    creator_pid: owner,
                    owner_user_ns,
                    owner_top_user_ns,
                    owner_net_ns,
                };
                self.ns_owners.entry(ns).or_insert(entry);
            }
            OP_NET_NS_DESTROY if ns != 0 => {
                self.ns_owners.remove(&ns);
                self.endpoint_owners.retain(|&(kns, _, _), _| kns != ns);
                self.forward_entries.retain(|_, e| e.ns != ns);
                self.forward_targets.retain(|&(kns, _, _), _| kns != ns);
            }
            OP_NET_CHECK_BIND => {
                if let Some(&proto @ (6 | 17)) = req_data.get(24)
                    && req_data.len() == 25
                    && let Some(local) = parse_canonical_addr(reply_data)
                    && local.port != 0
                {
                    self.endpoint_owners.insert((ns, proto, local), owner);
                }
            }
            OP_NET_TCP_LISTEN => {
                if let Some(local) = parse_canonical_addr(reply_data)
                    && local.port != 0
                {
                    self.endpoint_owners.insert((ns, 6, local), owner);
                }
            }
            OP_NET_UDP_OPEN => {
                if let Some(local) = parse_canonical_addr(reply_data)
                    && local.port != 0
                {
                    self.endpoint_owners.insert((ns, 17, local), owner);
                }
            }
            OP_NET_PORT_FWD_ADD => {
                if let Ok(target_ns) = port_forward_target_ns(ns, req_data)
                    && let Some(host) = parse_canonical_addr(req_data)
                    && let Some(target) = parse_canonical_addr(&req_data[24..])
                {
                    if let Some(prev) = self.forward_entries.insert(
                        host,
                        ForwardEntry {
                            owner,
                            ns: target_ns,
                            target,
                        },
                    ) {
                        self.forward_targets.remove(&(prev.ns, prev.target, host));
                    }
                    self.forward_targets.insert((target_ns, target, host), owner);
                }
            }
            OP_NET_PORT_FWD_DEL => {
                if let Some(host) = parse_canonical_addr(req_data)
                    && let Some(prev) = self.forward_entries.remove(&host)
                {
                    self.forward_targets.remove(&(prev.ns, prev.target, host));
                }
            }
            OP_NET_CLOSE => {
                let proto = if req_data.get(24) == Some(&17) { 17 } else { 6 };
                if let Some(addr) = parse_canonical_addr(req_data) {
                    self.endpoint_owners.remove(&(ns, proto, addr));
                }
            }
            _ => {}
        }
    }
}

struct BrokerState {
    ctl: UnixStream,
    ownership: NetOwnership,
    proc_auth: Option<Arc<RwLock<ContainerProcAuth>>>,
    trusted_broker_exe: Option<PathBuf>,
    cleanup_req_id: u32,
}

fn port_forward_target_ns(frame_ns: u64, data: &[u8]) -> Result<u64, i16> {
    match data.len() {
        48 => Ok(frame_ns),
        56 => {
            let payload_ns = u64::from_le_bytes(
                data[48..56]
                    .try_into()
                    .map_err(|_| -(libc::EINVAL as i16))?,
            );
            if frame_ns != 0 && frame_ns != payload_ns {
                return Err(-(libc::EINVAL as i16));
            }
            Ok(payload_ns)
        }
        _ => Err(-(libc::EINVAL as i16)),
    }
}

fn build_request_header(op: u16, id: u32, ns: u64, len: u32) -> [u8; 24] {
    let mut header = [0u8; 24];
    header[..4].copy_from_slice(b"WCN1");
    header[4..6].copy_from_slice(&op.to_le_bytes());
    header[8..12].copy_from_slice(&id.to_le_bytes());
    header[12..16].copy_from_slice(&len.to_le_bytes());
    header[16..24].copy_from_slice(&ns.to_le_bytes());
    header
}

fn cleanup_reaped_on_broker(
    guard: &mut BrokerState,
    reaped: ReapedResources,
    skip_ns_destroy: Option<u64>,
) -> io::Result<()> {
    if reaped.is_empty() {
        return Ok(());
    }
    let mut next_id = || {
        guard.cleanup_req_id = guard.cleanup_req_id.wrapping_add(1);
        guard.cleanup_req_id
    };
    let dead_ns_set: BTreeSet<u64> = reaped.namespaces.iter().copied().collect();
    for (fns, host, target) in reaped.forwards {
        if fns != 0 && dead_ns_set.contains(&fns) {
            continue;
        }
        let mut body = Vec::with_capacity(if fns == 0 { 48 } else { 56 });
        body.extend_from_slice(&encode_canonical_addr(host));
        body.extend_from_slice(&encode_canonical_addr(target));
        if fns != 0 {
            body.extend_from_slice(&fns.to_le_bytes());
        }
        let hdr = build_request_header(OP_NET_PORT_FWD_DEL, next_id(), 0, body.len() as u32);
        let (reply, _, _) = exchange_with_broker(&guard.ctl, &hdr, &body)?;
        let status = i16::from_le_bytes([reply[6], reply[7]]);
        if status < 0 && status != -(libc::ENOENT as i16) {
            eprintln!(
                "wc-hl-manager: reaped OP_NET_PORT_FWD_DEL(ns={fns}, host={host:?}, target={target:?}) returned {status}"
            );
        }
    }
    for (ns, proto, addr) in reaped.endpoints {
        let mut body = Vec::with_capacity(25);
        body.extend_from_slice(&encode_canonical_addr(addr));
        if proto == 17 {
            body.push(17);
        }
        let hdr = build_request_header(OP_NET_CLOSE, next_id(), ns, body.len() as u32);
        let _ = exchange_with_broker(&guard.ctl, &hdr, &body)?;
    }
    for ns in reaped.namespaces {
        if skip_ns_destroy == Some(ns) {
            continue;
        }
        let hdr = build_request_header(OP_NET_NS_DESTROY, next_id(), ns, 0);
        let _ = exchange_with_broker(&guard.ctl, &hdr, &[])?;
    }
    Ok(())
}

fn error_reply_header(req_header: &[u8; 24], status: i16) -> [u8; 24] {
    let mut reply = *req_header;
    reply[6..8].copy_from_slice(&status.to_le_bytes());
    reply[12..16].copy_from_slice(&0u32.to_le_bytes());
    reply
}

pub struct Network {
    path: PathBuf,
    child: Child,
}
impl Drop for Network {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn body(header: &[u8; 24], mut stream: &UnixStream) -> io::Result<Vec<u8>> {
    let len = u32::from_le_bytes(
        header[12..16]
            .try_into()
            .map_err(|_| io::ErrorKind::InvalidData)?,
    ) as usize;
    if &header[..4] != b"WCN1" || len > 65535 - 24 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut bytes = vec![0; len];
    stream.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn exchange_with_broker(
    mut ctl: &UnixStream,
    header: &[u8; 24],
    data: &[u8],
) -> io::Result<([u8; 24], Vec<u8>, Vec<OwnedFd>)> {
    // A partial exchange loses framing on the shared stream. Never give a
    // late reply (possibly with a descriptor) to the next client.
    let exchange = (|| -> io::Result<_> {
        ctl.write_all(header)?;
        ctl.write_all(data)?;
        let mut reply = [0; 24];
        let (n, files) = recv_with_fds(ctl.as_fd(), &mut reply, 1)?;
        ctl.read_exact(&mut reply[n..])?;
        let data = body(&reply, ctl)?;
        if header[..6] != reply[..6] || header[8..12] != reply[8..12] || header[16..] != reply[16..]
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok((reply, data, files))
    })();
    exchange.inspect_err(|_| {
        let _ = ctl.shutdown(std::net::Shutdown::Both);
    })
}

fn read_exact_deadline(
    stream: &mut UnixStream,
    mut buf: &mut [u8],
    deadline: Instant,
    idle_cap: Duration,
) -> io::Result<()> {
    while !buf.is_empty() {
        let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "client request deadline exceeded",
            ));
        };
        if rem.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "client request deadline exceeded",
            ));
        }
        let step = rem.min(idle_cap).max(Duration::from_millis(1));
        stream.set_read_timeout(Some(step))?;
        match stream.read(buf) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => buf = &mut buf[n..],
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn read_client_request(client: &mut UnixStream) -> io::Result<(i32, [u8; 24], Vec<u8>)> {
    read_client_request_with_deadlines(client, CLIENT_REQUEST_DEADLINE, CLIENT_IO_TIMEOUT)
}

fn read_client_request_with_deadlines(
    client: &mut UnixStream,
    total_deadline: Duration,
    idle_timeout: Duration,
) -> io::Result<(i32, [u8; 24], Vec<u8>)> {
    let cred = get_peer_cred(client.as_fd())?;
    if cred.uid != current_euid() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let peer_pid = cred
        .pid
        .filter(|&p| p > 0)
        .ok_or(io::ErrorKind::PermissionDenied)?;
    let deadline = Instant::now() + total_deadline;
    client.set_write_timeout(Some(idle_timeout))?;
    let mut header = [0; 24];
    read_exact_deadline(client, &mut header, deadline, idle_timeout)?;
    if &header[..4] != b"WCN1" {
        return Err(io::ErrorKind::InvalidData.into());
    }
    if header[6..8] != [0, 0] {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let len = u32::from_le_bytes(
        header[12..16]
            .try_into()
            .map_err(|_| io::ErrorKind::InvalidData)?,
    ) as usize;
    if len > 65535 - 24 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut data = vec![0; len];
    read_exact_deadline(client, &mut data, deadline, idle_timeout)?;
    Ok((peer_pid, header, data))
}

fn write_client_reply(
    client: &mut UnixStream,
    reply: &[u8; 24],
    data: &[u8],
    files: &[OwnedFd],
) -> io::Result<()> {
    let fds: Vec<_> = files.iter().map(AsFd::as_fd).collect();
    let n = send_with_fds(client.as_fd(), reply, &fds)?;
    if n == 0 {
        return Err(io::ErrorKind::WriteZero.into());
    }
    client.write_all(&reply[n..])?;
    client.write_all(data)
}

#[cfg(test)]
fn relay(mut client: UnixStream, ctl: &UnixStream) -> io::Result<()> {
    let (_peer_pid, header, data) = read_client_request(&mut client)?;
    let (reply, data, files) = exchange_with_broker(ctl, &header, &data)?;
    write_client_reply(&mut client, &reply, &data, &files)
}

fn relay_locked(mut client: UnixStream, state: &Mutex<BrokerState>) -> io::Result<()> {
    // Read the complete client request before acquiring the shared broker stream
    // lock so stalled clients cannot head-of-line block legitimate callers.
    let (peer_pid, header, data) = read_client_request(&mut client)?;
    let req_op = u16::from_le_bytes([header[4], header[5]]);
    let req_ns = u64::from_le_bytes(header[16..24].try_into().unwrap_or([0; 8]));
    let skip_ns_destroy = (req_op == OP_NET_NS_DESTROY && req_ns != 0).then_some(req_ns);
    let (reply, reply_data, files) = {
        let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
        let allow_bridge_policy =
            is_trusted_bridge_policy_caller(peer_pid, guard.trusted_broker_exe.as_deref());
        let proc_auth = guard.proc_auth.clone();
        if let Some(pa) = proc_auth.as_ref() {
            let should_prune = {
                let auth = pa.read().unwrap_or_else(|e| e.into_inner());
                auth.exited_host_pids_saturated && !auth.exited_host_pids_overflowed_unrecorded
            };
            if should_prune {
                pa.write()
                    .unwrap_or_else(|e| e.into_inner())
                    .prune_dead_exited_host_pids();
            }
        }
        let sweep_reaped = {
            let auth_guard = proc_auth
                .as_ref()
                .map(|pa| pa.read().unwrap_or_else(|e| e.into_inner()));
            if guard.ownership.should_sweep(auth_guard.as_deref()) {
                Some(guard.ownership.reap_dead(auth_guard.as_deref()))
            } else {
                None
            }
        };
        if let Some(reaped) = sweep_reaped {
            cleanup_reaped_on_broker(&mut guard, reaped, skip_ns_destroy)?;
        }
        let mut auth = {
            let auth_guard = proc_auth
                .as_ref()
                .map(|pa| pa.read().unwrap_or_else(|e| e.into_inner()));
            guard.ownership.authorize(
                peer_pid,
                &header,
                &data,
                allow_bridge_policy,
                auth_guard.as_deref(),
            )
        };
        if auth == Err(-(libc::EPERM as i16)) || auth == Err(-(libc::ENOSPC as i16)) {
            let reaped = {
                let auth_guard = proc_auth
                    .as_ref()
                    .map(|pa| pa.read().unwrap_or_else(|e| e.into_inner()));
                guard.ownership.reap_dead(auth_guard.as_deref())
            };
            if !reaped.is_empty() {
                cleanup_reaped_on_broker(&mut guard, reaped, skip_ns_destroy)?;
                let auth_guard = proc_auth
                    .as_ref()
                    .map(|pa| pa.read().unwrap_or_else(|e| e.into_inner()));
                auth = guard.ownership.authorize(
                    peer_pid,
                    &header,
                    &data,
                    allow_bridge_policy,
                    auth_guard.as_deref(),
                );
            }
        }
        if let Err(status) = auth {
            (error_reply_header(&header, status), Vec::new(), Vec::new())
        } else {
            let (broker_header, broker_data) =
                if matches!(req_op, OP_NET_PORT_FWD_ADD | OP_NET_PORT_FWD_DEL) {
                    let target_ns = port_forward_target_ns(req_ns, &data).unwrap_or(req_ns);
                    let mut out_body = Vec::with_capacity(56);
                    out_body.extend_from_slice(&data[..48.min(data.len())]);
                    if target_ns != 0 || data.len() == 56 {
                        out_body.extend_from_slice(&target_ns.to_le_bytes());
                    }
                    let mut out_hdr = header;
                    out_hdr[12..16].copy_from_slice(&(out_body.len() as u32).to_le_bytes());
                    out_hdr[16..24].copy_from_slice(&0u64.to_le_bytes());
                    (out_hdr, out_body)
                } else {
                    (header, data.clone())
                };
            let (mut reply, reply_data, files) =
                exchange_with_broker(&guard.ctl, &broker_header, &broker_data)?;
            if matches!(req_op, OP_NET_PORT_FWD_ADD | OP_NET_PORT_FWD_DEL) {
                reply[16..24].copy_from_slice(&header[16..24]);
            }
            let auth_guard = proc_auth
                .as_ref()
                .map(|pa| pa.read().unwrap_or_else(|e| e.into_inner()));
            guard.ownership.record_success(
                peer_pid,
                &header,
                &data,
                &reply,
                &reply_data,
                auth_guard.as_deref(),
            );
            (reply, reply_data, files)
        }
    };
    write_client_reply(&mut client, &reply, &reply_data, &files)
}

fn serve_listener(
    listener: UnixListener,
    ctl: UnixStream,
    max_clients: usize,
    proc_auth: Option<Arc<RwLock<ContainerProcAuth>>>,
) {
    struct SlotGuard(Arc<AtomicUsize>);
    impl Drop for SlotGuard {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::AcqRel);
        }
    }

    let active = Arc::new(AtomicUsize::new(0));
    let state = Arc::new(Mutex::new(BrokerState {
        ctl,
        ownership: NetOwnership::default(),
        proc_auth,
        trusted_broker_exe: trusted_net_broker_exe(),
        cleanup_req_id: 0x7000_0000,
    }));
    for client in listener.incoming().flatten() {
        let acquired = active
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < max_clients).then_some(n + 1)
            })
            .is_ok();
        if !acquired {
            drop(client);
            continue;
        }
        let active_c = Arc::clone(&active);
        let state_c = Arc::clone(&state);
        if std::thread::Builder::new()
            .name("wc-net-client".into())
            .spawn(move || {
                let _guard = SlotGuard(active_c);
                let _ = relay_locked(client, &state_c);
            })
            .is_err()
        {
            active.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

// Probe the inherited stream before advertising manager readiness. Successful
// worker spawn and sandbox setup both precede the broker's first response.
fn probe(mut socket: &UnixStream) -> io::Result<()> {
    // The coordinator starts one sandboxed worker per host interface serially.
    // Their aggregate cold start can exceed the normal single-RPC timeout.
    let limit = Some(Duration::from_secs(5));
    socket.set_read_timeout(limit)?;
    socket.set_write_timeout(limit)?;
    let mut header = [0; 24];
    header[..4].copy_from_slice(b"WCN1");
    header[4] = 4; // OP_NET_VFS_READ
    let path = b"/proc/net/dev";
    header[12..16].copy_from_slice(&(path.len() as u32).to_le_bytes());
    socket.write_all(&header)?;
    socket.write_all(path)?;
    socket.read_exact(&mut header)?;
    if header[4..8] != [4, 0, 0, 0] || body(&header, socket)?.is_empty() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let limit = Some(Duration::from_millis(650));
    socket.set_read_timeout(limit)?;
    socket.set_write_timeout(limit)
}

pub fn start(manager: &Path) -> io::Result<Option<Network>> {
    start_with_auth(manager, None)
}

pub fn start_with_auth(
    manager: &Path,
    proc_auth: Option<Arc<RwLock<ContainerProcAuth>>>,
) -> io::Result<Option<Network>> {
    let system = std::env::var("HL_SYSTEM_VIEW").as_deref() == Ok("1");
    if system && std::env::var("HL_VIRTUAL_ROOT").as_deref() == Ok("1") {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let path = match std::env::var_os("WC_NET_BROKER_SOCK").filter(|p| !p.is_empty()) {
        Some(p) => PathBuf::from(p),
        None if system => {
            let mut p = manager.as_os_str().to_owned();
            p.push(".net");
            p.into()
        }
        None => return Ok(None),
    };
    if path == manager || !path.is_absolute() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    match UnixStream::connect(&path) {
        Ok(stream) => {
            verify_same_uid(stream.as_fd())?;
            probe(&stream)?;
            return Ok(None);
        }
        Err(err) if err.kind() == io::ErrorKind::ConnectionRefused => {
            // Remove only a stale Unix socket inode left by a dead manager;
            // never unlink regular files or symlinks.
            if fs::symlink_metadata(&path).is_ok_and(|md| md.file_type().is_socket()) {
                let _ = fs::remove_file(&path);
            }
        }
        Err(_) => {}
    }
    let (ctl, child) = UnixStream::pair()?;
    let listener = UnixListener::bind(&path)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    let binary = std::env::current_exe()?.with_file_name("wc-net-broker");
    let child = match Command::new(binary)
        .stdin(Stdio::from(OwnedFd::from(child)))
        .spawn()
    {
        Ok(child) => child,
        Err(e) => {
            let _ = fs::remove_file(path);
            return Err(e);
        }
    };
    let network = Network { path, child };
    probe(&ctl)?;
    std::thread::Builder::new()
        .name("wc-net".into())
        .spawn(move || serve_listener(listener, ctl, MAX_CONCURRENT_NET_CLIENTS, proc_auth))?;
    Ok(Some(network))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cold_start_has_a_separate_budget() -> io::Result<()> {
        let (ctl, mut broker) = UnixStream::pair()?;
        let worker = std::thread::spawn(move || -> io::Result<()> {
            let mut request = [0; 24 + b"/proc/net/dev".len()];
            broker.read_exact(&mut request)?;
            broker.write_all(&request[..4])?;
            std::thread::sleep(Duration::from_millis(800));
            broker.write_all(&request[4..])
        });
        probe(&ctl)?;
        worker.join().unwrap()?;
        assert!(ctl.read_timeout()?.unwrap() < Duration::from_secs(1));
        Ok(())
    }

    #[test]
    fn stalled_broker_cannot_reply_to_a_later_client() -> io::Result<()> {
        let (ctl, mut broker) = UnixStream::pair()?;
        let (mut client, server) = UnixStream::pair()?;
        let mut header = [0; 24];
        header[..4].copy_from_slice(b"WCN1");
        header[4] = 4;
        header[12] = 1;
        broker.write_all(&header)?;
        broker.write_all(b"x")?;
        probe(&ctl)?;
        let mut startup = [0; 24 + b"/proc/net/dev".len()];
        broker.read_exact(&mut startup)?;

        header[12] = 0;
        client.write_all(&header)?;
        broker.write_all(&header[..4])?;
        assert!(ctl.read_timeout()?.is_some());
        let start = std::time::Instant::now();
        let err = relay(server, &ctl).unwrap_err();
        assert!(start.elapsed() < Duration::from_secs(1));
        assert!(matches!(
            err.kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
        ));
        assert!(broker.write_all(&header[4..]).is_err());
        Ok(())
    }

    #[test]
    fn truncated_client_does_not_desynchronize_broker_or_lose_rights() -> io::Result<()> {
        let (ctl, mut broker) = UnixStream::pair()?;
        let (mut client, server) = UnixStream::pair()?;
        client.write_all(b"WCN1")?;
        drop(client);
        assert!(relay(server, &ctl).is_err());
        let (mut client, server) = UnixStream::pair()?;
        let mut header = [0; 24];
        header[..4].copy_from_slice(b"WCN1");
        header[4] = 8;
        let (file, mut peer) = UnixStream::pair()?;
        client.write_all(&header)?;
        send_with_fds(broker.as_fd(), &header, &[file.as_fd()])?;
        relay(server, &ctl)?;
        let mut request = [0; 24];
        broker.read_exact(&mut request)?;
        assert_eq!(request, header);
        let (_, mut fds) = recv_with_fds(client.as_fd(), &mut request, 1)?;
        let mut received = UnixStream::from(fds.pop().ok_or(io::ErrorKind::InvalidData)?);
        received.write_all(b"x")?;
        let mut data = [0];
        peer.read_exact(&mut data)?;
        assert_eq!(data, *b"x");
        Ok(())
    }

    #[test]
    fn stalled_clients_do_not_head_of_line_block_legitimate_client() -> io::Result<()> {
        let dir = std::env::temp_dir().join(format!(
            "wc-net-hol-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        fs::create_dir_all(&dir)?;
        let sock_path = dir.join("broker.sock");
        let listener = UnixListener::bind(&sock_path)?;
        let (ctl, mut broker) = UnixStream::pair()?;

        let broker_thread = std::thread::spawn(move || {
            let mut hdr = [0u8; 24];
            if broker.read_exact(&mut hdr).is_ok() {
                let len = u32::from_le_bytes(hdr[12..16].try_into().unwrap()) as usize;
                let mut payload = vec![0u8; len];
                if broker.read_exact(&mut payload).is_ok() {
                    let _ = broker.write_all(&hdr);
                    let _ = broker.write_all(&payload);
                }
            }
        });

        let _server_thread = std::thread::spawn(move || {
            serve_listener(listener, ctl, MAX_CONCURRENT_NET_CLIENTS, None);
        });

        // 5 stalled clients each write 4 bytes and sit idle.
        let mut stalled = Vec::new();
        for _ in 0..5 {
            let mut s = UnixStream::connect(&sock_path)?;
            s.write_all(b"WCN1")?;
            stalled.push(s);
        }

        // 6th legitimate client must complete promptly (< 100ms, not 5 * 650ms).
        let start = std::time::Instant::now();
        let mut good = UnixStream::connect(&sock_path)?;
        good.set_read_timeout(Some(Duration::from_secs(1)))?;
        let mut req = [0u8; 24];
        req[..4].copy_from_slice(b"WCN1");
        req[4] = 4;
        req[12..16].copy_from_slice(&2u32.to_le_bytes());
        good.write_all(&req)?;
        good.write_all(b"ok")?;
        let mut rep_hdr = [0u8; 24];
        good.read_exact(&mut rep_hdr)?;
        let mut rep_body = [0u8; 2];
        good.read_exact(&mut rep_body)?;
        let elapsed = start.elapsed();
        assert_eq!(rep_hdr, req);
        assert_eq!(&rep_body, b"ok");
        assert!(
            elapsed < Duration::from_millis(150),
            "legitimate client was stalled by head-of-line blocking: {elapsed:?}"
        );

        drop(stalled);
        broker_thread.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn ownership_isolates_namespaces_sockets_and_forwards_across_processes() {
        fn hdr(op: u16, ns: u64, len: u32) -> [u8; 24] {
            let mut h = [0u8; 24];
            h[..4].copy_from_slice(b"WCN1");
            h[4..6].copy_from_slice(&op.to_le_bytes());
            h[12..16].copy_from_slice(&len.to_le_bytes());
            h[16..24].copy_from_slice(&ns.to_le_bytes());
            h
        }
        fn v4_addr(ip: [u8; 4], port: u16) -> [u8; 24] {
            let mut b = [0u8; 24];
            b[0] = 2;
            b[2..4].copy_from_slice(&port.to_be_bytes());
            b[4..8].copy_from_slice(&ip);
            b
        }
        fn v4_mapped_v6_addr(ip: [u8; 4], port: u16) -> [u8; 24] {
            let mut b = [0u8; 24];
            b[0] = 10;
            b[2..4].copy_from_slice(&port.to_be_bytes());
            b[14] = 0xff;
            b[15] = 0xff;
            b[16..20].copy_from_slice(&ip);
            b
        }

        let owner_a = 1001;
        let owner_b = 2002;
        let mut own = NetOwnership::with_liveness(|_| true);

        // Owner A creates namespace 42.
        let h_create = hdr(OP_NET_NS_CREATE, 42, 0);
        own.authorize(owner_a, &h_create, &[], false, None).unwrap();
        own.record_success(owner_a, &h_create, &[], &h_create, &[], None);

        // Owner B cannot destroy, query, vfs_read, path, or use namespace 42.
        let h_destroy = hdr(OP_NET_NS_DESTROY, 42, 0);
        assert_eq!(
            own.authorize(owner_b, &h_destroy, &[], false, None),
            Err(-(libc::EPERM as i16))
        );
        assert_eq!(
            own.authorize(owner_b, &hdr(OP_NET_QUERY, 42, 0), &[], false, None),
            Err(-(libc::EPERM as i16))
        );
        assert_eq!(
            own.authorize(
                owner_b,
                &hdr(OP_NET_VFS_READ, 42, 13),
                b"/proc/net/dev",
                false,
                None,
            ),
            Err(-(libc::EPERM as i16))
        );
        assert_eq!(
            own.authorize(
                owner_b,
                &hdr(OP_NET_PATH, 42, 24),
                &v4_addr([127, 0, 0, 1], 80),
                false,
                None,
            ),
            Err(-(libc::EPERM as i16))
        );
        // Owner A retains query/vfs_read/path on its own namespace 42, and root ns 0 stays readable.
        own.authorize(owner_a, &hdr(OP_NET_QUERY, 42, 0), &[], false, None)
            .unwrap();
        own.authorize(
            owner_a,
            &hdr(OP_NET_VFS_READ, 42, 13),
            b"/proc/net/dev",
            false,
            None,
        )
        .unwrap();
        own.authorize(
            owner_b,
            &hdr(OP_NET_VFS_READ, 0, 13),
            b"/proc/net/dev",
            false,
            None,
        )
        .unwrap();

        // Untrusted process cannot mutate bridge policy or send unknown opcodes.
        assert_eq!(
            own.authorize(
                owner_b,
                &hdr(OP_NET_BRIDGE_POLICY, 0, 8),
                b"\x01podman0",
                false,
                None,
            ),
            Err(-(libc::EPERM as i16))
        );
        own.authorize(
            owner_a,
            &hdr(OP_NET_BRIDGE_POLICY, 0, 8),
            b"\x01podman0",
            true,
            None,
        )
        .unwrap();
        assert_eq!(
            own.authorize(
                owner_a,
                &hdr(OP_NET_BRIDGE_POLICY, 42, 8),
                b"\x01podman0",
                true,
                None,
            ),
            Err(-(libc::EPERM as i16))
        );
        assert_eq!(
            own.authorize(owner_a, &hdr(999, 0, 0), &[], true, None),
            Err(-(libc::EPERM as i16))
        );

        // Owner A opens TCP listener on root ns 0: 0.0.0.0:8080 and UDP socket 127.0.0.1:5353.
        let listen_any = v4_addr([0, 0, 0, 0], 8080);
        let h_listen = hdr(OP_NET_TCP_LISTEN, 0, 24);
        own.authorize(owner_a, &h_listen, &listen_any, false, None)
            .unwrap();
        own.record_success(owner_a, &h_listen, &listen_any, &h_listen, &listen_any, None);

        let udp_a = v4_addr([127, 0, 0, 1], 5353);
        let h_udp = hdr(OP_NET_UDP_OPEN, 0, 24);
        own.authorize(owner_a, &h_udp, &udp_a, false, None)
            .unwrap();
        own.record_success(owner_a, &h_udp, &udp_a, &h_udp, &udp_a, None);

        // Owner B cannot TCP_ACCEPT (even via concrete 127.0.0.1 or ::ffff:127.0.0.1),
        // UDP_RECV, UDP_SEND, or CLOSE Owner A's sockets.
        let concrete = v4_addr([127, 0, 0, 1], 8080);
        let mapped = v4_mapped_v6_addr([127, 0, 0, 1], 8080);
        assert_eq!(
            own.authorize(owner_b, &hdr(OP_NET_TCP_ACCEPT, 0, 24), &concrete, false, None),
            Err(-(libc::EPERM as i16))
        );
        assert_eq!(
            own.authorize(owner_b, &hdr(OP_NET_TCP_ACCEPT, 0, 24), &mapped, false, None),
            Err(-(libc::EPERM as i16))
        );
        assert_eq!(
            own.authorize(owner_b, &hdr(OP_NET_UDP_RECV, 0, 24), &udp_a, false, None),
            Err(-(libc::EPERM as i16))
        );
        let mut udp_send_body = udp_a.to_vec();
        udp_send_body.extend_from_slice(&v4_addr([127, 0, 0, 1], 9999));
        udp_send_body.extend_from_slice(b"spoof");
        assert_eq!(
            own.authorize(
                owner_b,
                &hdr(OP_NET_UDP_SEND, 0, udp_send_body.len() as u32),
                &udp_send_body,
                false,
                None,
            ),
            Err(-(libc::EPERM as i16))
        );
        assert_eq!(
            own.authorize(owner_b, &hdr(OP_NET_CLOSE, 0, 24), &listen_any, false, None),
            Err(-(libc::EPERM as i16))
        );
        let mut close_udp = udp_a.to_vec();
        close_udp.push(17);
        assert_eq!(
            own.authorize(owner_b, &hdr(OP_NET_CLOSE, 0, 25), &close_udp, false, None),
            Err(-(libc::EPERM as i16))
        );

        // D2: Reverse wildcard check — Owner B requesting 0.0.0.0:5353 or [::]:5353
        // must be rejected when Owner A owns specific IP 127.0.0.1:5353.
        let udp_any_v4 = v4_addr([0, 0, 0, 0], 5353);
        let mut udp_any_v6 = [0u8; 24];
        udp_any_v6[0] = 10;
        udp_any_v6[2..4].copy_from_slice(&5353u16.to_be_bytes());
        assert_eq!(
            own.authorize(owner_b, &hdr(OP_NET_UDP_OPEN, 0, 24), &udp_any_v4, false, None),
            Err(-(libc::EPERM as i16))
        );
        assert_eq!(
            own.authorize(owner_b, &hdr(OP_NET_UDP_OPEN, 0, 24), &udp_any_v6, false, None),
            Err(-(libc::EPERM as i16))
        );
        assert_eq!(
            own.authorize(owner_b, &hdr(OP_NET_UDP_RECV, 0, 24), &udp_any_v4, false, None),
            Err(-(libc::EPERM as i16))
        );
        let mut close_any_udp = udp_any_v4.to_vec();
        close_any_udp.push(17);
        assert_eq!(
            own.authorize(
                owner_b,
                &hdr(OP_NET_CLOSE, 0, 25),
                &close_any_udp,
                false,
                None,
            ),
            Err(-(libc::EPERM as i16))
        );

        // Owner A retains full access and can close & destroy cleanly.
        own.authorize(owner_a, &hdr(OP_NET_TCP_ACCEPT, 0, 24), &concrete, false, None)
            .unwrap();
        own.authorize(owner_a, &hdr(OP_NET_UDP_RECV, 0, 24), &udp_a, false, None)
            .unwrap();
        own.authorize(owner_a, &hdr(OP_NET_CLOSE, 0, 25), &close_udp, false, None)
            .unwrap();
        own.record_success(
            owner_a,
            &hdr(OP_NET_CLOSE, 0, 25),
            &close_udp,
            &hdr(OP_NET_CLOSE, 0, 0),
            &[],
            None,
        );
        own.authorize(owner_a, &h_destroy, &[], false, None)
            .unwrap();
        own.record_success(owner_a, &h_destroy, &[], &h_destroy, &[], None);
        assert!(own.ns_owners.is_empty());
    }

    #[test]
    fn dead_pid_ownership_reaps_ephemeral_endpoints_without_destroying_persistent_netns() {
        let mut child = Command::new("/bin/sh")
            .args(["-c", "exit 0"])
            .spawn()
            .expect("spawn short-lived child");
        let dead_pid = child.id() as i32;
        let _ = child.wait();
        let live_pid = std::process::id() as i32;
        assert!(!os_pid_is_alive(dead_pid));
        assert!(os_pid_is_alive(live_pid));

        let mut own = NetOwnership::default();
        let h_create = build_request_header(OP_NET_NS_CREATE, 1, 77, 0);
        own.record_success(dead_pid, &h_create, &[], &h_create, &[], None);
        let addr = encode_canonical_addr(CanonicalAddr {
            port: 9090,
            ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        });
        let h_listen = build_request_header(OP_NET_TCP_LISTEN, 2, 0, 24);
        own.record_success(dead_pid, &h_listen, &addr, &h_listen, &addr, None);

        // Before reap, live_pid sees -EPERM on dead_pid's endpoint and netns.
        assert_eq!(
            own.authorize(live_pid, &h_listen, &addr, false, None),
            Err(-(libc::EPERM as i16))
        );
        assert_eq!(
            own.authorize(live_pid, &h_create, &[], false, None),
            Err(-(libc::EPERM as i16))
        );
        // After reap, dead_pid's ephemeral endpoint IS reclaimed for broker cleanup,
        // while persistent network namespace 77 is NOT destroyed prematurely.
        let reaped = own.reap_dead(None);
        assert!(
            reaped.namespaces.is_empty(),
            "dead creator PID must not prematurely destroy persistent netns"
        );
        assert_eq!(reaped.endpoints.len(), 1);
        assert!(own.ns_owners.contains_key(&77));
        assert!(own.endpoint_owners.is_empty());
        own.authorize(live_pid, &h_listen, &addr, false, None)
            .unwrap();
        // Without container auth, unrelated live_pid still cannot hijack ns 77.
        assert_eq!(
            own.authorize(live_pid, &h_create, &[], false, None),
            Err(-(libc::EPERM as i16))
        );
    }

    #[test]
    fn rc7_detached_podman_and_sibling_netavark_authorized_while_unpriv_and_foreign_userns_blocked() {
        use crate::daemon::ContainerProcInfo;

        let mut child = Command::new("/bin/sh")
            .args(["-c", "exit 0"])
            .spawn()
            .expect("spawn short-lived crun");
        let dead_crun_pid = child.id() as i32;
        let _ = child.wait();
        assert!(!os_pid_is_alive(dead_crun_pid));

        let netavark_pid = 40_001;
        let detached_ctr_pid = 40_002;
        let podman_rm_pid = 40_003;
        let unpriv_u1000_pid = 40_004;
        let foreign_userns_pid = 40_005;
        let same_child_userns_pid = 40_006;

        let init_uns = 4_026_531_837;
        let init_net = 4_026_531_840;
        let child_uns = 4_026_532_100;
        let other_child_uns = 4_026_532_200;

        let mut auth = ContainerProcAuth {
            initial_user_ns: init_uns,
            initial_net_ns: init_net,
            ..ContainerProcAuth::default()
        };
        auth.user_ns_parents.insert(child_uns, init_uns);
        auth.user_ns_parents.insert(other_child_uns, init_uns);

        let mk_proc = |vpid,
                       host_pid,
                       user_ns,
                       net_ns,
                       euid,
                       is_init_root,
                       has_net_init,
                       has_cap_net| ContainerProcInfo {
            vpid,
            tgid: vpid,
            host_pid,
            user_ns,
            top_non_init_user_ns: 0,
            pid_ns: 1,
            mnt_ns: 1,
            net_ns,
            mnt_owner_user_ns: user_ns,
            kuid: euid,
            euid,
            can_set_context_mgr: is_init_root,
            is_initial_userns_root: is_init_root,
            has_sys_admin_in_init: is_init_root,
            has_net_admin_in_init: has_net_init,
            has_sys_admin_in_mnt_ns: is_init_root,
            has_cap_sys_admin: is_init_root || has_cap_net,
            has_cap_net_admin: has_cap_net,
            is_running: true,
        };

        auth.by_host_pid.insert(
            dead_crun_pid,
            mk_proc(10, dead_crun_pid, init_uns, init_net, 0, true, true, true),
        );
        auth.by_host_pid.insert(
            netavark_pid,
            mk_proc(11, netavark_pid, init_uns, init_net, 0, true, true, true),
        );
        auth.by_host_pid.insert(
            detached_ctr_pid,
            mk_proc(12, detached_ctr_pid, init_uns, init_net, 0, true, true, true),
        );
        auth.by_host_pid.insert(
            podman_rm_pid,
            mk_proc(13, podman_rm_pid, init_uns, init_net, 0, true, true, true),
        );
        auth.by_host_pid.insert(
            unpriv_u1000_pid,
            mk_proc(
                14,
                unpriv_u1000_pid,
                init_uns,
                init_net,
                1000,
                false,
                false,
                false,
            ),
        );
        auth.by_host_pid.insert(
            foreign_userns_pid,
            mk_proc(
                15,
                foreign_userns_pid,
                other_child_uns,
                4_026_532_201,
                1000,
                false,
                false,
                true,
            ),
        );
        auth.by_host_pid.insert(
            same_child_userns_pid,
            mk_proc(
                16,
                same_child_userns_pid,
                child_uns,
                4_026_532_101,
                1000,
                false,
                false,
                true,
            ),
        );

        let mut own = NetOwnership::default();
        let ctr_ns = 4_026_532_001;
        let h_create = build_request_header(OP_NET_NS_CREATE, 1, ctr_ns, 0);
        let h_mutate = build_request_header(OP_NET_MUTATE, 2, ctr_ns, 4);
        let empty_fds = 0u32.to_le_bytes();
        let h_query = build_request_header(OP_NET_QUERY, 3, ctr_ns, 0);
        let h_destroy = build_request_header(OP_NET_NS_DESTROY, 4, ctr_ns, 0);

        // 1. crun/buildah creates netns for container (H2-3 / D2).
        own.authorize(dead_crun_pid, &h_create, &[], false, Some(&auth))
            .unwrap();
        own.record_success(
            dead_crun_pid,
            &h_create,
            &[],
            &h_create,
            &[],
            Some(&auth),
        );

        // 2. Sibling netavark (different host PID, initial-userns root / CAP_NET_ADMIN)
        // configures the netns created by crun/buildah (fixes H2-3 -EPERM).
        own.authorize(netavark_pid, &h_create, &[], false, Some(&auth))
            .unwrap();
        own.authorize(netavark_pid, &h_mutate, &empty_fds, false, Some(&auth))
            .unwrap();
        own.authorize(netavark_pid, &h_query, &[], false, Some(&auth))
            .unwrap();

        // 3. Creator PID (podman run -d / crun) exits and reap_dead() runs:
        // netns MUST remain alive in ns_owners and MUST NOT emit OP_NET_NS_DESTROY.
        let reaped = own.reap_dead(Some(&auth));
        assert!(reaped.namespaces.is_empty());
        assert!(own.ns_owners.contains_key(&ctr_ns));

        // 4. Detached container continues operating in ctr_ns after creator exited.
        own.authorize(detached_ctr_pid, &h_query, &[], false, Some(&auth))
            .unwrap();

        // 5. Unprivileged uid=1000 and isolated CLONE_NEWUSER processes STAY blocked (-EPERM),
        // even after the creator host PID exited!
        assert_eq!(
            own.authorize(unpriv_u1000_pid, &h_query, &[], false, Some(&auth)),
            Err(-(libc::EPERM as i16))
        );
        assert_eq!(
            own.authorize(unpriv_u1000_pid, &h_destroy, &[], false, Some(&auth)),
            Err(-(libc::EPERM as i16))
        );
        assert_eq!(
            own.authorize(foreign_userns_pid, &h_mutate, &[], false, Some(&auth)),
            Err(-(libc::EPERM as i16))
        );
        assert_eq!(
            own.authorize(foreign_userns_pid, &h_destroy, &[], false, Some(&auth)),
            Err(-(libc::EPERM as i16))
        );

        // 6. Explicit OP_NET_NS_DESTROY from podman rm cleans up the netns.
        own.authorize(podman_rm_pid, &h_destroy, &[], false, Some(&auth))
            .unwrap();
        own.record_success(
            podman_rm_pid,
            &h_destroy,
            &[],
            &h_destroy,
            &[],
            Some(&auth),
        );
        assert!(!own.ns_owners.contains_key(&ctr_ns));

        // 7. A netns created inside child_uns isolates foreign other_child_uns and
        // unprivileged uid=1000, while remaining reachable to initial-userns root.
        let userns_net = 4_026_532_199;
        let h_uc = build_request_header(OP_NET_NS_CREATE, 5, userns_net, 0);
        let h_uq = build_request_header(OP_NET_QUERY, 6, userns_net, 0);
        own.authorize(same_child_userns_pid, &h_uc, &[], false, Some(&auth))
            .unwrap();
        own.record_success(
            same_child_userns_pid,
            &h_uc,
            &[],
            &h_uc,
            &[],
            Some(&auth),
        );
        assert_eq!(
            own.authorize(foreign_userns_pid, &h_uq, &[], false, Some(&auth)),
            Err(-(libc::EPERM as i16))
        );
        assert_eq!(
            own.authorize(unpriv_u1000_pid, &h_uq, &[], false, Some(&auth)),
            Err(-(libc::EPERM as i16))
        );
        own.authorize(podman_rm_pid, &h_uq, &[], false, Some(&auth))
            .unwrap();
    }

    #[test]
    fn slow_drip_client_hits_total_wall_clock_request_deadline() -> io::Result<()> {
        let (mut client, mut server) = UnixStream::pair()?;
        let dripper = std::thread::spawn(move || {
            let mut hdr = [0u8; 24];
            hdr[..4].copy_from_slice(b"WCN1");
            hdr[4] = 4;
            hdr[12..16].copy_from_slice(&4096u32.to_le_bytes());
            if client.write_all(&hdr).is_err() {
                return;
            }
            for _ in 0..40 {
                if client.write_all(&[b'x']).is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(30));
            }
        });
        let started = Instant::now();
        let err = read_client_request_with_deadlines(
            &mut server,
            Duration::from_millis(200),
            Duration::from_millis(120),
        )
        .unwrap_err();
        let elapsed = started.elapsed();
        assert!(
            matches!(err.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock),
            "unexpected error: {err:?}"
        );
        assert!(
            elapsed < Duration::from_millis(500),
            "drip client exceeded total wall-clock deadline: {elapsed:?}"
        );
        drop(server);
        let _ = dripper.join();
        Ok(())
    }

    #[test]
    fn port_forward_target_blocks_cross_table_hijack_and_reaps_48byte_del() -> io::Result<()> {
        let mut child = Command::new("/bin/sh")
            .args(["-c", "exit 0"])
            .spawn()
            .expect("spawn short-lived child");
        let dead_pid = child.id() as i32;
        let _ = child.wait();
        let other_pid = std::process::id() as i32;

        let host = CanonicalAddr {
            port: 18080,
            ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        };
        let target = CanonicalAddr {
            port: 18081,
            ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        };
        let mut fwd_body = [0u8; 48];
        fwd_body[..24].copy_from_slice(&encode_canonical_addr(host));
        fwd_body[24..48].copy_from_slice(&encode_canonical_addr(target));
        let h_add = build_request_header(OP_NET_PORT_FWD_ADD, 1, 0, 48);

        let mut own = NetOwnership::with_liveness(|_| true);
        own.authorize(dead_pid, &h_add, &fwd_body, false, None)
            .unwrap();
        own.record_success(dead_pid, &h_add, &fwd_body, &h_add, &[], None);

        // Defect 8: Other PID cannot listen/accept/close or add conflicting forward on target.
        let target_bytes = encode_canonical_addr(target);
        let target_any = encode_canonical_addr(CanonicalAddr {
            port: target.port,
            ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        });
        assert_eq!(
            own.authorize(
                other_pid,
                &build_request_header(OP_NET_TCP_LISTEN, 2, 0, 24),
                &target_bytes,
                false,
                None,
            ),
            Err(-(libc::EPERM as i16))
        );
        assert_eq!(
            own.authorize(
                other_pid,
                &build_request_header(OP_NET_TCP_LISTEN, 3, 0, 24),
                &target_any,
                false,
                None,
            ),
            Err(-(libc::EPERM as i16))
        );
        assert_eq!(
            own.authorize(
                other_pid,
                &build_request_header(OP_NET_TCP_ACCEPT, 4, 0, 24),
                &target_bytes,
                false,
                None,
            ),
            Err(-(libc::EPERM as i16))
        );
        assert_eq!(
            own.authorize(
                other_pid,
                &build_request_header(OP_NET_CLOSE, 5, 0, 24),
                &target_bytes,
                false,
                None,
            ),
            Err(-(libc::EPERM as i16))
        );
        let mut alt_fwd = [0u8; 48];
        alt_fwd[..24].copy_from_slice(&encode_canonical_addr(CanonicalAddr {
            port: 18082,
            ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        }));
        alt_fwd[24..48].copy_from_slice(&target_bytes);
        assert_eq!(
            own.authorize(other_pid, &h_add, &alt_fwd, false, None),
            Err(-(libc::EPERM as i16))
        );

        // Defect 7: Dead-PID reaping sends full 48-byte (host + target) OP_NET_PORT_FWD_DEL.
        let (ctl, mut mock_broker) = UnixStream::pair()?;
        let mut state = BrokerState {
            ctl,
            ownership: NetOwnership::default(),
            proc_auth: None,
            trusted_broker_exe: None,
            cleanup_req_id: 100,
        };
        state
            .ownership
            .record_success(dead_pid, &h_add, &fwd_body, &h_add, &[], None);
        let reaped = state.ownership.reap_dead(None);
        assert_eq!(reaped.forwards, vec![(0, host, target)]);
        assert!(state.ownership.forward_targets.is_empty());

        let broker_task = std::thread::spawn(move || -> io::Result<([u8; 24], Vec<u8>)> {
            let mut hdr = [0u8; 24];
            mock_broker.read_exact(&mut hdr)?;
            let len = u32::from_le_bytes(hdr[12..16].try_into().unwrap()) as usize;
            let mut payload = vec![0u8; len];
            mock_broker.read_exact(&mut payload)?;
            let mut rep = hdr;
            rep[12..16].copy_from_slice(&0u32.to_le_bytes());
            mock_broker.write_all(&rep)?;
            Ok((hdr, payload))
        });

        cleanup_reaped_on_broker(&mut state, reaped, None)?;
        let (hdr, payload) = broker_task.join().unwrap()?;
        assert_eq!(u16::from_le_bytes([hdr[4], hdr[5]]), OP_NET_PORT_FWD_DEL);
        assert_eq!(payload.len(), 48);
        assert_eq!(payload.as_slice(), &fwd_body);
        Ok(())
    }

    #[test]
    fn round12_defect4_net_admin_isolation_quotas_and_non_init_reaping() {
        let init_uns = 4_026_531_837;
        let init_net = 4_026_531_840;
        let child_uns = 4_026_532_100;
        let child_net = 4_026_532_101;

        let root_pid = 50_001;
        let u1000_pid = 50_002;
        let userns_admin_pid = 50_003;
        let userns_unpriv_shared_net_pid = 50_004;

        let mk_proc = |vpid,
                       host_pid,
                       user_ns,
                       net_ns,
                       euid,
                       is_init_root,
                       has_net_init,
                       has_cap_net| ContainerProcInfo {
            vpid,
            tgid: vpid,
            host_pid,
            user_ns,
            top_non_init_user_ns: 0,
            pid_ns: 1,
            mnt_ns: 1,
            net_ns,
            mnt_owner_user_ns: user_ns,
            kuid: euid,
            euid,
            can_set_context_mgr: is_init_root,
            is_initial_userns_root: is_init_root,
            has_sys_admin_in_init: is_init_root,
            has_net_admin_in_init: has_net_init,
            has_sys_admin_in_mnt_ns: is_init_root,
            has_cap_sys_admin: is_init_root || has_cap_net,
            has_cap_net_admin: has_cap_net,
            is_running: true,
        };

        let mut auth = ContainerProcAuth {
            initial_user_ns: init_uns,
            initial_net_ns: init_net,
            ..ContainerProcAuth::default()
        };
        auth.user_ns_parents.insert(child_uns, init_uns);

        let root_info = mk_proc(1, root_pid, init_uns, init_net, 0, true, true, true);
        let u1000_info = mk_proc(2, u1000_pid, init_uns, init_net, 1000, false, false, false);
        let uns_admin_info = mk_proc(
            3,
            userns_admin_pid,
            child_uns,
            child_net,
            0,
            false,
            false,
            true,
        );
        let uns_unpriv_info = mk_proc(
            4,
            userns_unpriv_shared_net_pid,
            child_uns,
            child_net,
            1000,
            false,
            false,
            false,
        );
        for info in [root_info, u1000_info, uns_admin_info, uns_unpriv_info] {
            auth.procs.insert(info.vpid, info);
            auth.by_host_pid.insert(info.host_pid, info);
        }

        let mut own = NetOwnership::with_liveness(|_| true);

        // 4a: Unprivileged uid=1000 AND CLONE_NEWUSER guests MUST get -EPERM on ns=0
        //     mutating/admin operations, while uid=1000 read/socket ops on ns=0 keep working!
        let mut_ioctl_siocsifflags = 0x8914u32.to_le_bytes();
        let ro_ioctl_siocgifflags = 0x8913u32.to_le_bytes();
        let bind_addr = encode_canonical_addr(CanonicalAddr {
            port: 19090,
            ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        });
        let mut fwd_body = [0u8; 48];
        fwd_body[..24].copy_from_slice(&bind_addr);
        fwd_body[24..48].copy_from_slice(&encode_canonical_addr(CanonicalAddr {
            port: 19091,
            ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        }));

        for guest_pid in [u1000_pid, userns_admin_pid] {
            assert_eq!(
                own.authorize(
                    guest_pid,
                    &build_request_header(OP_NET_MUTATE, 1, 0, 0),
                    &[],
                    false,
                    Some(&auth),
                ),
                Err(-(libc::EPERM as i16))
            );
            assert_eq!(
                own.authorize(
                    guest_pid,
                    &build_request_header(OP_NET_IOCTL, 2, 0, 4),
                    &mut_ioctl_siocsifflags,
                    false,
                    Some(&auth),
                ),
                Err(-(libc::EPERM as i16))
            );
            assert_eq!(
                own.authorize(
                    guest_pid,
                    &build_request_header(OP_NET_HOST_REFRESH, 3, 0, 0),
                    &[],
                    false,
                    Some(&auth),
                ),
                Err(-(libc::EPERM as i16))
            );
            assert_eq!(
                own.authorize(
                    guest_pid,
                    &build_request_header(OP_NET_INTERNAL, 4, 0, 5),
                    &[0, 0, 0, 0, 1],
                    false,
                    Some(&auth),
                ),
                Err(-(libc::EPERM as i16))
            );
            assert_eq!(
                own.authorize(
                    guest_pid,
                    &build_request_header(OP_NET_PORT_FWD_ADD, 5, 0, 48),
                    &fwd_body,
                    false,
                    Some(&auth),
                ),
                Err(-(libc::EPERM as i16))
            );
        }
        // Normal uid=1000 read/socket ops on ns=0 MUST still succeed.
        own.authorize(
            u1000_pid,
            &build_request_header(OP_NET_QUERY, 10, 0, 0),
            &[],
            false,
            Some(&auth),
        )
        .unwrap();
        own.authorize(
            u1000_pid,
            &build_request_header(OP_NET_VFS_READ, 11, 0, 13),
            b"/proc/net/dev",
            false,
            Some(&auth),
        )
        .unwrap();
        own.authorize(
            u1000_pid,
            &build_request_header(OP_NET_IOCTL, 12, 0, 4),
            &ro_ioctl_siocgifflags,
            false,
            Some(&auth),
        )
        .unwrap();
        own.authorize(
            u1000_pid,
            &build_request_header(OP_NET_TCP_LISTEN, 13, 0, 24),
            &bind_addr,
            false,
            Some(&auth),
        )
        .unwrap();
        // Initial-userns root succeeds on ns=0 admin ops.
        let empty_fds = 0u32.to_le_bytes();
        own.authorize(
            root_pid,
            &build_request_header(OP_NET_MUTATE, 14, 0, 4),
            &empty_fds,
            false,
            Some(&auth),
        )
        .unwrap();
        own.authorize(
            root_pid,
            &build_request_header(OP_NET_PORT_FWD_ADD, 15, 0, 48),
            &fwd_body,
            false,
            Some(&auth),
        )
        .unwrap();

        // 4b: Unprivileged uid=1000 in initial user_ns CANNOT create netnses (-EPERM),
        //     and an unprivileged child sharing `child_net` WITHOUT CAP_NET_ADMIN can read
        //     but CANNOT mutate or destroy `child_uns`'s netns (-EPERM)!
        assert_eq!(
            own.authorize(
                u1000_pid,
                &build_request_header(OP_NET_NS_CREATE, 20, 7000, 0),
                &[],
                false,
                Some(&auth),
            ),
            Err(-(libc::EPERM as i16))
        );
        let h_child_create = build_request_header(OP_NET_NS_CREATE, 21, 7001, 0);
        own.authorize(userns_admin_pid, &h_child_create, &[], false, Some(&auth))
            .unwrap();
        own.record_success(
            userns_admin_pid,
            &h_child_create,
            &[],
            &h_child_create,
            &[],
            Some(&auth),
        );
        // Unpriv child sharing child_net can query & listen, but NOT mutate or destroy!
        own.authorize(
            userns_unpriv_shared_net_pid,
            &build_request_header(OP_NET_QUERY, 22, 7001, 0),
            &[],
            false,
            Some(&auth),
        )
        .unwrap();
        own.authorize(
            userns_unpriv_shared_net_pid,
            &build_request_header(OP_NET_TCP_LISTEN, 23, 7001, 24),
            &bind_addr,
            false,
            Some(&auth),
        )
        .unwrap();
        assert_eq!(
            own.authorize(
                userns_unpriv_shared_net_pid,
                &build_request_header(OP_NET_MUTATE, 24, 7001, 0),
                &[],
                false,
                Some(&auth),
            ),
            Err(-(libc::EPERM as i16))
        );
        assert_eq!(
            own.authorize(
                userns_unpriv_shared_net_pid,
                &build_request_header(OP_NET_NS_DESTROY, 25, 7001, 0),
                &[],
                false,
                Some(&auth),
            ),
            Err(-(libc::EPERM as i16))
        );
        assert_eq!(
            own.authorize(
                userns_unpriv_shared_net_pid,
                &build_request_header(OP_NET_IOCTL, 26, 7001, 4),
                &mut_ioctl_siocsifflags,
                false,
                Some(&auth),
            ),
            Err(-(libc::EPERM as i16))
        );
        // Admin in child_uns CAN mutate its own netns.
        own.authorize(
            userns_admin_pid,
            &build_request_header(OP_NET_MUTATE, 27, 7001, 4),
            &empty_fds,
            false,
            Some(&auth),
        )
        .unwrap();

        // 4c: Per-user_ns cap (32), global non-init cap (512), reserved headroom for
        //     initial-userns root Podman, and automatic reaping when non-init user_ns exits!
        for i in 1..MAX_NAMESPACES_PER_NON_INIT_USER_NS {
            let ns = 7001 + i as u64;
            let h = build_request_header(OP_NET_NS_CREATE, 100 + i as u32, ns, 0);
            own.authorize(userns_admin_pid, &h, &[], false, Some(&auth))
                .unwrap();
            own.record_success(userns_admin_pid, &h, &[], &h, &[], Some(&auth));
        }
        // 33rd namespace in the same non-init user_ns hits per-user_ns cap (-ENOSPC).
        assert_eq!(
            own.authorize(
                userns_admin_pid,
                &build_request_header(OP_NET_NS_CREATE, 200, 7999, 0),
                &[],
                false,
                Some(&auth),
            ),
            Err(-(libc::ENOSPC as i16))
        );

        // Fill up to MAX_NON_INIT_USER_NS_NAMESPACES_TOTAL (512) across 16 distinct non-init user_ns.
        for g in 1..(MAX_NON_INIT_USER_NS_NAMESPACES_TOTAL / MAX_NAMESPACES_PER_NON_INIT_USER_NS) {
            let uns = 4_026_540_000 + g as u64;
            let pid = 60_000 + g as i32;
            let vpid = 100 + g as i32;
            auth.user_ns_parents.insert(uns, init_uns);
            let info = mk_proc(vpid, pid, uns, 4_026_550_000 + g as u64, 0, false, false, true);
            auth.procs.insert(vpid, info);
            auth.by_host_pid.insert(pid, info);
            for j in 0..MAX_NAMESPACES_PER_NON_INIT_USER_NS {
                let ns = 10_000 + (g * 100 + j) as u64;
                let h = build_request_header(OP_NET_NS_CREATE, 1000, ns, 0);
                own.authorize(pid, &h, &[], false, Some(&auth)).unwrap();
                own.record_success(pid, &h, &[], &h, &[], Some(&auth));
            }
        }
        assert_eq!(
            own.non_init_ns_count(Some(&auth)),
            MAX_NON_INIT_USER_NS_NAMESPACES_TOTAL
        );
        // A 17th non-init user_ns is blocked by global non-init cap (-ENOSPC)!
        let extra_uns = 4_026_599_999;
        let extra_pid = 69_999;
        auth.user_ns_parents.insert(extra_uns, init_uns);
        let extra_info = mk_proc(999, extra_pid, extra_uns, 4_026_599_998, 0, false, false, true);
        auth.procs.insert(999, extra_info);
        auth.by_host_pid.insert(extra_pid, extra_info);
        assert_eq!(
            own.authorize(
                extra_pid,
                &build_request_header(OP_NET_NS_CREATE, 2000, 99_999, 0),
                &[],
                false,
                Some(&auth),
            ),
            Err(-(libc::ENOSPC as i16))
        );

        // Initial-userns root Podman STILL succeeds creating its own namespace with reserved headroom!
        let podman_ns = 88_888;
        let h_pod = build_request_header(OP_NET_NS_CREATE, 2001, podman_ns, 0);
        own.authorize(root_pid, &h_pod, &[], false, Some(&auth))
            .unwrap();
        own.record_success(root_pid, &h_pod, &[], &h_pod, &[], Some(&auth));

        // When all processes in `child_uns` exit, `reap_dead(Some(&auth))` reaps all 32
        // namespaces owned by `child_uns` while preserving `podman_ns` (initial_ns.user)!
        auth.procs.remove(&uns_admin_info.vpid);
        auth.by_host_pid.remove(&uns_admin_info.host_pid);
        auth.procs.remove(&uns_unpriv_info.vpid);
        auth.by_host_pid.remove(&uns_unpriv_info.host_pid);
        let reaped = own.reap_dead(Some(&auth));
        assert_eq!(reaped.namespaces.len(), MAX_NAMESPACES_PER_NON_INIT_USER_NS);
        assert!(own.ns_owners.contains_key(&podman_ns));
        assert!(!own.ns_owners.contains_key(&7001));
    }

    #[test]
    fn round16_port_fwd_relay_normalizes_broker_frame_ns_to_zero_with_payload_ns() -> io::Result<()> {
        let (ctl, mut mock_broker) = UnixStream::pair()?;
        let (mut client, server) = UnixStream::pair()?;
        let state = Mutex::new(BrokerState {
            ctl,
            ownership: NetOwnership::default(),
            proc_auth: None,
            trusted_broker_exe: None,
            cleanup_req_id: 200,
        });

        let host = CanonicalAddr {
            port: 19190,
            ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        };
        let target = CanonicalAddr {
            port: 8080,
            ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        };
        let mut legacy_body = [0u8; 48];
        legacy_body[..24].copy_from_slice(&encode_canonical_addr(host));
        legacy_body[24..48].copy_from_slice(&encode_canonical_addr(target));
        let req_hdr = build_request_header(OP_NET_PORT_FWD_ADD, 7, 42, 48);

        let broker_task = std::thread::spawn(move || -> io::Result<([u8; 24], Vec<u8>)> {
            let mut hdr = [0u8; 24];
            mock_broker.read_exact(&mut hdr)?;
            let len = u32::from_le_bytes(hdr[12..16].try_into().unwrap()) as usize;
            let mut payload = vec![0u8; len];
            mock_broker.read_exact(&mut payload)?;
            let mut rep = hdr;
            rep[12..16].copy_from_slice(&0u32.to_le_bytes());
            mock_broker.write_all(&rep)?;
            Ok((hdr, payload))
        });

        client.write_all(&req_hdr)?;
        client.write_all(&legacy_body)?;
        relay_locked(server, &state)?;

        let mut client_rep = [0u8; 24];
        client.read_exact(&mut client_rep)?;
        assert_eq!(i16::from_le_bytes([client_rep[6], client_rep[7]]), 0);
        assert_eq!(u64::from_le_bytes(client_rep[16..24].try_into().unwrap()), 42);

        let (broker_hdr, broker_payload) = broker_task.join().unwrap()?;
        assert_eq!(
            u64::from_le_bytes(broker_hdr[16..24].try_into().unwrap()),
            0,
            "wc-hl-manager must forward OP_NET_PORT_FWD_ADD to wc-net-broker with frame.ns == 0"
        );
        assert_eq!(broker_payload.len(), 56);
        assert_eq!(&broker_payload[..48], &legacy_body);
        assert_eq!(
            u64::from_le_bytes(broker_payload[48..56].try_into().unwrap()),
            42
        );
        Ok(())
    }

    #[test]
    fn op_net_mutate_authorizes_every_fds_map_target_ns_and_rejects_malformed() {
        let mut auth = ContainerProcAuth {
            initial_user_ns: 1,
            initial_mnt_ns: 1,
            initial_net_ns: 1,
            ..ContainerProcAuth::default()
        };
        let child_uns_a = 100u64;
        let child_uns_b = 200u64;
        auth.user_ns_parents.insert(child_uns_a, 1);
        auth.user_ns_parents.insert(child_uns_b, 1);

        let mk_proc = |vpid: i32,
                       host_pid: i32,
                       user_ns: u64,
                       net_ns: u64,
                       kuid: u32,
                       is_init_root: bool,
                       has_net_admin_init: bool,
                       has_cap_net_admin: bool| ContainerProcInfo {
            vpid,
            tgid: vpid,
            host_pid,
            user_ns,
            top_non_init_user_ns: 0,
            pid_ns: 1,
            mnt_ns: 1,
            net_ns,
            mnt_owner_user_ns: user_ns,
            kuid,
            euid: if is_init_root || user_ns != 1 { 0 } else { kuid },
            can_set_context_mgr: is_init_root,
            is_initial_userns_root: is_init_root,
            has_sys_admin_in_init: is_init_root,
            has_net_admin_in_init: has_net_admin_init,
            has_sys_admin_in_mnt_ns: is_init_root || user_ns != 1,
            has_cap_sys_admin: is_init_root || user_ns != 1,
            has_cap_net_admin,
            is_running: true,
        };

        let root_pid = 80_001;
        let guest_a_pid = 80_002;
        let guest_b_pid = 80_003;
        auth.by_host_pid
            .insert(root_pid, mk_proc(1, root_pid, 1, 1, 0, true, true, true));
        auth.by_host_pid.insert(
            guest_a_pid,
            mk_proc(2, guest_a_pid, child_uns_a, 20, 1000, false, false, true),
        );
        auth.by_host_pid.insert(
            guest_b_pid,
            mk_proc(3, guest_b_pid, child_uns_b, 10, 1001, false, false, true),
        );

        let mut own = NetOwnership::default();
        for (pid, ns) in [(guest_b_pid, 10u64), (guest_a_pid, 20u64), (guest_a_pid, 21u64)] {
            let h = build_request_header(OP_NET_NS_CREATE, 1, ns, 0);
            own.authorize(pid, &h, &[], false, Some(&auth)).unwrap();
            own.record_success(pid, &h, &[], &h, &[], Some(&auth));
        }

        let encode_fds = |entries: &[(u32, u64)]| -> Vec<u8> {
            let mut out = Vec::with_capacity(4 + entries.len() * 12);
            out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
            for &(fd, target_ns) in entries {
                out.extend_from_slice(&fd.to_le_bytes());
                out.extend_from_slice(&target_ns.to_le_bytes());
            }
            out
        };

        // 1. Cross-namespace injection into ns=0 (host) via fds=[(42, 0)] MUST fail with -EPERM.
        let p_host = encode_fds(&[(42, 0)]);
        assert_eq!(
            own.authorize(
                guest_a_pid,
                &build_request_header(OP_NET_MUTATE, 10, 20, p_host.len() as u32),
                &p_host,
                false,
                Some(&auth),
            ),
            Err(-(libc::EPERM as i16))
        );

        // 2. Cross-namespace injection into sibling container ns=10 via fds=[(43, 10)] MUST fail with -EPERM.
        let p_sibling = encode_fds(&[(43, 10)]);
        assert_eq!(
            own.authorize(
                guest_a_pid,
                &build_request_header(OP_NET_MUTATE, 11, 20, p_sibling.len() as u32),
                &p_sibling,
                false,
                Some(&auth),
            ),
            Err(-(libc::EPERM as i16))
        );

        // 3. Mixed fds list where first entry is owned (21) and second is unauthorized (0) MUST fail with -EPERM.
        let p_mixed = encode_fds(&[(44, 21), (45, 0)]);
        assert_eq!(
            own.authorize(
                guest_a_pid,
                &build_request_header(OP_NET_MUTATE, 12, 20, p_mixed.len() as u32),
                &p_mixed,
                false,
                Some(&auth),
            ),
            Err(-(libc::EPERM as i16))
        );

        // 4. Legitimate cross-ns veth between two namespaces owned by the SAME user_ns (20 -> 21) SUCCEEDS.
        let p_same_owner = encode_fds(&[(44, 21)]);
        own.authorize(
            guest_a_pid,
            &build_request_header(OP_NET_MUTATE, 13, 20, p_same_owner.len() as u32),
            &p_same_owner,
            false,
            Some(&auth),
        )
        .unwrap();

        // 5. Initial-userns root moving veth peer from ns=0 into container ns=20 SUCCEEDS.
        let p_root_to_ctr = encode_fds(&[(50, 20)]);
        own.authorize(
            root_pid,
            &build_request_header(OP_NET_MUTATE, 14, 0, p_root_to_ctr.len() as u32),
            &p_root_to_ctr,
            false,
            Some(&auth),
        )
        .unwrap();

        // 6. Truncated payloads and absurd fds counts MUST return -EINVAL.
        let absurd_count = ((MAX_NETLINK_NS_FDS as u32) + 1).to_le_bytes();
        let overflow_count = u32::MAX.to_le_bytes();
        let mut trunc_entry = Vec::new();
        trunc_entry.extend_from_slice(&1u32.to_le_bytes());
        trunc_entry.extend_from_slice(&[0u8; 8]); // needs 12 bytes, only 8 provided
        for bad in [&[][..], &[0, 1][..], &trunc_entry[..], &absurd_count[..], &overflow_count[..]] {
            assert_eq!(
                own.authorize(
                    guest_a_pid,
                    &build_request_header(OP_NET_MUTATE, 15, 20, bad.len() as u32),
                    bad,
                    false,
                    Some(&auth),
                ),
                Err(-(libc::EINVAL as i16)),
                "expected -EINVAL for malformed OP_NET_MUTATE payload len={}",
                bad.len()
            );
        }
    }

    #[test]
    fn round18_defect1_check_ns_access_blocks_ns0_escape_exited_and_untracked_ns() {
        use crate::daemon::ExitedHostPidInfo;

        let init_uns = 4_026_531_837u64;
        let init_net = 4_026_531_840u64;
        let child_uns = 4_026_532_100u64;
        let child_net = 4_026_532_101u64;

        let mut auth = ContainerProcAuth {
            initial_user_ns: init_uns,
            initial_mnt_ns: 1,
            initial_net_ns: init_net,
            ..ContainerProcAuth::default()
        };
        auth.user_ns_parents.insert(child_uns, init_uns);

        let mk_proc = |vpid: i32,
                       host_pid: i32,
                       user_ns: u64,
                       net_ns: u64,
                       kuid: u32,
                       is_init_root: bool,
                       has_cap_net: bool| ContainerProcInfo {
            vpid,
            tgid: vpid,
            host_pid,
            user_ns,
            top_non_init_user_ns: 0,
            pid_ns: 1,
            mnt_ns: 1,
            net_ns,
            mnt_owner_user_ns: user_ns,
            kuid,
            euid: if is_init_root || user_ns != init_uns { 0 } else { kuid },
            can_set_context_mgr: is_init_root,
            is_initial_userns_root: is_init_root,
            has_sys_admin_in_init: is_init_root,
            has_net_admin_in_init: is_init_root,
            has_sys_admin_in_mnt_ns: is_init_root || user_ns != init_uns,
            has_cap_sys_admin: is_init_root || has_cap_net,
            has_cap_net_admin: has_cap_net,
            is_running: true,
        };

        let root_pid = 81_001;
        let init_u1000_pid = 81_002;
        let isolated_net_pid = 81_003;
        let isolated_same_net_unpriv_pid = 81_004;
        let ext_host_pid = 81_005;

        auth.by_host_pid.insert(
            root_pid,
            mk_proc(1, root_pid, init_uns, child_net, 0, true, true),
        );
        auth.by_host_pid.insert(
            init_u1000_pid,
            mk_proc(2, init_u1000_pid, init_uns, init_net, 1000, false, false),
        );
        auth.by_host_pid.insert(
            isolated_net_pid,
            mk_proc(3, isolated_net_pid, child_uns, child_net, 1000, false, true),
        );
        auth.by_host_pid.insert(
            isolated_same_net_unpriv_pid,
            mk_proc(
                4,
                isolated_same_net_unpriv_pid,
                child_uns,
                child_net,
                1000,
                false,
                false,
            ),
        );

        // Live OS child used as a tombstoned ExitedContainer peer.
        let mut exited_child = Command::new("/bin/sh")
            .args(["-c", "read _x"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn helper child");
        let exited_pid = exited_child.id() as i32;
        auth.exited_host_pids.insert(
            exited_pid,
            ExitedHostPidInfo {
                is_initial_userns_root: false,
                start_time: None,
                seq: 1,
            },
        );

        // Another live OS child whose parent is `std::process::id()` so we can also
        // test ContainerDescendant (non-init parent in by_host_pid).
        let mut desc_child = Command::new("/bin/sh")
            .args(["-c", "read _x"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn descendant helper");
        let desc_pid = desc_child.id() as i32;

        let mut own = NetOwnership::with_liveness(|_| true);
        let tracked_ns = 9001u64;
        let untracked_ns = 9999u64;
        let h_create = build_request_header(OP_NET_NS_CREATE, 1, tracked_ns, 0);
        own.authorize(isolated_net_pid, &h_create, &[], false, Some(&auth))
            .unwrap();
        own.record_success(
            isolated_net_pid,
            &h_create,
            &[],
            &h_create,
            &[],
            Some(&auth),
        );

        let bind_addr = encode_canonical_addr(CanonicalAddr {
            port: 19888,
            ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        });
        let ro_ioctl = 0x8913u32.to_le_bytes();

        // 1. Isolated LiveContainer (net_ns != initial_net_ns) MUST be denied (-EPERM)
        //    on EVERY read/socket/data-plane op targeting host ns=0!
        for (op, data) in [
            (OP_NET_QUERY, &[][..]),
            (OP_NET_VFS_READ, &b"/proc/net/tcp"[..]),
            (OP_NET_TCP_LISTEN, &bind_addr[..]),
            (OP_NET_TCP_CONNECT, &bind_addr[..]),
            (OP_NET_UDP_OPEN, &bind_addr[..]),
            (OP_NET_UDP_CONNECT, &bind_addr[..]),
            (OP_NET_UDP_SOCKET, &[][..]),
            (OP_NET_ICMP_OPEN, &[][..]),
            (OP_NET_IOCTL, &ro_ioctl[..]),
        ] {
            assert_eq!(
                own.authorize(
                    isolated_net_pid,
                    &build_request_header(op, 10, 0, data.len() as u32),
                    data,
                    false,
                    Some(&auth),
                ),
                Err(-(libc::EPERM as i16)),
                "isolated netns container must be denied op={op} on host ns=0"
            );
            // ExitedContainer must ALSO be denied on host ns=0 and untracked ns.
            assert_eq!(
                own.authorize(
                    exited_pid,
                    &build_request_header(op, 11, 0, data.len() as u32),
                    data,
                    false,
                    Some(&auth),
                ),
                Err(-(libc::EPERM as i16)),
                "exited container must be denied op={op} on host ns=0"
            );
        }

        // 2. ExitedContainer and non-init-admin LiveContainer MUST fail closed (-EPERM)
        //    on any untracked ns != 0 absent from self.ns_owners!
        for pid in [isolated_net_pid, init_u1000_pid, exited_pid] {
            assert_eq!(
                own.authorize(
                    pid,
                    &build_request_header(OP_NET_QUERY, 20, untracked_ns, 0),
                    &[],
                    false,
                    Some(&auth),
                ),
                Err(-(libc::EPERM as i16)),
                "pid={pid} must fail closed on untracked ns={untracked_ns}"
            );
        }
        // ExitedContainer must also be denied on tracked ns=9001.
        assert_eq!(
            own.authorize(
                exited_pid,
                &build_request_header(OP_NET_QUERY, 21, tracked_ns, 0),
                &[],
                false,
                Some(&auth),
            ),
            Err(-(libc::EPERM as i16))
        );

        // 3. Non-init ContainerDescendant (parent is isolated container) is denied on ns=0
        //    and untracked ns, while init-root ContainerDescendant succeeds.
        let self_pid = std::process::id() as i32;
        auth.by_host_pid.insert(
            self_pid,
            mk_proc(50, self_pid, child_uns, child_net, 1000, false, false),
        );
        assert_eq!(
            own.authorize(
                desc_pid,
                &build_request_header(OP_NET_QUERY, 30, 0, 0),
                &[],
                false,
                Some(&auth),
            ),
            Err(-(libc::EPERM as i16))
        );
        assert_eq!(
            own.authorize(
                desc_pid,
                &build_request_header(OP_NET_QUERY, 31, untracked_ns, 0),
                &[],
                false,
                Some(&auth),
            ),
            Err(-(libc::EPERM as i16))
        );
        // Flip parent to initial-userns root (Podman/netavark descendant): ns=0 succeeds.
        auth.by_host_pid.insert(
            self_pid,
            mk_proc(50, self_pid, init_uns, init_net, 0, true, true),
        );
        own.authorize(
            desc_pid,
            &build_request_header(OP_NET_QUERY, 32, 0, 0),
            &[],
            false,
            Some(&auth),
        )
        .unwrap();
        auth.by_host_pid.remove(&self_pid);

        // 4. Legitimate callers still succeed:
        //    - ExternalHost on ns=0
        //    - Normal uid=1000 in initial_net_ns on ns=0
        //    - Initial-userns root (Podman/netavark) even while inside child_net on ns=0 & tracked_ns
        //    - Isolated container & same-netns unpriv sibling on their own tracked_ns
        own.authorize(
            ext_host_pid,
            &build_request_header(OP_NET_QUERY, 40, 0, 0),
            &[],
            false,
            Some(&auth),
        )
        .unwrap();
        own.authorize(
            init_u1000_pid,
            &build_request_header(OP_NET_QUERY, 41, 0, 0),
            &[],
            false,
            Some(&auth),
        )
        .unwrap();
        own.authorize(
            root_pid,
            &build_request_header(OP_NET_QUERY, 42, 0, 0),
            &[],
            false,
            Some(&auth),
        )
        .unwrap();
        own.authorize(
            root_pid,
            &build_request_header(OP_NET_QUERY, 43, tracked_ns, 0),
            &[],
            false,
            Some(&auth),
        )
        .unwrap();
        own.authorize(
            isolated_net_pid,
            &build_request_header(OP_NET_TCP_LISTEN, 44, tracked_ns, 24),
            &bind_addr,
            false,
            Some(&auth),
        )
        .unwrap();
        own.authorize(
            isolated_same_net_unpriv_pid,
            &build_request_header(OP_NET_QUERY, 45, tracked_ns, 0),
            &[],
            false,
            Some(&auth),
        )
        .unwrap();

        drop(exited_child.stdin.take());
        drop(desc_child.stdin.take());
        let _ = exited_child.kill();
        let _ = exited_child.wait();
        let _ = desc_child.kill();
        let _ = desc_child.wait();
    }

    #[test]
    fn round19_defect6_nested_clone_newuser_shares_net_ns_per_owner_quota() {
        let init_uns = 1u64;
        let top_uns = 100u64;
        let nested_uns_a = 101u64;
        let nested_uns_b = 102u64;
        let sibling_uns = 200u64;

        let mut auth = ContainerProcAuth {
            initial_user_ns: init_uns,
            initial_mnt_ns: 1,
            initial_net_ns: 1,
            ..ContainerProcAuth::default()
        };
        auth.user_ns_parents.insert(top_uns, init_uns);
        auth.user_ns_parents.insert(nested_uns_a, top_uns);
        auth.user_ns_parents.insert(nested_uns_b, nested_uns_a);
        auth.user_ns_parents.insert(sibling_uns, init_uns);

        let mk_proc = |vpid: i32, host_pid: i32, user_ns: u64, top_non_init_user_ns: u64| ContainerProcInfo {
            vpid,
            tgid: vpid,
            host_pid,
            user_ns,
            top_non_init_user_ns,
            pid_ns: 1,
            mnt_ns: 1,
            net_ns: 1000 + vpid as u64,
            mnt_owner_user_ns: user_ns,
            kuid: 1000,
            euid: 0,
            can_set_context_mgr: false,
            is_initial_userns_root: false,
            has_sys_admin_in_init: false,
            has_net_admin_in_init: false,
            has_sys_admin_in_mnt_ns: true,
            has_cap_sys_admin: true,
            has_cap_net_admin: true,
            is_running: true,
        };

        let p_top = 82_001;
        let p_nested_a = 82_002;
        let p_nested_b = 82_003;
        let p_sibling = 82_004;
        auth.by_host_pid.insert(p_top, mk_proc(10, p_top, top_uns, top_uns));
        auth.by_host_pid
            .insert(p_nested_a, mk_proc(11, p_nested_a, nested_uns_a, top_uns));
        auth.by_host_pid
            .insert(p_nested_b, mk_proc(12, p_nested_b, nested_uns_b, top_uns));
        auth.by_host_pid
            .insert(p_sibling, mk_proc(13, p_sibling, sibling_uns, sibling_uns));

        let mut own = NetOwnership::default();
        // Create MAX_NAMESPACES_PER_NON_INIT_USER_NS namespaces across top_uns + nested_uns_a.
        for i in 0..MAX_NAMESPACES_PER_NON_INIT_USER_NS {
            let pid = if i % 2 == 0 { p_top } else { p_nested_a };
            let ns = 5000 + i as u64;
            let h = build_request_header(OP_NET_NS_CREATE, i as u32, ns, 0);
            own.authorize(pid, &h, &[], false, Some(&auth)).unwrap();
            own.record_success(pid, &h, &[], &h, &[], Some(&auth));
        }

        // Grandchild nested_uns_b MUST hit -ENOSPC (cannot multiply top_uns's quota!).
        let h_overflow = build_request_header(OP_NET_NS_CREATE, 99, 6000, 0);
        assert_eq!(
            own.authorize(p_nested_b, &h_overflow, &[], false, Some(&auth)),
            Err(-(libc::ENOSPC as i16))
        );

        // Even if nested_uns_a is GC'd from user_ns_parents, stored owner_top_user_ns still enforces cap!
        auth.user_ns_parents.remove(&nested_uns_a);
        assert_eq!(
            own.authorize(p_nested_b, &h_overflow, &[], false, Some(&auth)),
            Err(-(libc::ENOSPC as i16))
        );

        // Independent sibling container (sibling_uns) still gets its own quota!
        let h_sib = build_request_header(OP_NET_NS_CREATE, 100, 6001, 0);
        own.authorize(p_sibling, &h_sib, &[], false, Some(&auth))
            .unwrap();
    }
}
