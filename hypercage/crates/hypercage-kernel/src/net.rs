//! Pure-safe (`#![forbid(unsafe_code)]`) virtual networking integration wiring
//! `hypercage-net` (`VirtNetNs`, `VirtSwitch`, `VirtSocketRouter`, `FirewallPolicy`)
//! directly into `hypercage-kernel`'s syscall dispatcher and `/proc/net` + `/sys/class/net`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use hypercage_abi::errno::{EAFNOSUPPORT, EAGAIN, EFAULT, EINVAL};
use hypercage_abi::memory::GuestMemory;
use hypercage_abi::syscall::{AF_INET, AF_INET6};
use hypercage_net::{
    DenyHostGateway, FirewallPolicy, HostForwardContext, HostNetGateway, HostSocketHandle, NetNsId,
    RecordingHostGateway, ShutdownHow, StdHostNetGateway, VirtNetNs, VirtSockId, VirtSocketRouter,
    VirtSwitch, INITIAL_NET_NS_ID,
};

/// Concrete `Send`-safe host gateway enum for `VirtSocketRouter` inside `hypercage-kernel`.
pub enum KernelHostGateway {
    /// Default-deny gateway: never opens any host OS socket (always returns `-EPERM`).
    Deny(DenyHostGateway),
    /// Real `std::net` host gateway (only called when `FirewallPolicy` returns `Forward`).
    Std(StdHostNetGateway),
    /// Deterministic in-memory recording gateway for auditing and tests.
    Recording(RecordingHostGateway),
}

impl Default for KernelHostGateway {
    fn default() -> Self {
        Self::Deny(DenyHostGateway::new())
    }
}

impl HostNetGateway for KernelHostGateway {
    fn connect_stream(
        &mut self,
        ctx: &HostForwardContext,
        remote: SocketAddr,
    ) -> Result<(HostSocketHandle, SocketAddr), i32> {
        match self {
            Self::Deny(g) => g.connect_stream(ctx, remote),
            Self::Std(g) => g.connect_stream(ctx, remote),
            Self::Recording(g) => g.connect_stream(ctx, remote),
        }
    }

    fn send_stream(&mut self, handle: HostSocketHandle, data: &[u8]) -> Result<usize, i32> {
        match self {
            Self::Deny(g) => g.send_stream(handle, data),
            Self::Std(g) => g.send_stream(handle, data),
            Self::Recording(g) => g.send_stream(handle, data),
        }
    }

    fn recv_stream(&mut self, handle: HostSocketHandle, max_len: usize) -> Result<Vec<u8>, i32> {
        match self {
            Self::Deny(g) => g.recv_stream(handle, max_len),
            Self::Std(g) => g.recv_stream(handle, max_len),
            Self::Recording(g) => g.recv_stream(handle, max_len),
        }
    }

    fn open_dgram(
        &mut self,
        ctx: &HostForwardContext,
        local: Option<SocketAddr>,
    ) -> Result<(HostSocketHandle, SocketAddr), i32> {
        match self {
            Self::Deny(g) => g.open_dgram(ctx, local),
            Self::Std(g) => g.open_dgram(ctx, local),
            Self::Recording(g) => g.open_dgram(ctx, local),
        }
    }

    fn send_dgram(
        &mut self,
        handle: HostSocketHandle,
        ctx: &HostForwardContext,
        data: &[u8],
        remote: SocketAddr,
    ) -> Result<usize, i32> {
        match self {
            Self::Deny(g) => g.send_dgram(handle, ctx, data, remote),
            Self::Std(g) => g.send_dgram(handle, ctx, data, remote),
            Self::Recording(g) => g.send_dgram(handle, ctx, data, remote),
        }
    }

    fn recv_dgram(
        &mut self,
        handle: HostSocketHandle,
        max_len: usize,
    ) -> Result<(Vec<u8>, SocketAddr), i32> {
        match self {
            Self::Deny(g) => g.recv_dgram(handle, max_len),
            Self::Std(g) => g.recv_dgram(handle, max_len),
            Self::Recording(g) => g.recv_dgram(handle, max_len),
        }
    }

    fn shutdown(&mut self, handle: HostSocketHandle, how: ShutdownHow) -> Result<(), i32> {
        match self {
            Self::Deny(g) => g.shutdown(handle, how),
            Self::Std(g) => g.shutdown(handle, how),
            Self::Recording(g) => g.shutdown(handle, how),
        }
    }

    fn close(&mut self, handle: HostSocketHandle) -> Result<(), i32> {
        match self {
            Self::Deny(g) => g.close(handle),
            Self::Std(g) => g.close(handle),
            Self::Recording(g) => g.close(handle),
        }
    }
}

/// Shared, thread-safe virtual network namespace handle attached to a `GuestKernel`.
///
/// Multiple HyperCage processes/VMs can clone the same `VirtNetContext` (or share
/// the underlying `Arc<Mutex<VirtSocketRouter<KernelHostGateway>>>` across distinct
/// `NetNsId`s connected via `veth`/`VirtBridge`) so container-to-container TCP/UDP
/// traffic runs 100% in userspace Rust.
#[derive(Clone)]
pub struct VirtNetContext {
    pub ns_id: NetNsId,
    pub router: Arc<Mutex<VirtSocketRouter<KernelHostGateway>>>,
    pub notify: Arc<Condvar>,
}

impl std::fmt::Debug for VirtNetContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VirtNetContext")
            .field("ns_id", &self.ns_id)
            .finish()
    }
}

impl VirtNetContext {
    /// Create a fresh isolated container network namespace (loopback UP, default-deny
    /// host egress, `DenyHostGateway`).
    pub fn isolated(ns_id: NetNsId, name: impl Into<String>) -> Self {
        Self::with_policy(
            ns_id,
            name,
            FirewallPolicy::isolated_container(),
            KernelHostGateway::Deny(DenyHostGateway::new()),
        )
    }

    /// Create a default isolated namespace using `INITIAL_NET_NS_ID`.
    pub fn default_isolated() -> Self {
        Self::isolated(INITIAL_NET_NS_ID, "container")
    }

    /// Create a fresh network namespace with custom `FirewallPolicy` and `KernelHostGateway`.
    pub fn with_policy(
        ns_id: NetNsId,
        name: impl Into<String>,
        policy: FirewallPolicy,
        gateway: KernelHostGateway,
    ) -> Self {
        let mut switch = VirtSwitch::empty();
        let _ = switch.create_namespace(ns_id, name, policy);
        let router = VirtSocketRouter::new(switch, gateway);
        Self {
            ns_id,
            router: Arc::new(Mutex::new(router)),
            notify: Arc::new(Condvar::new()),
        }
    }

    /// Attach a HyperCage process to an existing shared `VirtSocketRouter` + `NetNsId`.
    pub fn from_shared(
        ns_id: NetNsId,
        router: Arc<Mutex<VirtSocketRouter<KernelHostGateway>>>,
        notify: Arc<Condvar>,
    ) -> Self {
        Self {
            ns_id,
            router,
            notify,
        }
    }

    /// Mutate this namespace's `VirtNetNs` (e.g. add `eth0`, routes, or firewall rules).
    pub fn configure_ns<R>(&self, f: impl FnOnce(&mut VirtNetNs) -> R) -> Option<R> {
        let mut guard = self.router.lock().unwrap();
        guard.switch_mut().namespace_mut(self.ns_id).map(f)
    }

    /// Monotonically tighten this namespace's `FirewallPolicy` (irrevocable).
    pub fn tighten_policy(&self, stricter: FirewallPolicy) {
        let mut guard = self.router.lock().unwrap();
        if let Some(ns) = guard.switch_mut().namespace_mut(self.ns_id) {
            ns.policy.tighten(stricter);
        }
    }

    /// Irrevocably disable all host egress forwarding while keeping virtual loopback/switch
    /// traffic allowed where previously permitted.
    pub fn tighten_deny_all_host_egress(&self) {
        let mut guard = self.router.lock().unwrap();
        if let Some(ns) = guard.switch_mut().namespace_mut(self.ns_id) {
            ns.policy.tighten_deny_all_host_egress();
        }
    }

    /// Irrevocably deny all virtual and host network traffic.
    pub fn tighten_deny_all(&self) {
        let mut guard = self.router.lock().unwrap();
        if let Some(ns) = guard.switch_mut().namespace_mut(self.ns_id) {
            ns.policy.tighten_deny_all();
        }
    }

    /// Synthesize `/proc/net/*` or `/sys/class/net/*` content directly from `VirtNetNs` + live sockets.
    pub fn read_proc_or_sys(&self, path: &str) -> Result<String, i32> {
        self.router.lock().unwrap().read_proc_or_sys(self.ns_id, path)
    }

    /// Return the list of interface names in this namespace (for `/sys/class/net` directory listings).
    pub fn list_interfaces(&self) -> Vec<String> {
        let guard = self.router.lock().unwrap();
        guard
            .switch()
            .namespace(self.ns_id)
            .map(VirtNetNs::list_sys_class_net)
            .unwrap_or_default()
    }

    /// Wake any blocking `accept` / `recvfrom` waiters sharing this router.
    pub fn wake_all(&self) {
        self.notify.notify_all();
    }

    /// Accept on a virtual socket, waiting briefly on `notify` if blocking and queue is empty.
    pub fn accept_wait(
        &self,
        sock_id: VirtSockId,
        nonblocking: bool,
    ) -> Result<(VirtSockId, SocketAddr), i32> {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut guard = self.router.lock().unwrap();
        loop {
            match guard.accept(sock_id) {
                Ok(res) => return Ok(res),
                Err(e) if e == EAGAIN && !nonblocking => {
                    let now = Instant::now();
                    if now >= deadline {
                        return Err(EAGAIN);
                    }
                    let wait = (deadline - now).min(Duration::from_millis(20));
                    let (g, _) = self.notify.wait_timeout(guard, wait).unwrap();
                    guard = g;
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// Receive from a virtual socket, waiting briefly on `notify` if blocking and queue is empty.
    pub fn recvfrom_wait(
        &self,
        sock_id: VirtSockId,
        max_len: usize,
        nonblocking: bool,
    ) -> Result<(Vec<u8>, Option<SocketAddr>), i32> {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut guard = self.router.lock().unwrap();
        loop {
            match guard.recvfrom(sock_id, max_len) {
                Ok(res) => return Ok(res),
                Err(e) if e == EAGAIN && !nonblocking => {
                    let now = Instant::now();
                    if now >= deadline {
                        return Err(EAGAIN);
                    }
                    let wait = (deadline - now).min(Duration::from_millis(20));
                    let (g, _) = self.notify.wait_timeout(guard, wait).unwrap();
                    guard = g;
                }
                Err(e) => return Err(e),
            }
        }
    }
}

/// Decode a Linux `sockaddr_in` (16 bytes) or `sockaddr_in6` (28 bytes) from guest memory.
pub fn read_guest_sockaddr<M: GuestMemory>(
    mem: &M,
    addr_ptr: u64,
    addrlen: u32,
) -> Result<SocketAddr, i32> {
    if addr_ptr == 0 || addrlen < 2 {
        return Err(EINVAL);
    }
    let mut fam_bytes = [0u8; 2];
    mem.read_bytes(addr_ptr, &mut fam_bytes)
        .map_err(|_| EFAULT)?;
    let family = u16::from_le_bytes(fam_bytes);
    match family {
        AF_INET => {
            if addrlen < 16 {
                return Err(EINVAL);
            }
            let mut raw = [0u8; 16];
            mem.read_bytes(addr_ptr, &mut raw).map_err(|_| EFAULT)?;
            let port = u16::from_be_bytes([raw[2], raw[3]]);
            let ip = Ipv4Addr::new(raw[4], raw[5], raw[6], raw[7]);
            Ok(SocketAddr::V4(SocketAddrV4::new(ip, port)))
        }
        AF_INET6 => {
            if addrlen < 28 {
                return Err(EINVAL);
            }
            let mut raw = [0u8; 28];
            mem.read_bytes(addr_ptr, &mut raw).map_err(|_| EFAULT)?;
            let port = u16::from_be_bytes([raw[2], raw[3]]);
            let flowinfo = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&raw[8..24]);
            let scope_id = u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]);
            Ok(SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::from(octets),
                port,
                flowinfo,
                scope_id,
            )))
        }
        _ => Err(EAFNOSUPPORT),
    }
}

/// Encode `addr` as Linux `sockaddr_in` / `sockaddr_in6` and write into guest memory,
/// honoring Linux's in/out `socklen_t *addrlen_ptr` truncation contract.
pub fn write_guest_sockaddr<M: GuestMemory>(
    mem: &mut M,
    addr: SocketAddr,
    addr_ptr: u64,
    addrlen_ptr: u64,
) -> Result<(), i32> {
    if addr_ptr == 0 || addrlen_ptr == 0 {
        return Ok(());
    }
    let avail = mem.read_u32(addrlen_ptr).map_err(|_| EFAULT)? as usize;
    let encoded: Vec<u8> = match addr {
        SocketAddr::V4(v4) => {
            let mut b = [0u8; 16];
            b[0..2].copy_from_slice(&AF_INET.to_le_bytes());
            b[2..4].copy_from_slice(&v4.port().to_be_bytes());
            b[4..8].copy_from_slice(&v4.ip().octets());
            b.to_vec()
        }
        SocketAddr::V6(v6) => {
            let mut b = [0u8; 28];
            b[0..2].copy_from_slice(&AF_INET6.to_le_bytes());
            b[2..4].copy_from_slice(&v6.port().to_be_bytes());
            b[4..8].copy_from_slice(&v6.flowinfo().to_le_bytes());
            b[8..24].copy_from_slice(&v6.ip().octets());
            b[24..28].copy_from_slice(&v6.scope_id().to_le_bytes());
            b.to_vec()
        }
    };
    let copy_len = encoded.len().min(avail);
    if copy_len > 0 {
        mem.write_bytes(addr_ptr, &encoded[..copy_len])
            .map_err(|_| EFAULT)?;
    }
    mem.write_u32(addrlen_ptr, encoded.len() as u32)
        .map_err(|_| EFAULT)?;
    Ok(())
}

/// Convert an `IpAddr` to a `SocketAddr` check helper (re-exported for clarity).
#[allow(dead_code)]
pub fn is_loopback_ip(ip: IpAddr) -> bool {
    ip.is_loopback()
}
