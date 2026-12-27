//! Pure-safe (`#![forbid(unsafe_code)]`) virtual networking integration wiring
//! `hypercage-net` (`VirtNetNs`, `VirtSwitch`, `VirtSocketRouter`, `FirewallPolicy`)
//! directly into `hypercage-kernel`'s syscall dispatcher and `/proc/net` + `/sys/class/net`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::time::{Duration, Instant};

use hypercage_abi::errno::{EAFNOSUPPORT, EAGAIN, EFAULT, EINTR, EINVAL};
use hypercage_abi::memory::GuestMemory;
use hypercage_abi::syscall::{AF_INET, AF_INET6};
use hypercage_net::{
    DenyHostGateway, FirewallPolicy, HostForwardContext, HostNetGateway, HostSocketHandle, NetNsId,
    RecordingHostGateway, ShutdownHow, StdHostNetGateway, VirtNetNs, VirtSockId, VirtSocketRouter,
    VirtSwitch, INITIAL_NET_NS_ID,
};

use crate::sync::EventBus;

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
const SOCK_NOTIFY_SHARDS: usize = 64;

fn new_sock_notify_shards() -> Arc<Vec<Condvar>> {
    Arc::new((0..SOCK_NOTIFY_SHARDS).map(|_| Condvar::new()).collect())
}

#[derive(Clone)]
pub struct VirtNetContext {
    pub ns_id: NetNsId,
    pub router: Arc<Mutex<VirtSocketRouter<KernelHostGateway>>>,
    pub notify: Arc<Condvar>,
    sock_notify: Arc<Vec<Condvar>>,
    use_legacy_notify: bool,
    event_buses: Arc<Mutex<Vec<Weak<EventBus>>>>,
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
            sock_notify: new_sock_notify_shards(),
            use_legacy_notify: false,
            event_buses: Arc::new(Mutex::new(Vec::new())),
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
            sock_notify: new_sock_notify_shards(),
            use_legacy_notify: true,
            event_buses: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Create a peer `VirtNetContext` for another namespace (`peer_ns_id`) sharing
    /// the exact same underlying `VirtSocketRouter`, `Condvar`, and `EventBus` wake list
    /// so cross-VM `epoll_wait`/`poll`/`select` wake up instantaneously.
    pub fn peer_namespace(&self, peer_ns_id: NetNsId) -> Self {
        Self {
            ns_id: peer_ns_id,
            router: Arc::clone(&self.router),
            notify: Arc::clone(&self.notify),
            sock_notify: Arc::clone(&self.sock_notify),
            use_legacy_notify: self.use_legacy_notify,
            event_buses: Arc::clone(&self.event_buses),
        }
    }

    /// Register a VM's `EventBus` so virtual socket arrivals wake `poll`/`epoll`/`select` immediately.
    pub fn register_event_bus(&self, bus: &Arc<EventBus>) {
        let mut buses = self.event_buses.lock().unwrap();
        buses.retain(|w| w.strong_count() > 0);
        if !buses.iter().any(|w| w.upgrade().is_some_and(|b| Arc::ptr_eq(&b, bus))) {
            buses.push(Arc::downgrade(bus));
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

    #[inline]
    fn condvar_for(&self, sock_id: VirtSockId) -> &Condvar {
        if self.use_legacy_notify {
            &self.notify
        } else {
            &self.sock_notify[(sock_id as usize) & (SOCK_NOTIFY_SHARDS - 1)]
        }
    }

    fn wake_event_buses(&self) {
        let mut buses = self.event_buses.lock().unwrap();
        let mut any_dead = false;
        for w in buses.iter() {
            if let Some(b) = w.upgrade() {
                b.notify();
            } else {
                any_dead = true;
            }
        }
        if any_dead {
            buses.retain(|w| w.strong_count() > 0);
        }
    }

    /// Wake waiters blocked specifically on `sock_id` (avoids O(N) thundering herd on
    /// high-concurrency TCP churn) plus any registered `EventBus` (`epoll`/`poll`).
    pub fn wake_sock(&self, sock_id: VirtSockId) {
        self.condvar_for(sock_id).notify_all();
        self.wake_event_buses();
    }

    /// Wake any blocking `accept` / `recvfrom` / `poll` / `epoll` waiters sharing this router.
    pub fn wake_all(&self) {
        self.notify.notify_all();
        if !self.use_legacy_notify {
            for cv in self.sock_notify.iter() {
                cv.notify_all();
            }
        }
        self.wake_event_buses();
    }

    /// Accept on a virtual socket, waiting briefly on `notify` if blocking and queue is empty.
    pub fn accept_wait(
        &self,
        sock_id: VirtSockId,
        nonblocking: bool,
    ) -> Result<(VirtSockId, SocketAddr), i32> {
        let deadline = Instant::now() + Duration::from_secs(5);
        self.accept_wait_interruptible(sock_id, nonblocking, || Instant::now() >= deadline)
            .map_err(|e| if e == EINTR { EAGAIN } else { e })
    }

    /// Accept on a virtual socket without a spurious fixed timeout, waking immediately
    /// on peer connect or when `should_interrupt()` becomes true (`EINTR`).
    pub fn accept_wait_interruptible<F>(
        &self,
        sock_id: VirtSockId,
        nonblocking: bool,
        should_interrupt: F,
    ) -> Result<(VirtSockId, SocketAddr), i32>
    where
        F: Fn() -> bool,
    {
        let cv = self.condvar_for(sock_id);
        let mut guard = self.router.lock().unwrap();
        loop {
            match guard.accept(sock_id) {
                Ok(res) => return Ok(res),
                Err(e) if e == EAGAIN && !nonblocking => {
                    if should_interrupt() {
                        return Err(EINTR);
                    }
                    let (g, _) = cv
                        .wait_timeout(guard, Duration::from_millis(10))
                        .unwrap();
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
        self.recvfrom_wait_interruptible(sock_id, max_len, nonblocking, false, || {
            Instant::now() >= deadline
        })
        .map_err(|e| if e == EINTR { EAGAIN } else { e })
    }

    /// Receive from a virtual socket supporting `MSG_PEEK` and clean `EINTR` interruption
    /// without a spurious 5-second timeout on blocking sockets.
    pub fn recvfrom_wait_interruptible<F>(
        &self,
        sock_id: VirtSockId,
        max_len: usize,
        nonblocking: bool,
        peek: bool,
        should_interrupt: F,
    ) -> Result<(Vec<u8>, Option<SocketAddr>), i32>
    where
        F: Fn() -> bool,
    {
        let cv = self.condvar_for(sock_id);
        let mut guard = self.router.lock().unwrap();
        loop {
            match guard.recvfrom_ex(sock_id, max_len, peek) {
                Ok(res) => return Ok(res),
                Err(e) if e == EAGAIN && !nonblocking => {
                    if should_interrupt() {
                        return Err(EINTR);
                    }
                    let (g, _) = cv
                        .wait_timeout(guard, Duration::from_millis(10))
                        .unwrap();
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
    let raw_len = mem.read_u32(addrlen_ptr).map_err(|_| EFAULT)? as i32;
    if raw_len < 0 {
        return Err(EINVAL);
    }
    let avail = raw_len as usize;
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
