//! Pure-safe (`#![forbid(unsafe_code)]`) virtual networking integration wiring
//! `hypercage-net` (`VirtNetNs`, `VirtSwitch`, `VirtSocketRouter`, `FirewallPolicy`)
//! directly into `hypercage-kernel`'s syscall dispatcher and `/proc/net` + `/sys/class/net`.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::unix::io::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::time::{Duration, Instant};

use hypercage_abi::errno::{
    from_io_error, EAFNOSUPPORT, EAGAIN, EBADF, ECONNREFUSED, ECONNRESET, EFAULT, EINTR, EINVAL,
    EMFILE, EPERM, EPIPE,
};
use hypercage_abi::memory::GuestMemory;
use hypercage_abi::syscall::{AF_INET, AF_INET6};
use hypercage_net::{
    DenyHostGateway, Direction, FirewallPolicy, FirewallRule, HostForwardContext, HostNetGateway,
    HostSocketHandle, IpCidr, NetNsId, PortRange, Protocol, RecordingHostGateway, ShutdownHow,
    StdHostNetGateway, VirtNetNs, VirtSockId, VirtSocketRouter, VirtSwitch, INITIAL_NET_NS_ID,
};

use crate::sync::EventBus;

/// Static guest-TCP to host-Unix-socket proxy mapping
/// (`--tcp-unix-proxy <guest-ip:guest-port=host-unix-path>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpUnixProxySpec {
    pub guest_addr: SocketAddr,
    pub host_unix_path: PathBuf,
}

impl TcpUnixProxySpec {
    /// Return the parent directory of `host_unix_path` (allowed in Landlock so
    /// host-side socket unlink + rebind inside a dedicated `0700` dir works live).
    pub fn host_parent_dir(&self) -> Option<&Path> {
        self.host_unix_path.parent().filter(|p| !p.as_os_str().is_empty())
    }
}

/// Parse and validate a `--tcp-unix-proxy <guest-ip:guest-port=host-unix-path>` spec.
pub fn parse_tcp_unix_proxy_spec(raw: &str) -> Result<TcpUnixProxySpec, String> {
    let Some((guest_part, host_part)) = raw.split_once('=') else {
        return Err(format!(
            "invalid --tcp-unix-proxy '{raw}': expected <guest-ip:guest-port=host-unix-path>"
        ));
    };
    if guest_part.is_empty() || host_part.is_empty() {
        return Err(format!(
            "invalid --tcp-unix-proxy '{raw}': guest endpoint and host Unix socket path must be non-empty"
        ));
    }
    if host_part.contains('\0') {
        return Err(format!(
            "invalid --tcp-unix-proxy '{raw}': host Unix socket path must not contain NUL bytes"
        ));
    }
    let guest_addr: SocketAddr = guest_part.parse().map_err(|_| {
        format!(
            "invalid --tcp-unix-proxy '{raw}': '{guest_part}' is not a valid <ip:port> socket address"
        )
    })?;
    if guest_addr.port() == 0 {
        return Err(format!(
            "invalid --tcp-unix-proxy '{raw}': guest port must be non-zero"
        ));
    }
    if guest_addr.ip().is_unspecified()
        || matches!(guest_addr.ip(), IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some_and(|v4| v4.is_unspecified()))
    {
        return Err(format!(
            "invalid --tcp-unix-proxy '{raw}': guest IP must not be unspecified (0.0.0.0 / :: / ::ffff:0.0.0.0)"
        ));
    }
    if guest_addr.ip().is_loopback()
        || matches!(guest_addr.ip(), IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback()))
    {
        return Err(format!(
            "invalid --tcp-unix-proxy '{raw}': guest IP must not be loopback (use a non-loopback address such as 169.254.1.1 so in-guest 127.0.0.1 stays isolated)"
        ));
    }
    let host_unix_path = PathBuf::from(host_part);
    if !host_unix_path.is_absolute() {
        return Err(format!(
            "invalid --tcp-unix-proxy '{raw}': host Unix socket path '{host_part}' must be absolute"
        ));
    }
    if host_unix_path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(format!(
            "invalid --tcp-unix-proxy '{raw}': host Unix socket path '{host_part}' must not contain '..'"
        ));
    }
    if host_part.len() > 107 {
        return Err(format!(
            "invalid --tcp-unix-proxy '{raw}': host Unix socket path exceeds 107-byte AF_UNIX sun_path limit"
        ));
    }
    if host_unix_path
        .parent()
        .is_none_or(|p| p.as_os_str().is_empty())
        || host_unix_path.file_name().is_none()
    {
        return Err(format!(
            "invalid --tcp-unix-proxy '{raw}': host Unix socket path '{host_part}' must name a socket inside a parent directory"
        ));
    }
    Ok(TcpUnixProxySpec {
        guest_addr,
        host_unix_path,
    })
}

struct UnixBridgeStream {
    stream: UnixStream,
    peek_buf: VecDeque<u8>,
}

/// Compute the host-socket concurrency cap scaled to live `RLIMIT_NOFILE`
/// (`host_nofile_cur / 2`, clamped to `[1024, 65_536]`).
pub fn host_socket_budget_from_rlimit() -> usize {
    let (host_cur, _host_max) = hypercage_container::host_nofile_limits();
    ((host_cur / 2) as usize).clamp(1024, 65_536)
}

/// Pure-safe (`#![forbid(unsafe_code)]`) `HostNetGateway` bridging exact allowlisted
/// guest TCP destinations (`<guest-ip>:<guest-port>`) to host `AF_UNIX` `SOCK_STREAM`
/// sockets while denying all unmapped TCP and all UDP destinations with `-EPERM`.
///
/// Every guest `connect()` dials `<host-unix-path>` fresh by path so host server
/// reloads that unlink and re-bind the socket inside the same `0700` parent directory
/// work seamlessly without restarting the HyperCage VM.
pub struct UnixBridgeHostGateway {
    routes: BTreeMap<SocketAddr, PathBuf>,
    next_handle: HostSocketHandle,
    next_ephemeral_port: u16,
    streams: BTreeMap<HostSocketHandle, UnixBridgeStream>,
    call_count: usize,
    max_host_sockets: usize,
}

impl UnixBridgeHostGateway {
    pub fn new(proxies: &[TcpUnixProxySpec]) -> Self {
        let mut routes = BTreeMap::new();
        for spec in proxies {
            routes.insert(spec.guest_addr, spec.host_unix_path.clone());
        }
        Self {
            routes,
            next_handle: 1,
            next_ephemeral_port: 40000,
            streams: BTreeMap::new(),
            call_count: 0,
            max_host_sockets: host_socket_budget_from_rlimit(),
        }
    }

    pub fn with_max_host_sockets(mut self, max_host_sockets: usize) -> Self {
        self.max_host_sockets = max_host_sockets.max(1);
        self
    }

    pub const fn max_host_sockets(&self) -> usize {
        self.max_host_sockets
    }

    pub const fn call_count(&self) -> usize {
        self.call_count
    }

    pub fn routes(&self) -> &BTreeMap<SocketAddr, PathBuf> {
        &self.routes
    }

    fn alloc_local_addr(&mut self, remote: SocketAddr) -> SocketAddr {
        let port = self.next_ephemeral_port;
        self.next_ephemeral_port = if port >= 59999 { 40000 } else { port + 1 };
        match remote {
            SocketAddr::V4(_) => {
                SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(169, 254, 0, 2), port))
            }
            SocketAddr::V6(_) => SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2),
                port,
                0,
                0,
            )),
        }
    }
}

fn map_unix_connect_error(err: &io::Error) -> i32 {
    match err.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => ECONNREFUSED,
        _ => from_io_error(err),
    }
}

fn map_unix_io_error(err: &io::Error) -> i32 {
    match err.kind() {
        io::ErrorKind::WouldBlock => EAGAIN,
        io::ErrorKind::BrokenPipe => EPIPE,
        io::ErrorKind::ConnectionReset => ECONNRESET,
        io::ErrorKind::Interrupted => EINTR,
        _ => from_io_error(err),
    }
}

impl HostNetGateway for UnixBridgeHostGateway {
    fn connect_stream(
        &mut self,
        _ctx: &HostForwardContext,
        remote: SocketAddr,
    ) -> Result<(HostSocketHandle, SocketAddr), i32> {
        self.call_count += 1;
        let Some(host_path) = self.routes.get(&remote).cloned() else {
            return Err(EPERM);
        };
        if self.streams.len() >= self.max_host_sockets {
            return Err(EMFILE);
        }
        // Dial fresh by path on every guest connect() so host unlink+rebind reloads succeed.
        let stream = UnixStream::connect(&host_path).map_err(|e| map_unix_connect_error(&e))?;
        stream
            .set_nonblocking(true)
            .map_err(|e| map_unix_io_error(&e))?;
        let handle = self.next_handle;
        self.next_handle += 1;
        let local = self.alloc_local_addr(remote);
        self.streams.insert(
            handle,
            UnixBridgeStream {
                stream,
                peek_buf: VecDeque::new(),
            },
        );
        Ok((handle, local))
    }

    fn send_stream(&mut self, handle: HostSocketHandle, data: &[u8]) -> Result<usize, i32> {
        self.call_count += 1;
        let Some(entry) = self.streams.get_mut(&handle) else {
            return Err(EBADF);
        };
        if data.is_empty() {
            return Ok(0);
        }
        entry.stream.write(data).map_err(|e| map_unix_io_error(&e))
    }

    fn recv_stream(&mut self, handle: HostSocketHandle, max_len: usize) -> Result<Vec<u8>, i32> {
        self.recv_stream_ex(handle, max_len, false)
    }

    fn recv_stream_ex(
        &mut self,
        handle: HostSocketHandle,
        max_len: usize,
        peek: bool,
    ) -> Result<Vec<u8>, i32> {
        self.call_count += 1;
        let Some(entry) = self.streams.get_mut(&handle) else {
            return Err(EBADF);
        };
        if max_len == 0 {
            return Ok(Vec::new());
        }
        if !entry.peek_buf.is_empty() {
            let take = max_len.min(entry.peek_buf.len());
            let out: Vec<u8> = if peek {
                entry.peek_buf.iter().take(take).copied().collect()
            } else {
                entry.peek_buf.drain(..take).collect()
            };
            return Ok(out);
        }
        let clamped = max_len.min(4 * 1024 * 1024);
        let mut buf = vec![0u8; clamped];
        match entry.stream.read(&mut buf) {
            Ok(0) => Ok(Vec::new()),
            Ok(n) => {
                buf.truncate(n);
                if peek {
                    entry.peek_buf.extend(buf.iter().copied());
                }
                Ok(buf)
            }
            Err(e) => Err(map_unix_io_error(&e)),
        }
    }

    fn host_raw_fd(&self, handle: HostSocketHandle) -> Option<i32> {
        self.streams.get(&handle).map(|e| e.stream.as_raw_fd())
    }

    fn has_buffered_rx(&self, handle: HostSocketHandle) -> bool {
        self.streams
            .get(&handle)
            .is_some_and(|e| !e.peek_buf.is_empty())
    }

    fn open_dgram(
        &mut self,
        _ctx: &HostForwardContext,
        _local: Option<SocketAddr>,
    ) -> Result<(HostSocketHandle, SocketAddr), i32> {
        self.call_count += 1;
        Err(EPERM)
    }

    fn send_dgram(
        &mut self,
        _handle: HostSocketHandle,
        _ctx: &HostForwardContext,
        _data: &[u8],
        _remote: SocketAddr,
    ) -> Result<usize, i32> {
        self.call_count += 1;
        Err(EPERM)
    }

    fn recv_dgram(
        &mut self,
        _handle: HostSocketHandle,
        _max_len: usize,
    ) -> Result<(Vec<u8>, SocketAddr), i32> {
        self.call_count += 1;
        Err(EPERM)
    }

    fn shutdown(&mut self, handle: HostSocketHandle, how: ShutdownHow) -> Result<(), i32> {
        self.call_count += 1;
        let Some(entry) = self.streams.get_mut(&handle) else {
            return Err(EBADF);
        };
        let std_how = match how {
            ShutdownHow::Read => Shutdown::Read,
            ShutdownHow::Write => Shutdown::Write,
            ShutdownHow::Both => Shutdown::Both,
        };
        entry
            .stream
            .shutdown(std_how)
            .map_err(|e| map_unix_io_error(&e))
    }

    fn close(&mut self, handle: HostSocketHandle) -> Result<(), i32> {
        self.call_count += 1;
        self.streams.remove(&handle);
        Ok(())
    }
}

/// Concrete `Send`-safe host gateway enum for `VirtSocketRouter` inside `hypercage-kernel`.
pub enum KernelHostGateway {
    /// Default-deny gateway: never opens any host OS socket (always returns `-EPERM`).
    Deny(DenyHostGateway),
    /// Real `std::net` host gateway (only called when `FirewallPolicy` returns `Forward`).
    Std(StdHostNetGateway),
    /// Deterministic in-memory recording gateway for auditing and tests.
    Recording(RecordingHostGateway),
    /// Allowlisted guest-TCP to host `AF_UNIX` stream proxy gateway (`--tcp-unix-proxy`).
    UnixBridge(UnixBridgeHostGateway),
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
            Self::UnixBridge(g) => g.connect_stream(ctx, remote),
        }
    }

    fn send_stream(&mut self, handle: HostSocketHandle, data: &[u8]) -> Result<usize, i32> {
        match self {
            Self::Deny(g) => g.send_stream(handle, data),
            Self::Std(g) => g.send_stream(handle, data),
            Self::Recording(g) => g.send_stream(handle, data),
            Self::UnixBridge(g) => g.send_stream(handle, data),
        }
    }

    fn recv_stream(&mut self, handle: HostSocketHandle, max_len: usize) -> Result<Vec<u8>, i32> {
        match self {
            Self::Deny(g) => g.recv_stream(handle, max_len),
            Self::Std(g) => g.recv_stream(handle, max_len),
            Self::Recording(g) => g.recv_stream(handle, max_len),
            Self::UnixBridge(g) => g.recv_stream(handle, max_len),
        }
    }

    fn recv_stream_ex(
        &mut self,
        handle: HostSocketHandle,
        max_len: usize,
        peek: bool,
    ) -> Result<Vec<u8>, i32> {
        match self {
            Self::Deny(g) => g.recv_stream_ex(handle, max_len, peek),
            Self::Std(g) => g.recv_stream_ex(handle, max_len, peek),
            Self::Recording(g) => g.recv_stream_ex(handle, max_len, peek),
            Self::UnixBridge(g) => g.recv_stream_ex(handle, max_len, peek),
        }
    }

    fn host_raw_fd(&self, handle: HostSocketHandle) -> Option<i32> {
        match self {
            Self::Deny(g) => g.host_raw_fd(handle),
            Self::Std(g) => g.host_raw_fd(handle),
            Self::Recording(g) => g.host_raw_fd(handle),
            Self::UnixBridge(g) => g.host_raw_fd(handle),
        }
    }

    fn has_buffered_rx(&self, handle: HostSocketHandle) -> bool {
        match self {
            Self::Deny(g) => g.has_buffered_rx(handle),
            Self::Std(g) => g.has_buffered_rx(handle),
            Self::Recording(g) => g.has_buffered_rx(handle),
            Self::UnixBridge(g) => g.has_buffered_rx(handle),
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
            Self::UnixBridge(g) => g.open_dgram(ctx, local),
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
            Self::UnixBridge(g) => g.send_dgram(handle, ctx, data, remote),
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
            Self::UnixBridge(g) => g.recv_dgram(handle, max_len),
        }
    }

    fn shutdown(&mut self, handle: HostSocketHandle, how: ShutdownHow) -> Result<(), i32> {
        match self {
            Self::Deny(g) => g.shutdown(handle, how),
            Self::Std(g) => g.shutdown(handle, how),
            Self::Recording(g) => g.shutdown(handle, how),
            Self::UnixBridge(g) => g.shutdown(handle, how),
        }
    }

    fn close(&mut self, handle: HostSocketHandle) -> Result<(), i32> {
        match self {
            Self::Deny(g) => g.close(handle),
            Self::Std(g) => g.close(handle),
            Self::Recording(g) => g.close(handle),
            Self::UnixBridge(g) => g.close(handle),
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
static NEXT_BRIDGE_DIR_ID: AtomicU64 = AtomicU64::new(1);

fn new_sock_notify_shards() -> Arc<Vec<Condvar>> {
    Arc::new((0..SOCK_NOTIFY_SHARDS).map(|_| Condvar::new()).collect())
}

/// Private per-VM temp directory holding Unix-domain rendezvous sockets that bridge
/// loopback TCP `listen`/`accept`/`connect` across Darwin `HvfForkSnapshot` child processes.
struct ForkBridgeDir {
    path: PathBuf,
    owner: AtomicBool,
}

impl Drop for ForkBridgeDir {
    fn drop(&mut self) {
        if self.owner.load(Ordering::Acquire) {
            if let Ok(rd) = std::fs::read_dir(&self.path) {
                for entry in rd.flatten() {
                    let _ = std::fs::remove_file(entry.path());
                }
            }
            let _ = std::fs::remove_dir(&self.path);
        }
    }
}

/// Host Unix listener mirroring a listening `VirtSocket` across `fork()` processes.
pub struct BridgeTcpListener {
    pub listener: UnixListener,
    pub bind_addr: SocketAddr,
    pending: Mutex<VecDeque<UnixStream>>,
}

impl BridgeTcpListener {
    pub fn new(listener: UnixListener, bind_addr: SocketAddr) -> Self {
        let _ = listener.set_nonblocking(true);
        Self {
            listener,
            bind_addr,
            pending: Mutex::new(VecDeque::new()),
        }
    }

    pub fn try_accept(&self) -> Option<UnixStream> {
        if let Some(s) = self.pending.lock().unwrap().pop_front() {
            return Some(s);
        }
        match self.listener.accept() {
            Ok((stream, _)) => {
                let _ = stream.set_nonblocking(true);
                Some(stream)
            }
            Err(_) => None,
        }
    }

    pub fn has_pending(&self) -> bool {
        let mut q = self.pending.lock().unwrap();
        if !q.is_empty() {
            return true;
        }
        match self.listener.accept() {
            Ok((stream, _)) => {
                let _ = stream.set_nonblocking(true);
                q.push_back(stream);
                true
            }
            Err(_) => false,
        }
    }
}

/// Result of `accept_wait_interruptible_ex`: either an in-process `VirtSocket`
/// or a cross-fork bridged UnixStream carrying the loopback IPv4/IPv6 addresses.
pub enum VirtAcceptOutcome {
    Virtual(VirtSockId, SocketAddr),
    Bridged {
        stream: UnixStream,
        local_addr: SocketAddr,
        peer_addr: SocketAddr,
    },
}

#[derive(Clone)]
pub struct VirtNetContext {
    pub ns_id: NetNsId,
    pub router: Arc<Mutex<VirtSocketRouter<KernelHostGateway>>>,
    pub notify: Arc<Condvar>,
    sock_notify: Arc<Vec<Condvar>>,
    use_legacy_notify: bool,
    event_buses: Arc<Mutex<Vec<Weak<EventBus>>>>,
    fork_bridge_dir: Arc<Mutex<Option<Arc<ForkBridgeDir>>>>,
    bridge_listeners: Arc<Mutex<HashMap<VirtSockId, Arc<BridgeTcpListener>>>>,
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

    /// Create an isolated virtual network namespace (pure in-guest `lo` / `127.0.0.1`
    /// plus default-deny `FirewallPolicy`) with explicit TCP-to-host-Unix-socket proxy
    /// routes (`--tcp-unix-proxy <guest-ip:port=host-unix-path>`).
    ///
    /// Only exact `(guest_ip, guest_port)` TCP egress destinations listed in `proxies`
    /// are forwarded through `UnixBridgeHostGateway`; all unmapped TCP and all UDP
    /// external destinations remain denied with `-EPERM`.
    pub fn isolated_with_tcp_unix_proxies(proxies: &[TcpUnixProxySpec]) -> Self {
        let mut policy = FirewallPolicy::isolated_container();
        for spec in proxies {
            let prefix = match spec.guest_addr.ip() {
                IpAddr::V4(_) => 32,
                IpAddr::V6(_) => 128,
            };
            let dst_cidr = IpCidr::new(spec.guest_addr.ip(), prefix)
                .expect("exact host CIDR prefix is always valid");
            policy.add_rule(
                FirewallRule::forward_host(
                    format!("tcp-unix-proxy:{}", spec.guest_addr),
                    spec.host_unix_path.to_string_lossy().into_owned(),
                )
                .with_direction(Direction::Egress)
                .with_protocol(Protocol::Tcp)
                .with_dst_cidr(dst_cidr)
                .with_dst_ports(PortRange::single(spec.guest_addr.port())),
            );
        }
        let gateway = UnixBridgeHostGateway::new(proxies);
        Self::with_policy(
            INITIAL_NET_NS_ID,
            "container",
            policy,
            KernelHostGateway::UnixBridge(gateway),
        )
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
            fork_bridge_dir: Arc::new(Mutex::new(None)),
            bridge_listeners: Arc::new(Mutex::new(HashMap::new())),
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
            fork_bridge_dir: Arc::new(Mutex::new(None)),
            bridge_listeners: Arc::new(Mutex::new(HashMap::new())),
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
            fork_bridge_dir: Arc::clone(&self.fork_bridge_dir),
            bridge_listeners: Arc::clone(&self.bridge_listeners),
        }
    }

    /// Ensure a private per-VM temp directory path exists for cross-process TCP loopback
    /// bridging across Darwin `HvfForkSnapshot` processes.
    pub fn ensure_fork_bridge_dir(&self) -> PathBuf {
        let mut g = self.fork_bridge_dir.lock().unwrap();
        if let Some(ref d) = *g {
            return d.path.clone();
        }
        let id = NEXT_BRIDGE_DIR_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("hc_vb_{}_{}", std::process::id(), id));
        *g = Some(Arc::new(ForkBridgeDir {
            path: path.clone(),
            owner: AtomicBool::new(true),
        }));
        path
    }

    /// Attach an inherited fork bridge directory path in a spawned fork child.
    /// Clears ownership in place first so a forked child never deletes its parent's
    /// live rendezvous socket directory when replacing the handle.
    pub fn set_inherited_fork_bridge_dir(&self, path: PathBuf) {
        let mut g = self.fork_bridge_dir.lock().unwrap();
        if let Some(ref existing) = *g {
            existing.owner.store(false, Ordering::Release);
            if existing.path == path {
                return;
            }
        }
        *g = Some(Arc::new(ForkBridgeDir {
            path,
            owner: AtomicBool::new(false),
        }));
    }

    /// Return the configured fork bridge directory path, if any.
    pub fn fork_bridge_dir_path(&self) -> Option<PathBuf> {
        self.fork_bridge_dir
            .lock()
            .unwrap()
            .as_ref()
            .map(|d| d.path.clone())
    }

    /// Bind and attach a host Unix listener mirroring `sock_id` at `<bridge_dir>/tcp_<port>.sock`.
    pub fn attach_bridge_listener(
        &self,
        sock_id: VirtSockId,
        bind_addr: SocketAddr,
    ) -> Option<Arc<BridgeTcpListener>> {
        if let Some(existing) = self.bridge_listeners.lock().unwrap().get(&sock_id) {
            return Some(Arc::clone(existing));
        }
        if bind_addr.port() == 0 {
            return None;
        }
        let dir = self.ensure_fork_bridge_dir();
        let _ = std::fs::create_dir_all(&dir);
        let sock_path = dir.join(format!("tcp_{}.sock", bind_addr.port()));
        let _ = std::fs::remove_file(&sock_path);
        let listener = UnixListener::bind(&sock_path).ok()?;
        let bl = Arc::new(BridgeTcpListener::new(listener, bind_addr));
        self.bridge_listeners
            .lock()
            .unwrap()
            .insert(sock_id, Arc::clone(&bl));
        Some(bl)
    }

    /// Import an `SCM_RIGHTS`-transferred host Unix listener for a forked listening `VirtSocket`.
    pub fn import_bridge_listener(
        &self,
        sock_id: VirtSockId,
        listener: UnixListener,
        bind_addr: SocketAddr,
    ) {
        let bl = Arc::new(BridgeTcpListener::new(listener, bind_addr));
        self.bridge_listeners.lock().unwrap().insert(sock_id, bl);
    }

    /// Look up a cross-fork bridge listener attached to `sock_id`.
    pub fn get_bridge_listener(&self, sock_id: VirtSockId) -> Option<Arc<BridgeTcpListener>> {
        self.bridge_listeners.lock().unwrap().get(&sock_id).cloned()
    }

    /// Remove any bridge listener entry when closing `sock_id`.
    pub fn remove_bridge_listener(&self, sock_id: VirtSockId) {
        self.bridge_listeners.lock().unwrap().remove(&sock_id);
    }

    /// Attempt to connect to a cross-fork peer listening on loopback `remote`.
    pub fn try_connect_bridge(&self, remote: SocketAddr) -> Option<UnixStream> {
        let is_local = remote.ip().is_loopback() || remote.ip().is_unspecified();
        if !is_local || remote.port() == 0 {
            return None;
        }
        let dir = self.fork_bridge_dir_path()?;
        let sock_path = dir.join(format!("tcp_{}.sock", remote.port()));
        let stream = UnixStream::connect(&sock_path).ok()?;
        let _ = stream.set_nonblocking(true);
        Some(stream)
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

    /// Accept on a virtual socket, checking both in-process `VirtSocketRouter`
    /// and any attached cross-fork bridge listener.
    pub fn accept_wait_interruptible_ex<F>(
        &self,
        sock_id: VirtSockId,
        nonblocking: bool,
        should_interrupt: F,
    ) -> Result<VirtAcceptOutcome, i32>
    where
        F: Fn() -> bool,
    {
        let bridge = self.get_bridge_listener(sock_id);
        let cv = self.condvar_for(sock_id);
        let mut guard = self.router.lock().unwrap();
        loop {
            if let Some(ref bl) = bridge {
                if let Some(stream) = bl.try_accept() {
                    let local_addr = bl.bind_addr;
                    let peer_addr = match local_addr {
                        SocketAddr::V4(_) => SocketAddr::V4(SocketAddrV4::new(
                            Ipv4Addr::LOCALHOST,
                            40000u16.wrapping_add((sock_id as u16) & 0x3FFF),
                        )),
                        SocketAddr::V6(_) => SocketAddr::V6(SocketAddrV6::new(
                            Ipv6Addr::LOCALHOST,
                            40000u16.wrapping_add((sock_id as u16) & 0x3FFF),
                            0,
                            0,
                        )),
                    };
                    return Ok(VirtAcceptOutcome::Bridged {
                        stream,
                        local_addr,
                        peer_addr,
                    });
                }
            }
            match guard.accept(sock_id) {
                Ok((cid, peer)) => return Ok(VirtAcceptOutcome::Virtual(cid, peer)),
                Err(e) if e == EAGAIN && !nonblocking => {
                    if should_interrupt() {
                        return Err(EINTR);
                    }
                    let wait_ms = if bridge.is_some() { 2 } else { 10 };
                    let (g, _) = cv
                        .wait_timeout(guard, Duration::from_millis(wait_ms))
                        .unwrap();
                    guard = g;
                }
                Err(e) => return Err(e),
            }
        }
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

    /// Send on a virtual socket, retrying briefly on `EAGAIN` when blocking (e.g. when a
    /// host `UnixBridgeHostGateway` send buffer is momentarily full on large writes).
    pub fn sendto_wait_interruptible<F>(
        &self,
        sock_id: VirtSockId,
        data: &[u8],
        dest: Option<SocketAddr>,
        msg_more: bool,
        nonblocking: bool,
        should_interrupt: F,
    ) -> Result<(usize, Option<VirtSockId>), i32>
    where
        F: Fn() -> bool,
    {
        let cv = self.condvar_for(sock_id);
        let mut guard = self.router.lock().unwrap();
        loop {
            match guard.sendto_with_wake_flags(sock_id, data, dest, msg_more) {
                Ok(res) => return Ok(res),
                Err(e) if e == EAGAIN && !nonblocking => {
                    if should_interrupt() {
                        return Err(EINTR);
                    }
                    let (g, _) = cv
                        .wait_timeout(guard, Duration::from_millis(2))
                        .unwrap();
                    guard = g;
                }
                Err(e) => return Err(e),
            }
        }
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
                    let wait_ms = if guard.is_host_connected(sock_id) {
                        2
                    } else {
                        10
                    };
                    let (g, _) = cv
                        .wait_timeout(guard, Duration::from_millis(wait_ms))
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

#[cfg(test)]
mod tests {
    use super::*;
    use hypercage_net::{SockDomain, SockType};
    use std::thread;

    fn make_temp_sock_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "hc_tcp_unix_proxy_test_{}_{}_{}",
            tag,
            std::process::id(),
            NEXT_BRIDGE_DIR_ID.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::create_dir_all(&dir);
        dir
    }

    #[test]
    fn parse_tcp_unix_proxy_spec_validation() {
        let v4 = parse_tcp_unix_proxy_spec("169.254.1.1:8080=/run/t3/proxy.sock").unwrap();
        assert_eq!(
            v4.guest_addr,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(169, 254, 1, 1), 8080))
        );
        assert_eq!(v4.host_unix_path, PathBuf::from("/run/t3/proxy.sock"));
        assert_eq!(v4.host_parent_dir(), Some(Path::new("/run/t3")));

        let v6 = parse_tcp_unix_proxy_spec("[fd00::1]:9443=/tmp/s/p.sock").unwrap();
        assert_eq!(v6.guest_addr.port(), 9443);
        assert_eq!(v6.host_parent_dir(), Some(Path::new("/tmp/s")));

        // Missing '=', empty parts, bad addr, port 0, unspecified, loopback, relative path rejected.
        assert!(parse_tcp_unix_proxy_spec("169.254.1.1:8080").is_err());
        assert!(parse_tcp_unix_proxy_spec("=/tmp/a.sock").is_err());
        assert!(parse_tcp_unix_proxy_spec("169.254.1.1:8080=").is_err());
        assert!(parse_tcp_unix_proxy_spec("not-an-ip:80=/tmp/a.sock").is_err());
        assert!(parse_tcp_unix_proxy_spec("169.254.1.1:0=/tmp/a.sock").is_err());
        assert!(parse_tcp_unix_proxy_spec("0.0.0.0:8080=/tmp/a.sock").is_err());
        assert!(parse_tcp_unix_proxy_spec("127.0.0.1:8080=/tmp/a.sock").is_err());
        assert!(parse_tcp_unix_proxy_spec("[::1]:8080=/tmp/a.sock").is_err());
        assert!(parse_tcp_unix_proxy_spec("169.254.1.1:8080=relative.sock").is_err());
        assert!(parse_tcp_unix_proxy_spec("169.254.1.1:8080=/").is_err());
    }

    #[test]
    fn tcp_unix_proxy_multiple_mappings_default_deny_and_virt_net_loopback() {
        let dir = make_temp_sock_dir("multi");
        let sock1_path = dir.join("svc1.sock");
        let sock2_path = dir.join("svc2.sock");
        let _ = std::fs::remove_file(&sock1_path);
        let _ = std::fs::remove_file(&sock2_path);

        let listener1 = UnixListener::bind(&sock1_path).unwrap();
        let listener2 = UnixListener::bind(&sock2_path).unwrap();

        let t1 = thread::spawn(move || {
            let (mut s, _) = listener1.accept().unwrap();
            let mut buf = [0u8; 64];
            let n = s.read(&mut buf).unwrap();
            assert_eq!(&buf[..n], b"hello-1");
            s.write_all(b"reply-1").unwrap();
            let _ = s.shutdown(Shutdown::Write);
        });
        let t2 = thread::spawn(move || {
            let (mut s, _) = listener2.accept().unwrap();
            let mut buf = [0u8; 64];
            let n = s.read(&mut buf).unwrap();
            assert_eq!(&buf[..n], b"hello-2");
            s.write_all(b"reply-2").unwrap();
            let _ = s.shutdown(Shutdown::Write);
        });

        let addr1: SocketAddr = "169.254.1.1:8080".parse().unwrap();
        let addr2: SocketAddr = "169.254.1.2:9090".parse().unwrap();
        let ctx = VirtNetContext::isolated_with_tcp_unix_proxies(&[
            TcpUnixProxySpec {
                guest_addr: addr1,
                host_unix_path: sock1_path.clone(),
            },
            TcpUnixProxySpec {
                guest_addr: addr2,
                host_unix_path: sock2_path.clone(),
            },
        ]);

        // 1. Mapped endpoint 1 exchanges bidirectional bytes + MSG_PEEK + EOF.
        let s1 = ctx
            .router
            .lock()
            .unwrap()
            .socket(ctx.ns_id, SockDomain::Inet, SockType::Stream, 0)
            .unwrap();
        ctx.router.lock().unwrap().connect(s1, addr1).unwrap();
        assert!(ctx.router.lock().unwrap().host_socket_poll_info(s1).is_some());
        ctx.router.lock().unwrap().send(s1, b"hello-1").unwrap();
        ctx.router
            .lock()
            .unwrap()
            .shutdown(s1, ShutdownHow::Write)
            .unwrap();
        let (peeked, _) = ctx
            .recvfrom_wait_interruptible(s1, 32, false, true, || false)
            .unwrap();
        assert_eq!(peeked, b"reply-1");
        let (got1, peer1) = ctx
            .recvfrom_wait_interruptible(s1, 32, false, false, || false)
            .unwrap();
        assert_eq!(got1, b"reply-1");
        assert_eq!(peer1, Some(addr1));
        let (eof1, _) = ctx
            .recvfrom_wait_interruptible(s1, 32, false, false, || false)
            .unwrap();
        assert!(eof1.is_empty(), "expected clean EOF after host shutdown");
        ctx.router.lock().unwrap().close(s1).unwrap();

        // 2. Mapped endpoint 2 routes independently to svc2.sock.
        let s2 = ctx
            .router
            .lock()
            .unwrap()
            .socket(ctx.ns_id, SockDomain::Inet, SockType::Stream, 0)
            .unwrap();
        ctx.router.lock().unwrap().connect(s2, addr2).unwrap();
        ctx.router.lock().unwrap().send(s2, b"hello-2").unwrap();
        let (got2, _) = ctx
            .recvfrom_wait_interruptible(s2, 32, false, false, || false)
            .unwrap();
        assert_eq!(got2, b"reply-2");
        ctx.router.lock().unwrap().close(s2).unwrap();

        // 3. Default-deny: unmapped TCP port, unmapped IP, and UDP are all denied with EPERM.
        let denied_tcp = ctx
            .router
            .lock()
            .unwrap()
            .socket(ctx.ns_id, SockDomain::Inet, SockType::Stream, 0)
            .unwrap();
        assert_eq!(
            ctx.router
                .lock()
                .unwrap()
                .connect(denied_tcp, "169.254.1.1:8081".parse().unwrap()),
            Err(EPERM)
        );
        assert_eq!(
            ctx.router
                .lock()
                .unwrap()
                .connect(denied_tcp, "1.1.1.1:443".parse().unwrap()),
            Err(EPERM)
        );
        let denied_udp = ctx
            .router
            .lock()
            .unwrap()
            .socket(ctx.ns_id, SockDomain::Inet, SockType::Dgram, 0)
            .unwrap();
        assert_eq!(
            ctx.router
                .lock()
                .unwrap()
                .sendto(denied_udp, b"dns", Some(addr1)),
            Err(EPERM)
        );

        // 4. Composable with pure in-guest loopback (--virt-net) without touching host loopback.
        let lo_addr: SocketAddr = "127.0.0.1:18432".parse().unwrap();
        let srv = ctx
            .router
            .lock()
            .unwrap()
            .socket(ctx.ns_id, SockDomain::Inet, SockType::Stream, 0)
            .unwrap();
        ctx.router.lock().unwrap().bind(srv, lo_addr).unwrap();
        ctx.router.lock().unwrap().listen(srv, 8).unwrap();
        let cli = ctx
            .router
            .lock()
            .unwrap()
            .socket(ctx.ns_id, SockDomain::Inet, SockType::Stream, 0)
            .unwrap();
        ctx.router.lock().unwrap().connect(cli, lo_addr).unwrap();
        let (acc, _) = ctx.router.lock().unwrap().accept(srv).unwrap();
        ctx.router.lock().unwrap().send(cli, b"in-guest-lo").unwrap();
        let (lo_got, _) = ctx.router.lock().unwrap().recvfrom(acc, 64).unwrap();
        assert_eq!(lo_got, b"in-guest-lo");

        t1.join().unwrap();
        t2.join().unwrap();
        let _ = std::fs::remove_file(&sock1_path);
        let _ = std::fs::remove_file(&sock2_path);
        let _ = std::fs::remove_dir(&dir);
    }

    #[test]
    fn tcp_unix_proxy_reconnects_across_host_socket_unlink_and_rebind() {
        let dir = make_temp_sock_dir("rebind");
        let sock_path = dir.join("keeper.sock");
        let _ = std::fs::remove_file(&sock_path);

        let guest_addr: SocketAddr = "169.254.1.1:8080".parse().unwrap();
        let ctx = VirtNetContext::isolated_with_tcp_unix_proxies(&[TcpUnixProxySpec {
            guest_addr,
            host_unix_path: sock_path.clone(),
        }]);

        // Generation 1 listener
        let l1 = UnixListener::bind(&sock_path).unwrap();
        let h1 = thread::spawn(move || {
            let (mut s, _) = l1.accept().unwrap();
            s.write_all(b"gen-1").unwrap();
        });
        let c1 = ctx
            .router
            .lock()
            .unwrap()
            .socket(ctx.ns_id, SockDomain::Inet, SockType::Stream, 0)
            .unwrap();
        ctx.router.lock().unwrap().connect(c1, guest_addr).unwrap();
        let (d1, _) = ctx
            .recvfrom_wait_interruptible(c1, 32, false, false, || false)
            .unwrap();
        assert_eq!(d1, b"gen-1");
        ctx.router.lock().unwrap().close(c1).unwrap();
        h1.join().unwrap();

        // Unlink socket while router stays live: connect during gap returns ECONNREFUSED.
        std::fs::remove_file(&sock_path).unwrap();
        let c_gap = ctx
            .router
            .lock()
            .unwrap()
            .socket(ctx.ns_id, SockDomain::Inet, SockType::Stream, 0)
            .unwrap();
        assert_eq!(
            ctx.router.lock().unwrap().connect(c_gap, guest_addr),
            Err(ECONNREFUSED)
        );
        ctx.router.lock().unwrap().close(c_gap).unwrap();

        // Generation 2 listener re-bound at the exact same path (new inode!) while router stays live.
        let l2 = UnixListener::bind(&sock_path).unwrap();
        let h2 = thread::spawn(move || {
            let (mut s, _) = l2.accept().unwrap();
            s.write_all(b"gen-2").unwrap();
        });
        let c2 = ctx
            .router
            .lock()
            .unwrap()
            .socket(ctx.ns_id, SockDomain::Inet, SockType::Stream, 0)
            .unwrap();
        ctx.router.lock().unwrap().connect(c2, guest_addr).unwrap();
        let (d2, _) = ctx
            .recvfrom_wait_interruptible(c2, 32, false, false, || false)
            .unwrap();
        assert_eq!(d2, b"gen-2");
        ctx.router.lock().unwrap().close(c2).unwrap();
        h2.join().unwrap();

        let _ = std::fs::remove_file(&sock_path);
        let _ = std::fs::remove_dir(&dir);
    }
}
