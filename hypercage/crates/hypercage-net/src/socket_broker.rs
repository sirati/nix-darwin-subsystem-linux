//! High-level virtual socket router (`VirtSocketRouter`) and pluggable
//! `HostNetGateway` boundary.
//!
//! Loopback (`127.0.0.1` / `::1`) and virtual container-to-container destinations
//! reachable via `VirtSwitch` (`veth` / `VirtBridge`) are routed 100% in userspace
//! Rust using in-memory `VirtStream` and `VirtDatagram` queues with zero host
//! kernel `socket()` calls. External destinations consult `FirewallPolicy` and
//! only invoke `HostNetGateway` on `HostForwardDecision::Forward`.

use std::collections::{BTreeMap, VecDeque};
use std::io::{Read, Write};
use std::net::{
    IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, SocketAddrV4, SocketAddrV6, TcpListener,
    TcpStream, UdpSocket,
};
use std::time::{Duration, Instant};

use crate::errno::{
    from_io_error, EADDRINUSE, EADDRNOTAVAIL, EAFNOSUPPORT, EAGAIN, EBADF, ECONNREFUSED,
    ECONNRESET, EDESTADDRREQ, EINVAL, EISCONN, EMFILE, EMSGSIZE, ENETDOWN, ENOENT, ENOTCONN,
    EOPNOTSUPP, EPERM, EPIPE, EPROTONOSUPPORT, ESHUTDOWN,
};

/// Upper bounds preventing adversarial guest socket/buffer floods from exhausting VMM memory or host FDs.
pub const MAX_VIRT_SOCKETS: usize = 8192;
pub const MAX_HOST_SOCKETS: usize = 16_384;
pub const MAX_STREAM_BUF_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_CORK_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_DGRAM_INBOX_COUNT: usize = 1024;
pub const MAX_DGRAM_INBOX_BYTES: usize = 4 * 1024 * 1024;

/// True if `ip` targets host loopback (`127.0.0.0/8`, `::1`, or IPv4-mapped `::ffff:127.0.0.0/8`)
/// or an unspecified address (`0.0.0.0`, `::`, `::ffff:0.0.0.0`).
#[inline]
pub fn is_loopback_or_unspecified_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_unspecified(),
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6
                    .to_ipv4_mapped()
                    .is_some_and(|v4| v4.is_loopback() || v4.is_unspecified())
        }
    }
}
use crate::firewall::{Direction, HostForwardDecision, NatRule, PacketMeta, Protocol};
use crate::iface::{NetNsId, ProcSocketEntry, ProcSocketState};
use crate::switch::{AuditCounters, VirtSwitch, VirtualRouteTarget};

/// Virtual socket identifier inside `VirtSocketRouter`.
pub type VirtSockId = u64;

/// Opaque socket handle returned by a `HostNetGateway`.
pub type HostSocketHandle = u64;

/// Linux address family subset supported by the virtual socket router.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SockDomain {
    Inet,
    Inet6,
}

impl SockDomain {
    pub fn from_linux(domain: i32) -> Result<Self, i32> {
        match domain {
            2 => Ok(Self::Inet),
            10 => Ok(Self::Inet6),
            _ => Err(EAFNOSUPPORT),
        }
    }

    pub const fn matches_ip(self, ip: IpAddr) -> bool {
        matches!((self, ip), (Self::Inet, IpAddr::V4(_)) | (Self::Inet6, IpAddr::V6(_)))
    }

    pub const fn unspecified_ip(self) -> IpAddr {
        match self {
            Self::Inet => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            Self::Inet6 => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        }
    }
}

/// Linux socket type (`SOCK_STREAM` / `SOCK_DGRAM`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SockType {
    Stream,
    Dgram,
}

impl SockType {
    pub fn from_linux(sock_type: i32) -> Result<Self, i32> {
        // Mask out Linux SOCK_NONBLOCK (0x800) and SOCK_CLOEXEC (0x80000).
        match sock_type & 0xFF {
            1 => Ok(Self::Stream),
            2 => Ok(Self::Dgram),
            3..=5 => Err(EPROTONOSUPPORT),
            _ => Err(EINVAL),
        }
    }

    pub const fn protocol(self) -> Protocol {
        match self {
            Self::Stream => Protocol::Tcp,
            Self::Dgram => Protocol::Udp,
        }
    }
}

/// Linux `shutdown(2)` direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ShutdownHow {
    Read,
    Write,
    Both,
}

impl ShutdownHow {
    pub fn from_linux(how: i32) -> Result<Self, i32> {
        match how {
            0 => Ok(Self::Read),
            1 => Ok(Self::Write),
            2 => Ok(Self::Both),
            _ => Err(EINVAL),
        }
    }

    const fn to_std(self) -> Shutdown {
        match self {
            Self::Read => Shutdown::Read,
            Self::Write => Shutdown::Write,
            Self::Both => Shutdown::Both,
        }
    }
}

/// Pure-Rust in-memory bidirectional byte stream backing virtual TCP connections.
#[derive(Debug, Default, Clone)]
pub struct VirtStream {
    pub a_to_b: VecDeque<u8>,
    pub b_to_a: VecDeque<u8>,
    pub a_write_closed: bool,
    pub b_write_closed: bool,
    pub a_closed: bool,
    pub b_closed: bool,
    /// Monotonic activity counter incremented on writes/EOF from A -> B (for `EPOLLET`).
    pub a_to_b_seq: u64,
    /// Monotonic activity counter incremented on writes/EOF from B -> A (for `EPOLLET`).
    pub b_to_a_seq: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StreamSide {
    A,
    B,
}

/// Pure-Rust in-memory datagram queued on a virtual UDP socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VirtDatagram {
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub payload: Vec<u8>,
}

/// Forwarding metadata handed to `HostNetGateway` when `FirewallPolicy` permits host egress.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostForwardContext {
    pub ns_id: NetNsId,
    pub device_or_socket: String,
    pub nat: NatRule,
}

/// Pluggable boundary to the host OS networking stack (Linux or macOS).
///
/// Never called for loopback or virtual container-to-container traffic; only
/// invoked when an external destination is explicitly permitted by `FirewallPolicy`.
pub trait HostNetGateway {
    fn connect_stream(
        &mut self,
        ctx: &HostForwardContext,
        remote: SocketAddr,
    ) -> Result<(HostSocketHandle, SocketAddr), i32>;

    fn send_stream(&mut self, handle: HostSocketHandle, data: &[u8]) -> Result<usize, i32>;

    fn recv_stream(&mut self, handle: HostSocketHandle, max_len: usize) -> Result<Vec<u8>, i32>;

    /// Optional `recv_stream` variant supporting `MSG_PEEK` (`peek = true`).
    /// Gateways that buffer peeked bytes override this; default falls back to `recv_stream`.
    fn recv_stream_ex(
        &mut self,
        handle: HostSocketHandle,
        max_len: usize,
        peek: bool,
    ) -> Result<Vec<u8>, i32> {
        let _ = peek;
        self.recv_stream(handle, max_len)
    }

    /// Optional raw Unix file descriptor backing `handle` so `poll`/`epoll`/`select`
    /// can query live OS socket readiness without busy-spinning.
    fn host_raw_fd(&self, _handle: HostSocketHandle) -> Option<i32> {
        None
    }

    /// True if `handle` currently holds buffered unread bytes (e.g. from `MSG_PEEK`).
    fn has_buffered_rx(&self, _handle: HostSocketHandle) -> bool {
        false
    }

    fn open_dgram(
        &mut self,
        ctx: &HostForwardContext,
        local: Option<SocketAddr>,
    ) -> Result<(HostSocketHandle, SocketAddr), i32>;

    fn send_dgram(
        &mut self,
        handle: HostSocketHandle,
        ctx: &HostForwardContext,
        data: &[u8],
        remote: SocketAddr,
    ) -> Result<usize, i32>;

    fn recv_dgram(
        &mut self,
        handle: HostSocketHandle,
        max_len: usize,
    ) -> Result<(Vec<u8>, SocketAddr), i32>;

    fn shutdown(&mut self, handle: HostSocketHandle, how: ShutdownHow) -> Result<(), i32>;

    fn close(&mut self, handle: HostSocketHandle) -> Result<(), i32>;
}

/// Strict host gateway that denies every host OS socket attempt with `EPERM`.
#[derive(Debug, Default, Clone)]
pub struct DenyHostGateway {
    attempted_calls: usize,
}

impl DenyHostGateway {
    pub const fn new() -> Self {
        Self { attempted_calls: 0 }
    }

    pub const fn attempted_calls(&self) -> usize {
        self.attempted_calls
    }
}

impl HostNetGateway for DenyHostGateway {
    fn connect_stream(
        &mut self,
        _ctx: &HostForwardContext,
        _remote: SocketAddr,
    ) -> Result<(HostSocketHandle, SocketAddr), i32> {
        self.attempted_calls += 1;
        Err(EPERM)
    }

    fn send_stream(&mut self, _handle: HostSocketHandle, _data: &[u8]) -> Result<usize, i32> {
        self.attempted_calls += 1;
        Err(EPERM)
    }

    fn recv_stream(&mut self, _handle: HostSocketHandle, _max_len: usize) -> Result<Vec<u8>, i32> {
        self.attempted_calls += 1;
        Err(EPERM)
    }

    fn open_dgram(
        &mut self,
        _ctx: &HostForwardContext,
        _local: Option<SocketAddr>,
    ) -> Result<(HostSocketHandle, SocketAddr), i32> {
        self.attempted_calls += 1;
        Err(EPERM)
    }

    fn send_dgram(
        &mut self,
        _handle: HostSocketHandle,
        _ctx: &HostForwardContext,
        _data: &[u8],
        _remote: SocketAddr,
    ) -> Result<usize, i32> {
        self.attempted_calls += 1;
        Err(EPERM)
    }

    fn recv_dgram(
        &mut self,
        _handle: HostSocketHandle,
        _max_len: usize,
    ) -> Result<(Vec<u8>, SocketAddr), i32> {
        self.attempted_calls += 1;
        Err(EPERM)
    }

    fn shutdown(&mut self, _handle: HostSocketHandle, _how: ShutdownHow) -> Result<(), i32> {
        self.attempted_calls += 1;
        Err(EPERM)
    }

    fn close(&mut self, _handle: HostSocketHandle) -> Result<(), i32> {
        self.attempted_calls += 1;
        Err(EPERM)
    }
}

/// Recorded host gateway call for deterministic audits and integration tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostGatewayCall {
    ConnectStream {
        ctx: HostForwardContext,
        remote: SocketAddr,
    },
    SendStream {
        handle: HostSocketHandle,
        len: usize,
    },
    RecvStream {
        handle: HostSocketHandle,
        max_len: usize,
    },
    OpenDgram {
        ctx: HostForwardContext,
        local: Option<SocketAddr>,
    },
    SendDgram {
        handle: HostSocketHandle,
        ctx: HostForwardContext,
        remote: SocketAddr,
        len: usize,
    },
    RecvDgram {
        handle: HostSocketHandle,
        max_len: usize,
    },
    Shutdown {
        handle: HostSocketHandle,
        how: ShutdownHow,
    },
    Close {
        handle: HostSocketHandle,
    },
}

/// In-memory recording `HostNetGateway` that echoes payloads for deterministic testing
/// without touching any real OS sockets.
#[derive(Debug, Default, Clone)]
pub struct RecordingHostGateway {
    next_handle: HostSocketHandle,
    calls: Vec<HostGatewayCall>,
    stream_rx: BTreeMap<HostSocketHandle, VecDeque<u8>>,
    dgram_rx: BTreeMap<HostSocketHandle, VecDeque<(Vec<u8>, SocketAddr)>>,
    pub echo_back: bool,
}

impl RecordingHostGateway {
    pub fn new() -> Self {
        Self {
            next_handle: 1,
            calls: Vec::new(),
            stream_rx: BTreeMap::new(),
            dgram_rx: BTreeMap::new(),
            echo_back: true,
        }
    }

    pub fn call_count(&self) -> usize {
        self.calls.len()
    }

    pub fn calls(&self) -> &[HostGatewayCall] {
        &self.calls
    }

    pub fn clear_calls(&mut self) {
        self.calls.clear();
    }
}

impl HostNetGateway for RecordingHostGateway {
    fn connect_stream(
        &mut self,
        ctx: &HostForwardContext,
        remote: SocketAddr,
    ) -> Result<(HostSocketHandle, SocketAddr), i32> {
        let handle = self.next_handle;
        self.next_handle += 1;
        self.calls.push(HostGatewayCall::ConnectStream {
            ctx: ctx.clone(),
            remote,
        });
        self.stream_rx.insert(handle, VecDeque::new());
        let local = match remote {
            SocketAddr::V4(_) => SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
                40000 + (handle as u16),
            ),
            SocketAddr::V6(_) => SocketAddr::new(
                IpAddr::V6(Ipv6Addr::LOCALHOST),
                40000 + (handle as u16),
            ),
        };
        Ok((handle, local))
    }

    fn send_stream(&mut self, handle: HostSocketHandle, data: &[u8]) -> Result<usize, i32> {
        let rx = self.stream_rx.get_mut(&handle).ok_or(EBADF)?;
        self.calls.push(HostGatewayCall::SendStream {
            handle,
            len: data.len(),
        });
        if self.echo_back {
            rx.extend(data.iter().copied());
        }
        Ok(data.len())
    }

    fn recv_stream(&mut self, handle: HostSocketHandle, max_len: usize) -> Result<Vec<u8>, i32> {
        let rx = self.stream_rx.get_mut(&handle).ok_or(EBADF)?;
        self.calls.push(HostGatewayCall::RecvStream { handle, max_len });
        if rx.is_empty() {
            return Err(EAGAIN);
        }
        let take = max_len.min(rx.len());
        Ok(rx.drain(..take).collect())
    }

    fn open_dgram(
        &mut self,
        ctx: &HostForwardContext,
        local: Option<SocketAddr>,
    ) -> Result<(HostSocketHandle, SocketAddr), i32> {
        let handle = self.next_handle;
        self.next_handle += 1;
        self.calls.push(HostGatewayCall::OpenDgram {
            ctx: ctx.clone(),
            local,
        });
        self.dgram_rx.insert(handle, VecDeque::new());
        let bound = local.unwrap_or_else(|| {
            SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
                45000 + (handle as u16),
            )
        });
        Ok((handle, bound))
    }

    fn send_dgram(
        &mut self,
        handle: HostSocketHandle,
        ctx: &HostForwardContext,
        data: &[u8],
        remote: SocketAddr,
    ) -> Result<usize, i32> {
        let rx = self.dgram_rx.get_mut(&handle).ok_or(EBADF)?;
        self.calls.push(HostGatewayCall::SendDgram {
            handle,
            ctx: ctx.clone(),
            remote,
            len: data.len(),
        });
        if self.echo_back {
            rx.push_back((data.to_vec(), remote));
        }
        Ok(data.len())
    }

    fn recv_dgram(
        &mut self,
        handle: HostSocketHandle,
        max_len: usize,
    ) -> Result<(Vec<u8>, SocketAddr), i32> {
        let rx = self.dgram_rx.get_mut(&handle).ok_or(EBADF)?;
        self.calls.push(HostGatewayCall::RecvDgram { handle, max_len });
        let (mut payload, src) = rx.pop_front().ok_or(EAGAIN)?;
        payload.truncate(max_len);
        Ok((payload, src))
    }

    fn shutdown(&mut self, handle: HostSocketHandle, how: ShutdownHow) -> Result<(), i32> {
        if !self.stream_rx.contains_key(&handle) && !self.dgram_rx.contains_key(&handle) {
            return Err(EBADF);
        }
        self.calls.push(HostGatewayCall::Shutdown { handle, how });
        Ok(())
    }

    fn close(&mut self, handle: HostSocketHandle) -> Result<(), i32> {
        self.stream_rx.remove(&handle);
        self.dgram_rx.remove(&handle);
        self.calls.push(HostGatewayCall::Close { handle });
        Ok(())
    }
}

enum StdHostSocket {
    Tcp(TcpStream),
    #[allow(dead_code)]
    TcpListen(TcpListener),
    Udp(UdpSocket),
}

/// Real host OS `HostNetGateway` backed purely by `std::net` (works on both
/// Linux HyperCage and macOS HyperLinux with zero `unsafe` code).
pub struct StdHostNetGateway {
    next_handle: HostSocketHandle,
    sockets: BTreeMap<HostSocketHandle, StdHostSocket>,
    call_count: usize,
    allow_loopback: bool,
    max_host_sockets: usize,
}

impl Default for StdHostNetGateway {
    fn default() -> Self {
        Self::new()
    }
}

impl StdHostNetGateway {
    pub fn new() -> Self {
        Self {
            next_handle: 1,
            sockets: BTreeMap::new(),
            call_count: 0,
            allow_loopback: true,
            max_host_sockets: MAX_HOST_SOCKETS,
        }
    }

    /// Construct a sandboxed host gateway that unconditionally denies loopback
    /// and unspecified destinations (including IPv4-mapped IPv6 `::ffff:127.0.0.0/8`).
    pub fn new_sandboxed() -> Self {
        Self {
            next_handle: 1,
            sockets: BTreeMap::new(),
            call_count: 0,
            allow_loopback: false,
            max_host_sockets: MAX_HOST_SOCKETS,
        }
    }

    /// Override the maximum concurrent host sockets allowed by this gateway
    /// (typically scaled to the owning process's `RLIMIT_NOFILE` budget).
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
}

impl HostNetGateway for StdHostNetGateway {
    fn connect_stream(
        &mut self,
        _ctx: &HostForwardContext,
        remote: SocketAddr,
    ) -> Result<(HostSocketHandle, SocketAddr), i32> {
        self.call_count += 1;
        if !self.allow_loopback && is_loopback_or_unspecified_ip(remote.ip()) {
            return Err(EPERM);
        }
        if self.sockets.len() >= self.max_host_sockets {
            return Err(EMFILE);
        }
        let stream = TcpStream::connect(remote).map_err(|e| from_io_error(&e))?;
        let local = stream.local_addr().map_err(|e| from_io_error(&e))?;
        stream.set_nonblocking(true).map_err(|e| from_io_error(&e))?;
        let handle = self.next_handle;
        self.next_handle += 1;
        self.sockets.insert(handle, StdHostSocket::Tcp(stream));
        Ok((handle, local))
    }

    fn send_stream(&mut self, handle: HostSocketHandle, data: &[u8]) -> Result<usize, i32> {
        self.call_count += 1;
        let Some(StdHostSocket::Tcp(stream)) = self.sockets.get_mut(&handle) else {
            return Err(EBADF);
        };
        stream.write(data).map_err(|e| from_io_error(&e))
    }

    fn recv_stream(&mut self, handle: HostSocketHandle, max_len: usize) -> Result<Vec<u8>, i32> {
        self.call_count += 1;
        let Some(StdHostSocket::Tcp(stream)) = self.sockets.get_mut(&handle) else {
            return Err(EBADF);
        };
        let clamped = max_len.min(4 * 1024 * 1024);
        let mut buf = vec![0u8; clamped];
        let n = stream.read(&mut buf).map_err(|e| from_io_error(&e))?;
        buf.truncate(n);
        Ok(buf)
    }

    fn open_dgram(
        &mut self,
        _ctx: &HostForwardContext,
        local: Option<SocketAddr>,
    ) -> Result<(HostSocketHandle, SocketAddr), i32> {
        self.call_count += 1;
        if self.sockets.len() >= self.max_host_sockets {
            return Err(EMFILE);
        }
        let bind_addr = local.unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
        let sock = UdpSocket::bind(bind_addr).map_err(|e| from_io_error(&e))?;
        let bound = sock.local_addr().map_err(|e| from_io_error(&e))?;
        sock.set_nonblocking(true).map_err(|e| from_io_error(&e))?;
        let handle = self.next_handle;
        self.next_handle += 1;
        self.sockets.insert(handle, StdHostSocket::Udp(sock));
        Ok((handle, bound))
    }

    fn send_dgram(
        &mut self,
        handle: HostSocketHandle,
        _ctx: &HostForwardContext,
        data: &[u8],
        remote: SocketAddr,
    ) -> Result<usize, i32> {
        self.call_count += 1;
        if !self.allow_loopback && is_loopback_or_unspecified_ip(remote.ip()) {
            return Err(EPERM);
        }
        let Some(StdHostSocket::Udp(sock)) = self.sockets.get_mut(&handle) else {
            return Err(EBADF);
        };
        sock.send_to(data, remote).map_err(|e| from_io_error(&e))
    }

    fn recv_dgram(
        &mut self,
        handle: HostSocketHandle,
        max_len: usize,
    ) -> Result<(Vec<u8>, SocketAddr), i32> {
        self.call_count += 1;
        let Some(StdHostSocket::Udp(sock)) = self.sockets.get_mut(&handle) else {
            return Err(EBADF);
        };
        let clamped = max_len.min(4 * 1024 * 1024);
        let mut buf = vec![0u8; clamped];
        let (n, src) = sock.recv_from(&mut buf).map_err(|e| from_io_error(&e))?;
        buf.truncate(n);
        Ok((buf, src))
    }

    fn shutdown(&mut self, handle: HostSocketHandle, how: ShutdownHow) -> Result<(), i32> {
        self.call_count += 1;
        let Some(StdHostSocket::Tcp(stream)) = self.sockets.get_mut(&handle) else {
            return Err(EOPNOTSUPP);
        };
        stream.shutdown(how.to_std()).map_err(|e| from_io_error(&e))
    }

    fn close(&mut self, handle: HostSocketHandle) -> Result<(), i32> {
        self.call_count += 1;
        self.sockets.remove(&handle);
        Ok(())
    }
}

#[derive(Debug, Clone)]
enum SocketState {
    Unbound,
    Bound,
    Listening {
        backlog: usize,
        pending: VecDeque<VirtSockId>,
    },
    ConnectedVirtual {
        stream_id: u64,
        side: StreamSide,
        peer_sock_id: VirtSockId,
        peer_addr: SocketAddr,
        route: VirtualRouteTarget,
    },
    ConnectedHost {
        handle: HostSocketHandle,
        peer_addr: SocketAddr,
    },
    Dgram {
        peer_addr: Option<SocketAddr>,
        inbox: VecDeque<VirtDatagram>,
        host_handle: Option<HostSocketHandle>,
    },
}

#[derive(Debug, Clone)]
struct VirtSocket {
    id: VirtSockId,
    ns_id: NetNsId,
    domain: SockDomain,
    sock_type: SockType,
    local_addr: Option<SocketAddr>,
    read_shutdown: bool,
    write_shutdown: bool,
    activity_seq: u64,
    cork_buf: Vec<u8>,
    cork_dest: Option<SocketAddr>,
    state: SocketState,
}

/// High-level virtual socket router for Linux socket operations across `VirtNetNs`.
pub struct VirtSocketRouter<G: HostNetGateway> {
    switch: VirtSwitch,
    gateway: G,
    sockets: BTreeMap<VirtSockId, VirtSocket>,
    streams: BTreeMap<u64, VirtStream>,
    active_ports: std::collections::HashMap<(NetNsId, SockType, u16), usize>,
    time_wait_ports: std::collections::HashMap<(NetNsId, SockType, u16), usize>,
    next_sock_id: VirtSockId,
    next_stream_id: u64,
    next_ephemeral_port: u16,
    time_wait: VecDeque<(NetNsId, SockType, SocketAddr, Instant)>,
    time_wait_ttl: Duration,
    time_wait_recycled: u64,
}

impl<G: HostNetGateway> VirtSocketRouter<G> {
    pub fn new(switch: VirtSwitch, gateway: G) -> Self {
        Self {
            switch,
            gateway,
            sockets: BTreeMap::new(),
            streams: BTreeMap::new(),
            active_ports: std::collections::HashMap::new(),
            time_wait_ports: std::collections::HashMap::new(),
            next_sock_id: 1,
            next_stream_id: 1,
            next_ephemeral_port: 32768,
            time_wait: VecDeque::new(),
            time_wait_ttl: Duration::from_millis(50),
            time_wait_recycled: 0,
        }
    }

    #[inline]
    fn track_active_port(&mut self, ns_id: NetNsId, sock_type: SockType, port: u16) {
        if port != 0 {
            *self.active_ports.entry((ns_id, sock_type, port)).or_insert(0) += 1;
        }
    }

    #[inline]
    fn untrack_active_port(&mut self, ns_id: NetNsId, sock_type: SockType, port: u16) {
        if port != 0 {
            let key = (ns_id, sock_type, port);
            if let Some(cnt) = self.active_ports.get_mut(&key) {
                if *cnt <= 1 {
                    self.active_ports.remove(&key);
                } else {
                    *cnt -= 1;
                }
            }
        }
    }

    #[inline]
    fn track_tw_port(&mut self, ns_id: NetNsId, sock_type: SockType, port: u16) {
        *self.time_wait_ports.entry((ns_id, sock_type, port)).or_insert(0) += 1;
    }

    #[inline]
    fn untrack_tw_port(&mut self, ns_id: NetNsId, sock_type: SockType, port: u16) {
        let key = (ns_id, sock_type, port);
        if let Some(cnt) = self.time_wait_ports.get_mut(&key) {
            if *cnt <= 1 {
                self.time_wait_ports.remove(&key);
            } else {
                *cnt -= 1;
            }
        }
    }

    /// Return the peer virtual socket ID for a connected virtual stream socket, if any.
    #[inline]
    pub fn peer_sock_id(&self, sock_id: VirtSockId) -> Option<VirtSockId> {
        match &self.sockets.get(&sock_id)?.state {
            SocketState::ConnectedVirtual { peer_sock_id, .. } => Some(*peer_sock_id),
            _ => None,
        }
    }

    pub fn set_time_wait_ttl(&mut self, ttl: Duration) {
        self.time_wait_ttl = ttl;
    }

    pub fn time_wait_len(&self) -> usize {
        self.time_wait.len()
    }

    pub fn time_wait_recycled(&self) -> u64 {
        self.time_wait_recycled
    }

    pub fn open_socket_count(&self) -> usize {
        self.sockets.len()
    }

    pub fn active_stream_count(&self) -> usize {
        self.streams.len()
    }

    pub fn switch(&self) -> &VirtSwitch {
        &self.switch
    }

    pub fn switch_mut(&mut self) -> &mut VirtSwitch {
        &mut self.switch
    }

    pub fn gateway(&self) -> &G {
        &self.gateway
    }

    pub fn gateway_mut(&mut self) -> &mut G {
        &mut self.gateway
    }

    pub fn audit(&self) -> AuditCounters {
        self.switch.audit()
    }

    /// Create a virtual socket in `ns_id` without touching any host OS socket.
    pub fn socket(
        &mut self,
        ns_id: NetNsId,
        domain: SockDomain,
        sock_type: SockType,
        protocol: i32,
    ) -> Result<VirtSockId, i32> {
        if self.switch.namespace(ns_id).is_none() {
            return Err(ENOENT);
        }
        if self.sockets.len() >= MAX_VIRT_SOCKETS {
            return Err(EMFILE);
        }
        // Accept protocol 0 (default), 6 (IPPROTO_TCP) for Stream, 17 (IPPROTO_UDP) for Dgram.
        let proto_ok = matches!(
            (sock_type, protocol),
            (SockType::Stream, 0 | 6) | (SockType::Dgram, 0 | 17)
        );
        if !proto_ok {
            return Err(EPROTONOSUPPORT);
        }

        let id = self.next_sock_id;
        self.next_sock_id += 1;
        let state = match sock_type {
            SockType::Stream => SocketState::Unbound,
            SockType::Dgram => SocketState::Dgram {
                peer_addr: None,
                inbox: VecDeque::new(),
                host_handle: None,
            },
        };
        self.sockets.insert(
            id,
            VirtSocket {
                id,
                ns_id,
                domain,
                sock_type,
                local_addr: None,
                read_shutdown: false,
                write_shutdown: false,
                activity_seq: 0,
                cork_buf: Vec::new(),
                cork_dest: None,
                state,
            },
        );
        Ok(id)
    }

    pub fn is_stream_socket(&self, id: VirtSockId) -> bool {
        self.sockets
            .get(&id)
            .is_some_and(|s| s.sock_type == SockType::Stream)
    }

    /// Bind a virtual socket to `addr` inside its `VirtNetNs` (zero host OS calls).
    pub fn bind(&mut self, sock_id: VirtSockId, mut addr: SocketAddr) -> Result<(), i32> {
        let (ns_id, domain, sock_type) = {
            let sock = self.sockets.get(&sock_id).ok_or(EBADF)?;
            if sock.local_addr.is_some() {
                return Err(EINVAL);
            }
            if !sock.domain.matches_ip(addr.ip()) {
                return Err(EAFNOSUPPORT);
            }
            (sock.ns_id, sock.domain, sock.sock_type)
        };

        let ns = self.switch.namespace(ns_id).ok_or(ENOENT)?;
        if !addr.ip().is_unspecified() && !ns.owns_ip(addr.ip()) {
            return Err(EADDRNOTAVAIL);
        }

        if addr.port() == 0 {
            let port = self.alloc_ephemeral_port(ns_id, sock_type, addr.ip())?;
            addr.set_port(port);
        } else if self.port_in_use(ns_id, sock_type, addr) {
            return Err(EADDRINUSE);
        }

        let sock = self.sockets.get_mut(&sock_id).ok_or(EBADF)?;
        sock.local_addr = Some(addr);
        if sock.sock_type == SockType::Stream {
            sock.state = SocketState::Bound;
        }
        self.track_active_port(ns_id, sock_type, addr.port());
        let _ = domain;
        Ok(())
    }

    /// Put a bound virtual stream socket into the `LISTEN` state (zero host OS calls).
    pub fn listen(&mut self, sock_id: VirtSockId, backlog: usize) -> Result<(), i32> {
        let sock = self.sockets.get_mut(&sock_id).ok_or(EBADF)?;
        if sock.sock_type != SockType::Stream {
            return Err(EOPNOTSUPP);
        }
        // Provide generous SYN+accept queue headroom (matching Linux `somaxconn=4096`)
        // so high-concurrency short-lived loopback bursts never spuriously drop with ECONNREFUSED.
        let backlog = backlog.clamp(512, 4096);
        match &mut sock.state {
            SocketState::Bound => {
                sock.state = SocketState::Listening {
                    backlog,
                    pending: VecDeque::new(),
                };
                Ok(())
            }
            SocketState::Listening {
                backlog: current, ..
            } => {
                *current = backlog;
                Ok(())
            }
            SocketState::Unbound => Err(EINVAL),
            _ => Err(EISCONN),
        }
    }

    /// Accept the next pending virtual connection from a listening stream socket.
    pub fn accept(&mut self, sock_id: VirtSockId) -> Result<(VirtSockId, SocketAddr), i32> {
        let child_id = {
            let sock = self.sockets.get_mut(&sock_id).ok_or(EBADF)?;
            if sock.sock_type != SockType::Stream {
                return Err(EOPNOTSUPP);
            }
            match &mut sock.state {
                SocketState::Listening { pending, .. } => pending.pop_front().ok_or(EAGAIN)?,
                _ => return Err(EINVAL),
            }
        };
        let peer_addr = self.getpeername(child_id)?;
        Ok((child_id, peer_addr))
    }

    /// Connect a socket to `remote`, returning `Some(listener_sock_id)` when a virtual
    /// listener accepted a new pending connection (for targeted O(1) wakeup).
    pub fn connect_with_wake(
        &mut self,
        sock_id: VirtSockId,
        remote: SocketAddr,
    ) -> Result<Option<VirtSockId>, i32> {
        let mut wake_target = None;
        self.connect_inner(sock_id, remote, &mut wake_target)?;
        Ok(wake_target)
    }

    /// Connect a socket to `remote`.
    ///
    /// Loopback and virtual switch peers connect completely in userspace Rust with
    /// zero `HostNetGateway` calls. External destinations consult `FirewallPolicy`
    /// and only call `HostNetGateway` on `HostForwardDecision::Forward`.
    pub fn connect(&mut self, sock_id: VirtSockId, remote: SocketAddr) -> Result<(), i32> {
        let mut wake_target = None;
        self.connect_inner(sock_id, remote, &mut wake_target)
    }

    fn connect_inner(
        &mut self,
        sock_id: VirtSockId,
        remote: SocketAddr,
        wake_target: &mut Option<VirtSockId>,
    ) -> Result<(), i32> {
        // Linux routes connect() to unspecified 0.0.0.0 / :: to local loopback 127.0.0.1 / ::1.
        let remote = match remote {
            SocketAddr::V4(v4) if v4.ip().is_unspecified() => {
                SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, v4.port()))
            }
            SocketAddr::V6(v6) if v6.ip().is_unspecified() => SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::LOCALHOST,
                v6.port(),
                v6.flowinfo(),
                v6.scope_id(),
            )),
            other => other,
        };
        let (ns_id, domain, sock_type, existing_local) = {
            let sock = self.sockets.get(&sock_id).ok_or(EBADF)?;
            if !sock.domain.matches_ip(remote.ip()) {
                return Err(EAFNOSUPPORT);
            }
            match &sock.state {
                SocketState::ConnectedVirtual { .. } | SocketState::ConnectedHost { .. } => {
                    return Err(EISCONN);
                }
                SocketState::Listening { .. } => return Err(EOPNOTSUPP),
                _ => {}
            }
            (sock.ns_id, sock.domain, sock.sock_type, sock.local_addr)
        };

        let local_addr = match existing_local {
            Some(addr) => addr,
            None => self.autobind_for_dst(ns_id, domain, sock_type, remote.ip())?,
        };

        // 1. Check virtual switch topology first (loopback + veth + VirtBridge).
        if let Some(route) = self.switch.resolve_virtual_target(ns_id, remote.ip()) {
            let flow_meta = PacketMeta {
                direction: Direction::Egress,
                protocol: sock_type.protocol(),
                src_ip: local_addr.ip(),
                dst_ip: remote.ip(),
                src_port: Some(local_addr.port()),
                dst_port: Some(remote.port()),
                is_virtual_destination: true,
            };
            self.switch
                .evaluate_virtual_flow(ns_id, &route, flow_meta, 60)?;

            match sock_type {
                SockType::Stream => {
                    let listener_id = self
                        .find_listener(route.dst_ns, remote)
                        .ok_or(ECONNREFUSED)?;
                    let listener_local = self.sockets[&listener_id]
                        .local_addr
                        .unwrap_or(remote);

                    // Check backlog capacity before creating the stream pair.
                    if let SocketState::Listening { backlog, pending } =
                        &self.sockets[&listener_id].state
                    {
                        if pending.len() >= *backlog {
                            return Err(ECONNREFUSED);
                        }
                    }

                    let stream_id = self.next_stream_id;
                    self.next_stream_id += 1;
                    self.streams.insert(stream_id, VirtStream::default());

                    let server_sock_id = self.next_sock_id;
                    self.next_sock_id += 1;

                    let server_local = SocketAddr::new(remote.ip(), listener_local.port());
                    let reverse_route = VirtualRouteTarget {
                        src_ifindex: route.dst_ifindex,
                        dst_ns: ns_id,
                        dst_ifindex: route.src_ifindex,
                        via_bridge: route.via_bridge.clone(),
                        is_loopback: route.is_loopback,
                    };

                    self.sockets.insert(
                        server_sock_id,
                        VirtSocket {
                            id: server_sock_id,
                            ns_id: route.dst_ns,
                            domain,
                            sock_type: SockType::Stream,
                            local_addr: Some(server_local),
                            read_shutdown: false,
                            write_shutdown: false,
                            activity_seq: 0,
                            cork_buf: Vec::new(),
                            cork_dest: None,
                            state: SocketState::ConnectedVirtual {
                                stream_id,
                                side: StreamSide::B,
                                peer_sock_id: sock_id,
                                peer_addr: local_addr,
                                route: reverse_route,
                            },
                        },
                    );
                    self.track_active_port(route.dst_ns, SockType::Stream, server_local.port());

                    if let Some(listener) = self.sockets.get_mut(&listener_id) {
                        listener.activity_seq = listener.activity_seq.wrapping_add(1);
                        if let SocketState::Listening { pending, .. } = &mut listener.state {
                            pending.push_back(server_sock_id);
                        }
                    }

                    let had_local = self.sockets.get(&sock_id).and_then(|s| s.local_addr).is_some();
                    if let Some(client) = self.sockets.get_mut(&sock_id) {
                        client.local_addr = Some(local_addr);
                        client.state = SocketState::ConnectedVirtual {
                            stream_id,
                            side: StreamSide::A,
                            peer_sock_id: server_sock_id,
                            peer_addr: remote,
                            route,
                        };
                    }
                    if !had_local {
                        self.track_active_port(ns_id, SockType::Stream, local_addr.port());
                    }
                    *wake_target = Some(listener_id);
                    return Ok(());
                }
                SockType::Dgram => {
                    let had_local = self.sockets.get(&sock_id).and_then(|s| s.local_addr).is_some();
                    let sock = self.sockets.get_mut(&sock_id).ok_or(EBADF)?;
                    sock.local_addr = Some(local_addr);
                    if let SocketState::Dgram { peer_addr, .. } = &mut sock.state {
                        *peer_addr = Some(remote);
                    }
                    if !had_local {
                        self.track_active_port(ns_id, SockType::Dgram, local_addr.port());
                    }
                    return Ok(());
                }
            }
        }

        if remote.ip().is_loopback() || is_loopback_or_unspecified_ip(remote.ip()) {
            return Err(ENETDOWN);
        }

        // 2. External destination: consult FirewallPolicy before touching HostNetGateway.
        let meta = PacketMeta {
            direction: Direction::Egress,
            protocol: sock_type.protocol(),
            src_ip: local_addr.ip(),
            dst_ip: remote.ip(),
            src_port: Some(local_addr.port()),
            dst_port: Some(remote.port()),
            is_virtual_destination: false,
        };
        let decision = self.switch.evaluate_external_egress(ns_id, &meta)?;
        let HostForwardDecision::Forward {
            device_or_socket,
            nat,
        } = decision
        else {
            return Err(EPERM);
        };
        let ctx = HostForwardContext {
            ns_id,
            device_or_socket,
            nat,
        };

        match sock_type {
            SockType::Stream => {
                let (handle, host_local) = self.gateway.connect_stream(&ctx, remote)?;
                let chosen = existing_local.unwrap_or(host_local);
                let sock = self.sockets.get_mut(&sock_id).ok_or(EBADF)?;
                sock.local_addr = Some(chosen);
                sock.state = SocketState::ConnectedHost {
                    handle,
                    peer_addr: remote,
                };
                if existing_local.is_none() {
                    self.track_active_port(ns_id, sock_type, chosen.port());
                }
                Ok(())
            }
            SockType::Dgram => {
                let (handle, host_local) = self.gateway.open_dgram(&ctx, None)?;
                let chosen = existing_local.unwrap_or(host_local);
                let sock = self.sockets.get_mut(&sock_id).ok_or(EBADF)?;
                sock.local_addr = Some(chosen);
                if let SocketState::Dgram {
                    peer_addr,
                    host_handle,
                    ..
                } = &mut sock.state
                {
                    *peer_addr = Some(remote);
                    *host_handle = Some(handle);
                }
                if existing_local.is_none() {
                    self.track_active_port(ns_id, sock_type, chosen.port());
                }
                Ok(())
            }
        }
    }

    /// Send data on a connected stream or datagram socket.
    pub fn send(&mut self, sock_id: VirtSockId, data: &[u8]) -> Result<usize, i32> {
        self.sendto(sock_id, data, None)
    }

    /// Send data on a stream or datagram socket, optionally specifying `dest`,
    /// returning `(bytes_sent, optional_peer_sock_id_to_wake)`.
    pub fn sendto_with_wake(
        &mut self,
        sock_id: VirtSockId,
        data: &[u8],
        dest: Option<SocketAddr>,
    ) -> Result<(usize, Option<VirtSockId>), i32> {
        self.sendto_with_wake_flags(sock_id, data, dest, false)
    }

    /// Send data with optional `MSG_MORE` corking (`send02`).
    pub fn sendto_with_wake_flags(
        &mut self,
        sock_id: VirtSockId,
        data: &[u8],
        dest: Option<SocketAddr>,
        msg_more: bool,
    ) -> Result<(usize, Option<VirtSockId>), i32> {
        if msg_more {
            let sock = self.sockets.get_mut(&sock_id).ok_or(EBADF)?;
            if sock.write_shutdown {
                return Err(EPIPE);
            }
            match sock.sock_type {
                SockType::Stream => {
                    if !matches!(
                        sock.state,
                        SocketState::ConnectedVirtual { .. } | SocketState::ConnectedHost { .. }
                    ) {
                        return Err(ENOTCONN);
                    }
                    if sock.cork_buf.len().saturating_add(data.len()) > MAX_CORK_BYTES {
                        return Err(EMSGSIZE);
                    }
                    sock.cork_buf.extend_from_slice(data);
                    return Ok((data.len(), None));
                }
                SockType::Dgram => {
                    let connected_peer = match &sock.state {
                        SocketState::Dgram { peer_addr, .. } => *peer_addr,
                        _ => return Err(EINVAL),
                    };
                    let target = dest.or(connected_peer).ok_or(EDESTADDRREQ)?;
                    if !sock.domain.matches_ip(target.ip()) {
                        return Err(EAFNOSUPPORT);
                    }
                    if sock.cork_buf.len().saturating_add(data.len()) > MAX_CORK_BYTES {
                        return Err(EMSGSIZE);
                    }
                    sock.cork_buf.extend_from_slice(data);
                    sock.cork_dest = Some(target);
                    return Ok((data.len(), None));
                }
            }
        }
        let (pending, cork_dest) = {
            let sock = self.sockets.get_mut(&sock_id).ok_or(EBADF)?;
            (std::mem::take(&mut sock.cork_buf), sock.cork_dest.take())
        };
        let mut wake_target = None;
        if pending.is_empty() {
            let n = self.sendto_inner(sock_id, data, dest, &mut wake_target)?;
            Ok((n, wake_target))
        } else {
            let mut combined = pending;
            combined.extend_from_slice(data);
            let eff_dest = dest.or(cork_dest);
            let _ = self.sendto_inner(sock_id, &combined, eff_dest, &mut wake_target)?;
            Ok((data.len(), wake_target))
        }
    }

    /// Return the local bound address if `sock_id` is currently in the listening state.
    pub fn listening_local_addr(&self, sock_id: VirtSockId) -> Option<SocketAddr> {
        let sock = self.sockets.get(&sock_id)?;
        if matches!(sock.state, SocketState::Listening { .. }) {
            sock.local_addr
        } else {
            None
        }
    }

    /// Send data on a stream or datagram socket, optionally specifying `dest`.
    pub fn sendto(
        &mut self,
        sock_id: VirtSockId,
        data: &[u8],
        dest: Option<SocketAddr>,
    ) -> Result<usize, i32> {
        let mut wake_target = None;
        self.sendto_inner(sock_id, data, dest, &mut wake_target)
    }

    fn sendto_inner(
        &mut self,
        sock_id: VirtSockId,
        data: &[u8],
        dest: Option<SocketAddr>,
        wake_target: &mut Option<VirtSockId>,
    ) -> Result<usize, i32> {
        let (ns_id, domain, sock_type, write_shutdown, local_addr) = {
            let sock = self.sockets.get(&sock_id).ok_or(EBADF)?;
            (
                sock.ns_id,
                sock.domain,
                sock.sock_type,
                sock.write_shutdown,
                sock.local_addr,
            )
        };
        if write_shutdown {
            return Err(EPIPE);
        }

        match sock_type {
            SockType::Stream => {
                let state = self.sockets[&sock_id].state.clone();
                match state {
                    SocketState::ConnectedVirtual {
                        stream_id,
                        side,
                        peer_sock_id,
                        peer_addr,
                        route,
                    } => {
                        // Re-evaluate virtual firewall policies on every send so monotonic
                        // `FirewallPolicy::tighten()` takes effect immediately on active
                        // bidirectional TCP streams.
                        let src_addr = local_addr.unwrap_or_else(|| {
                            SocketAddr::new(domain.unspecified_ip(), 0)
                        });
                        let flow_meta = PacketMeta {
                            direction: Direction::Egress,
                            protocol: Protocol::Tcp,
                            src_ip: src_addr.ip(),
                            dst_ip: peer_addr.ip(),
                            src_port: Some(src_addr.port()),
                            dst_port: Some(peer_addr.port()),
                            is_virtual_destination: true,
                        };
                        self.switch
                            .evaluate_virtual_flow(ns_id, &route, flow_meta, 40 + data.len())?;

                        let stream = self.streams.get_mut(&stream_id).ok_or(ECONNRESET)?;
                        let peer_closed = match side {
                            StreamSide::A => stream.b_closed,
                            StreamSide::B => stream.a_closed,
                        };
                        if peer_closed {
                            return Err(EPIPE);
                        }
                        let (queue, seq) = match side {
                            StreamSide::A => (&mut stream.a_to_b, &mut stream.a_to_b_seq),
                            StreamSide::B => (&mut stream.b_to_a, &mut stream.b_to_a_seq),
                        };
                        let avail = MAX_STREAM_BUF_BYTES.saturating_sub(queue.len());
                        if !data.is_empty() && avail == 0 {
                            return Err(EAGAIN);
                        }
                        let take = data.len().min(avail);
                        queue.extend(data[..take].iter().copied());
                        *seq = seq.wrapping_add(1);
                        *wake_target = Some(peer_sock_id);
                        Ok(take)
                    }
                    SocketState::ConnectedHost { handle, peer_addr } => {
                        // Re-check firewall policy in case `tighten()` revoked host egress.
                        let src_addr = local_addr.unwrap_or_else(|| {
                            SocketAddr::new(domain.unspecified_ip(), 0)
                        });
                        let meta = PacketMeta {
                            direction: Direction::Egress,
                            protocol: Protocol::Tcp,
                            src_ip: src_addr.ip(),
                            dst_ip: peer_addr.ip(),
                            src_port: Some(src_addr.port()),
                            dst_port: Some(peer_addr.port()),
                            is_virtual_destination: false,
                        };
                        self.switch.evaluate_external_egress(ns_id, &meta)?;
                        let n = self.gateway.send_stream(handle, data)?;
                        self.switch.record_host_tx(ns_id, peer_addr.ip(), 40 + n);
                        Ok(n)
                    }
                    _ => Err(EPIPE),
                }
            }
            SockType::Dgram => {
                let connected_peer = match &self.sockets[&sock_id].state {
                    SocketState::Dgram { peer_addr, .. } => *peer_addr,
                    _ => return Err(EINVAL),
                };
                let target_addr = dest.or(connected_peer).ok_or(EDESTADDRREQ)?;
                if !domain.matches_ip(target_addr.ip()) {
                    return Err(EAFNOSUPPORT);
                }
                let max_udp = match domain {
                    SockDomain::Inet => 65_507,
                    SockDomain::Inet6 => 65_527,
                };
                if data.len() > max_udp {
                    return Err(EMSGSIZE);
                }

                let src_addr = match local_addr {
                    Some(addr) => addr,
                    None => {
                        let bound =
                            self.autobind_for_dst(ns_id, domain, SockType::Dgram, target_addr.ip())?;
                        if let Some(s) = self.sockets.get_mut(&sock_id) {
                            s.local_addr = Some(bound);
                        }
                        self.track_active_port(ns_id, SockType::Dgram, bound.port());
                        bound
                    }
                };

                // 1. Virtual switch destination (zero host OS calls).
                if let Some(route) = self.switch.resolve_virtual_target(ns_id, target_addr.ip()) {
                    let flow_meta = PacketMeta {
                        direction: Direction::Egress,
                        protocol: Protocol::Udp,
                        src_ip: src_addr.ip(),
                        dst_ip: target_addr.ip(),
                        src_port: Some(src_addr.port()),
                        dst_port: Some(target_addr.port()),
                        is_virtual_destination: true,
                    };
                    self.switch.evaluate_virtual_flow(
                        ns_id,
                        &route,
                        flow_meta,
                        28 + data.len(),
                    )?;

                    if let Some(dst_sock_id) = self.find_dgram_target(route.dst_ns, target_addr) {
                        if let Some(dst_sock) = self.sockets.get_mut(&dst_sock_id) {
                            if !dst_sock.read_shutdown {
                                dst_sock.activity_seq = dst_sock.activity_seq.wrapping_add(1);
                                if let SocketState::Dgram { inbox, .. } = &mut dst_sock.state {
                                    let queued_bytes: usize =
                                        inbox.iter().map(|d| d.payload.len()).sum();
                                    if inbox.len() < MAX_DGRAM_INBOX_COUNT
                                        && queued_bytes.saturating_add(data.len())
                                            <= MAX_DGRAM_INBOX_BYTES
                                    {
                                        inbox.push_back(VirtDatagram {
                                            src: src_addr,
                                            dst: target_addr,
                                            payload: data.to_vec(),
                                        });
                                    }
                                }
                                *wake_target = Some(dst_sock_id);
                            }
                        }
                    }
                    return Ok(data.len());
                }

                if target_addr.ip().is_loopback() || is_loopback_or_unspecified_ip(target_addr.ip())
                {
                    return Err(ENETDOWN);
                }

                // 2. External destination: consult FirewallPolicy on every datagram.
                let meta = PacketMeta {
                    direction: Direction::Egress,
                    protocol: Protocol::Udp,
                    src_ip: src_addr.ip(),
                    dst_ip: target_addr.ip(),
                    src_port: Some(src_addr.port()),
                    dst_port: Some(target_addr.port()),
                    is_virtual_destination: false,
                };
                let decision = self.switch.evaluate_external_egress(ns_id, &meta)?;
                let HostForwardDecision::Forward {
                    device_or_socket,
                    nat,
                } = decision
                else {
                    return Err(EPERM);
                };
                let ctx = HostForwardContext {
                    ns_id,
                    device_or_socket,
                    nat,
                };

                let existing_handle = match &self.sockets[&sock_id].state {
                    SocketState::Dgram { host_handle, .. } => *host_handle,
                    _ => None,
                };
                let handle = match existing_handle {
                    Some(h) => h,
                    None => {
                        let (h, _) = self.gateway.open_dgram(&ctx, None)?;
                        if let Some(s) = self.sockets.get_mut(&sock_id) {
                            if let SocketState::Dgram { host_handle, .. } = &mut s.state {
                                *host_handle = Some(h);
                            }
                        }
                        h
                    }
                };
                let n = self.gateway.send_dgram(handle, &ctx, data, target_addr)?;
                self.switch.record_host_tx(ns_id, target_addr.ip(), 28 + n);
                Ok(n)
            }
        }
    }

    /// Receive up to `max_len` bytes from a connected socket.
    pub fn recv(&mut self, sock_id: VirtSockId, max_len: usize) -> Result<Vec<u8>, i32> {
        let (buf, _) = self.recvfrom(sock_id, max_len)?;
        Ok(buf)
    }

    /// Receive up to `max_len` bytes and optional peer address from a socket.
    pub fn recvfrom(
        &mut self,
        sock_id: VirtSockId,
        max_len: usize,
    ) -> Result<(Vec<u8>, Option<SocketAddr>), i32> {
        self.recvfrom_ex(sock_id, max_len, false)
    }

    /// Receive up to `max_len` bytes and optional peer address from a socket,
    /// supporting `MSG_PEEK` when `peek` is true.
    pub fn recvfrom_ex(
        &mut self,
        sock_id: VirtSockId,
        max_len: usize,
        peek: bool,
    ) -> Result<(Vec<u8>, Option<SocketAddr>), i32> {
        let (read_shutdown, state_kind) = {
            let sock = self.sockets.get(&sock_id).ok_or(EBADF)?;
            (sock.read_shutdown, sock.state.clone())
        };
        if read_shutdown {
            return Ok((Vec::new(), None));
        }

        match state_kind {
            SocketState::ConnectedVirtual {
                stream_id,
                side,
                peer_addr,
                ..
            } => {
                let stream = self.streams.get_mut(&stream_id).ok_or(ECONNRESET)?;
                let (queue, peer_eof) = match side {
                    StreamSide::A => (&mut stream.b_to_a, stream.b_write_closed || stream.b_closed),
                    StreamSide::B => (&mut stream.a_to_b, stream.a_write_closed || stream.a_closed),
                };
                if queue.is_empty() {
                    if peer_eof {
                        return Ok((Vec::new(), Some(peer_addr)));
                    }
                    return Err(EAGAIN);
                }
                let take = max_len.min(queue.len());
                let out: Vec<u8> = if peek {
                    queue.iter().take(take).copied().collect()
                } else {
                    queue.drain(..take).collect()
                };
                Ok((out, Some(peer_addr)))
            }
            SocketState::ConnectedHost { handle, peer_addr } => {
                let data = self.gateway.recv_stream_ex(handle, max_len, peek)?;
                Ok((data, Some(peer_addr)))
            }
            SocketState::Dgram { host_handle, .. } => {
                if let Some(sock) = self.sockets.get_mut(&sock_id) {
                    if let SocketState::Dgram { inbox, .. } = &mut sock.state {
                        if peek {
                            if let Some(dgram) = inbox.front() {
                                let take = max_len.min(dgram.payload.len());
                                return Ok((dgram.payload[..take].to_vec(), Some(dgram.src)));
                            }
                        } else if let Some(mut dgram) = inbox.pop_front() {
                            dgram.payload.truncate(max_len);
                            return Ok((dgram.payload, Some(dgram.src)));
                        }
                    }
                }
                if let Some(handle) = host_handle {
                    let (data, src) = self.gateway.recv_dgram(handle, max_len)?;
                    return Ok((data, Some(src)));
                }
                Err(EAGAIN)
            }
            _ => Err(ENOTCONN),
        }
    }

    /// Return queued readable bytes on a virtual socket (for `ioctl(FIONREAD)`).
    pub fn readable_bytes(&self, sock_id: VirtSockId) -> Result<usize, i32> {
        let sock = self.sockets.get(&sock_id).ok_or(EBADF)?;
        match &sock.state {
            SocketState::ConnectedVirtual {
                stream_id, side, ..
            } => Ok(self
                .streams
                .get(stream_id)
                .map_or(0, |st| match side {
                    StreamSide::A => st.b_to_a.len(),
                    StreamSide::B => st.a_to_b.len(),
                })),
            SocketState::Dgram { inbox, .. } => {
                Ok(inbox.front().map_or(0, |d| d.payload.len()))
            }
            _ => Ok(0),
        }
    }

    /// True if `sock_id` is currently in `LISTEN` state (for `getsockopt(SO_ACCEPTCONN)`).
    pub fn is_listening(&self, sock_id: VirtSockId) -> bool {
        self.sockets
            .get(&sock_id)
            .is_some_and(|s| matches!(s.state, SocketState::Listening { .. }))
    }

    /// True if `sock_id` is currently connected through a host gateway (`ConnectedHost`).
    pub fn is_host_connected(&self, sock_id: VirtSockId) -> bool {
        self.sockets
            .get(&sock_id)
            .is_some_and(|s| matches!(s.state, SocketState::ConnectedHost { .. }))
    }

    /// If `sock_id` is backed by a host gateway socket exposing a raw Unix FD, returns
    /// `(raw_fd, has_buffered_rx, read_shutdown, write_shutdown)` so `poll`/`epoll` can
    /// probe real kernel socket readiness (`POLLIN`/`POLLOUT`/`POLLRDHUP`/`POLLHUP`/`POLLERR`).
    pub fn host_socket_poll_info(&self, sock_id: VirtSockId) -> Option<(i32, bool, bool, bool)> {
        let sock = self.sockets.get(&sock_id)?;
        let SocketState::ConnectedHost { handle, .. } = &sock.state else {
            return None;
        };
        let raw_fd = self.gateway.host_raw_fd(*handle)?;
        Some((
            raw_fd,
            self.gateway.has_buffered_rx(*handle),
            sock.read_shutdown,
            sock.write_shutdown,
        ))
    }

    /// Check non-blocking Linux `poll(2)` readiness bitmask (`POLLIN`/`POLLOUT`/`POLLHUP`/`POLLRDHUP`)
    /// for a virtual socket without consuming any queued data.
    pub fn poll_readiness(&self, sock_id: VirtSockId) -> Result<u32, i32> {
        self.poll_readiness_with_seq(sock_id).map(|(m, _)| m)
    }

    /// Check non-blocking Linux `poll(2)` readiness bitmask together with a monotonic
    /// edge-trigger activity sequence number (for `EPOLLET`).
    pub fn poll_readiness_with_seq(&self, sock_id: VirtSockId) -> Result<(u32, u64), i32> {
        const POLLIN: u32 = 0x0001;
        const POLLOUT: u32 = 0x0004;
        const POLLHUP: u32 = 0x0010;
        const POLLRDHUP: u32 = 0x2000;

        let sock = self.sockets.get(&sock_id).ok_or(EBADF)?;
        let mut mask = 0u32;
        let mut seq = sock.activity_seq;
        match &sock.state {
            SocketState::Listening { pending, .. } => {
                if !pending.is_empty() {
                    mask |= POLLIN;
                }
            }
            SocketState::ConnectedVirtual {
                stream_id, side, ..
            } => {
                if let Some(stream) = self.streams.get(stream_id) {
                    let (queue, peer_eof, peer_closed, rx_seq) = match side {
                        StreamSide::A => (
                            &stream.b_to_a,
                            stream.b_write_closed || stream.b_closed,
                            stream.b_closed,
                            stream.b_to_a_seq,
                        ),
                        StreamSide::B => (
                            &stream.a_to_b,
                            stream.a_write_closed || stream.a_closed,
                            stream.a_closed,
                            stream.a_to_b_seq,
                        ),
                    };
                    seq = rx_seq;
                    if !queue.is_empty() || peer_eof || sock.read_shutdown {
                        mask |= POLLIN;
                    }
                    if peer_eof {
                        mask |= POLLRDHUP;
                    }
                    if peer_closed {
                        mask |= POLLHUP;
                    }
                    if !sock.write_shutdown && !peer_closed {
                        mask |= POLLOUT;
                    }
                } else {
                    mask |= POLLHUP | POLLRDHUP | POLLIN;
                }
            }
            SocketState::Dgram { inbox, .. } => {
                if !inbox.is_empty() || sock.read_shutdown {
                    mask |= POLLIN;
                }
                if !sock.write_shutdown {
                    mask |= POLLOUT;
                }
            }
            SocketState::ConnectedHost { .. } => {
                mask |= POLLIN | POLLOUT;
            }
            SocketState::Unbound | SocketState::Bound => {
                if !sock.write_shutdown {
                    mask |= POLLOUT;
                }
            }
        }
        Ok((mask, seq))
    }

    /// Return the domain and socket type (`SO_DOMAIN` / `SO_TYPE`).
    pub fn socket_info(&self, sock_id: VirtSockId) -> Option<(SockDomain, SockType)> {
        let sock = self.sockets.get(&sock_id)?;
        Some((sock.domain, sock.sock_type))
    }

    /// Return the local socket address (`getsockname(2)`).
    pub fn getsockname(&self, sock_id: VirtSockId) -> Result<SocketAddr, i32> {
        let sock = self.sockets.get(&sock_id).ok_or(EBADF)?;
        Ok(sock
            .local_addr
            .unwrap_or_else(|| SocketAddr::new(sock.domain.unspecified_ip(), 0)))
    }

    /// Return the connected remote peer address (`getpeername(2)`).
    pub fn getpeername(&self, sock_id: VirtSockId) -> Result<SocketAddr, i32> {
        let sock = self.sockets.get(&sock_id).ok_or(EBADF)?;
        match &sock.state {
            SocketState::ConnectedVirtual { peer_addr, .. }
            | SocketState::ConnectedHost { peer_addr, .. } => Ok(*peer_addr),
            SocketState::Dgram {
                peer_addr: Some(addr),
                ..
            } => Ok(*addr),
            _ => Err(ENOTCONN),
        }
    }

    /// Shut down part or all of a socket (`shutdown(2)`).
    pub fn shutdown(&mut self, sock_id: VirtSockId, how: ShutdownHow) -> Result<(), i32> {
        if matches!(how, ShutdownHow::Write | ShutdownHow::Both) {
            let (pending, cork_dest) = {
                let sock = self.sockets.get_mut(&sock_id).ok_or(EBADF)?;
                (std::mem::take(&mut sock.cork_buf), sock.cork_dest.take())
            };
            if !pending.is_empty() {
                let mut wake = None;
                let _ = self.sendto_inner(sock_id, &pending, cork_dest, &mut wake);
            }
        }
        let sock = self.sockets.get_mut(&sock_id).ok_or(EBADF)?;
        if matches!(how, ShutdownHow::Read | ShutdownHow::Both) {
            sock.read_shutdown = true;
        }
        if matches!(how, ShutdownHow::Write | ShutdownHow::Both) {
            sock.write_shutdown = true;
        }
        match &sock.state {
            SocketState::ConnectedVirtual {
                stream_id, side, ..
            } => {
                if let Some(stream) = self.streams.get_mut(stream_id) {
                    if matches!(how, ShutdownHow::Write | ShutdownHow::Both) {
                        match side {
                            StreamSide::A => {
                                stream.a_write_closed = true;
                                stream.a_to_b_seq = stream.a_to_b_seq.wrapping_add(1);
                            }
                            StreamSide::B => {
                                stream.b_write_closed = true;
                                stream.b_to_a_seq = stream.b_to_a_seq.wrapping_add(1);
                            }
                        }
                    }
                }
                Ok(())
            }
            SocketState::ConnectedHost { handle, .. } => self.gateway.shutdown(*handle, how),
            SocketState::Dgram {
                host_handle: Some(handle),
                ..
            } => {
                let _ = self.gateway.shutdown(*handle, how);
                Ok(())
            }
            SocketState::Dgram { .. } => Ok(()),
            _ => Err(ENOTCONN),
        }
    }

    /// Convert an IPv6 socket to IPv4 (`setsockopt(IPPROTO_IPV6, IPV6_ADDRFORM, AF_INET)`).
    pub fn set_domain_inet(&mut self, sock_id: VirtSockId) -> Result<(), i32> {
        let sock = self.sockets.get_mut(&sock_id).ok_or(EBADF)?;
        sock.domain = SockDomain::Inet;
        if let Some(SocketAddr::V6(v6)) = sock.local_addr {
            let ip4 = v6
                .ip()
                .to_ipv4_mapped()
                .unwrap_or(Ipv4Addr::UNSPECIFIED);
            sock.local_addr = Some(SocketAddr::V4(SocketAddrV4::new(ip4, v6.port())));
        }
        Ok(())
    }

    /// Dissolve peer association for `connect(fd, { sa_family: AF_UNSPEC })`.
    pub fn disconnect(&mut self, sock_id: VirtSockId) -> Result<(), i32> {
        let (ns_id, sock_type, old_port) = {
            let sock = self.sockets.get_mut(&sock_id).ok_or(EBADF)?;
            let old_port = sock.local_addr.map(|a| a.port());
            match &mut sock.state {
                SocketState::Dgram { peer_addr, .. } => {
                    *peer_addr = None;
                    return Ok(());
                }
                SocketState::ConnectedVirtual { .. } | SocketState::ConnectedHost { .. } => {
                    sock.local_addr = None;
                    sock.state = SocketState::Unbound;
                }
                SocketState::Bound => {
                    sock.local_addr = None;
                    sock.state = SocketState::Unbound;
                }
                _ => return Ok(()),
            }
            (sock.ns_id, sock.sock_type, old_port)
        };
        if let Some(port) = old_port {
            let still_used = self.sockets.values().any(|s| {
                s.ns_id == ns_id
                    && s.sock_type == sock_type
                    && s.local_addr.is_some_and(|a| a.port() == port)
            });
            if !still_used {
                self.untrack_active_port(ns_id, sock_type, port);
            }
        }
        Ok(())
    }

    /// Close a virtual socket and return the peer virtual socket ID to wake, if any.
    pub fn close_with_wake(&mut self, sock_id: VirtSockId) -> Result<Option<VirtSockId>, i32> {
        let mut wake_target = None;
        self.close_inner(sock_id, &mut wake_target)?;
        Ok(wake_target)
    }

    /// Close a virtual socket and release any associated stream or host gateway handle.
    pub fn close(&mut self, sock_id: VirtSockId) -> Result<(), i32> {
        let mut wake_target = None;
        self.close_inner(sock_id, &mut wake_target)
    }

    fn close_inner(
        &mut self,
        sock_id: VirtSockId,
        wake_target: &mut Option<VirtSockId>,
    ) -> Result<(), i32> {
        if let Some(s) = self.sockets.get_mut(&sock_id) {
            let pending = std::mem::take(&mut s.cork_buf);
            let cork_dest = s.cork_dest.take();
            if !pending.is_empty() {
                let _ = self.sendto_inner(sock_id, &pending, cork_dest, wake_target);
            }
        }
        let sock = self.sockets.remove(&sock_id).ok_or(EBADF)?;
        if let Some(local) = sock.local_addr {
            self.untrack_active_port(sock.ns_id, sock.sock_type, local.port());
        }
        // Only client-initiated ephemeral ports (`StreamSide::A` or `ConnectedHost`) enter
        // TIME_WAIT; accepted server-side sockets (`StreamSide::B`) share the listener port.
        let owns_ephemeral_client_port = matches!(
            sock.state,
            SocketState::ConnectedVirtual {
                side: StreamSide::A,
                ..
            } | SocketState::ConnectedHost { .. }
        );
        if owns_ephemeral_client_port && !self.time_wait_ttl.is_zero() {
            if let Some(local) = sock.local_addr {
                if local.port() >= 32768 && local.port() < 61000 {
                    self.prune_expired_time_wait();
                    if self.time_wait.len() >= 4096 {
                        if let Some((old_ns, old_type, old_addr, _)) = self.time_wait.pop_front() {
                            self.untrack_tw_port(old_ns, old_type, old_addr.port());
                        }
                        self.time_wait_recycled = self.time_wait_recycled.saturating_add(1);
                    }
                    self.time_wait.push_back((
                        sock.ns_id,
                        sock.sock_type,
                        local,
                        Instant::now() + self.time_wait_ttl,
                    ));
                    self.track_tw_port(sock.ns_id, sock.sock_type, local.port());
                }
            }
        }
        match sock.state {
            SocketState::ConnectedVirtual {
                stream_id,
                side,
                peer_sock_id,
                ..
            } => {
                *wake_target = Some(peer_sock_id);
                let remove_stream = if let Some(stream) = self.streams.get_mut(&stream_id) {
                    match side {
                        StreamSide::A => {
                            stream.a_write_closed = true;
                            stream.a_closed = true;
                            stream.a_to_b_seq = stream.a_to_b_seq.wrapping_add(1);
                        }
                        StreamSide::B => {
                            stream.b_write_closed = true;
                            stream.b_closed = true;
                            stream.b_to_a_seq = stream.b_to_a_seq.wrapping_add(1);
                        }
                    }
                    stream.a_closed && stream.b_closed
                } else {
                    false
                };
                if remove_stream {
                    self.streams.remove(&stream_id);
                }
            }
            SocketState::ConnectedHost { handle, .. } => {
                let _ = self.gateway.close(handle);
            }
            SocketState::Dgram {
                host_handle: Some(handle),
                ..
            } => {
                let _ = self.gateway.close(handle);
            }
            SocketState::Listening { pending, .. } => {
                for child_id in pending {
                    let _ = self.close(child_id);
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Read a synthesized `/proc/net/*` or `/sys/class/net/*` file for `ns_id`,
    /// populating `/proc/net/tcp` and `/proc/net/udp` from live virtual sockets.
    pub fn read_proc_or_sys(&self, ns_id: NetNsId, path: &str) -> Result<String, i32> {
        let ns = self.switch.namespace(ns_id).ok_or(ENOENT)?;
        let (tcp, udp) = self.collect_proc_sockets(ns_id);
        ns.read_proc_or_sys(path, &tcp, &udp)
    }

    fn collect_proc_sockets(
        &self,
        ns_id: NetNsId,
    ) -> (Vec<ProcSocketEntry>, Vec<ProcSocketEntry>) {
        let mut tcp = Vec::new();
        let mut udp = Vec::new();
        for sock in self.sockets.values() {
            if sock.ns_id != ns_id {
                continue;
            }
            let unspec = SocketAddr::new(sock.domain.unspecified_ip(), 0);
            let local = sock.local_addr.unwrap_or(unspec);
            let (remote, state, tx_q, rx_q) = match &sock.state {
                SocketState::Listening { .. } => (unspec, ProcSocketState::Listen, 0, 0),
                SocketState::ConnectedVirtual {
                    stream_id,
                    side,
                    peer_addr,
                    ..
                } => {
                    let (tx, rx) = self
                        .streams
                        .get(stream_id)
                        .map_or((0, 0), |st| match side {
                            StreamSide::A => (st.a_to_b.len() as u32, st.b_to_a.len() as u32),
                            StreamSide::B => (st.b_to_a.len() as u32, st.a_to_b.len() as u32),
                        });
                    (*peer_addr, ProcSocketState::Established, tx, rx)
                }
                SocketState::ConnectedHost { peer_addr, .. } => {
                    (*peer_addr, ProcSocketState::Established, 0, 0)
                }
                SocketState::Dgram {
                    peer_addr, inbox, ..
                } => {
                    let rx_bytes: usize = inbox.iter().map(|d| d.payload.len()).sum();
                    (
                        peer_addr.unwrap_or(unspec),
                        if peer_addr.is_some() {
                            ProcSocketState::Established
                        } else {
                            ProcSocketState::Close
                        },
                        0,
                        rx_bytes as u32,
                    )
                }
                _ => (unspec, ProcSocketState::Close, 0, 0),
            };
            let entry = ProcSocketEntry {
                local,
                remote,
                state,
                tx_queue: tx_q,
                rx_queue: rx_q,
                uid: 0,
                inode: 10000 + sock.id,
            };
            match sock.sock_type {
                SockType::Stream => tcp.push(entry),
                SockType::Dgram => udp.push(entry),
            }
        }
        (tcp, udp)
    }

    fn port_in_use(&self, ns_id: NetNsId, sock_type: SockType, addr: SocketAddr) -> bool {
        self.sockets.values().any(|s| {
            if s.ns_id != ns_id || s.sock_type != sock_type || !s.domain.matches_ip(addr.ip()) {
                return false;
            }
            let Some(local) = s.local_addr else {
                return false;
            };
            if local.port() != addr.port() {
                return false;
            }
            local.ip() == addr.ip() || local.ip().is_unspecified() || addr.ip().is_unspecified()
        })
    }

    fn prune_expired_time_wait(&mut self) {
        let now = Instant::now();
        while let Some(&(_, _, _, exp)) = self.time_wait.front() {
            if exp <= now {
                if let Some((old_ns, old_type, old_addr, _)) = self.time_wait.pop_front() {
                    self.untrack_tw_port(old_ns, old_type, old_addr.port());
                }
                self.time_wait_recycled = self.time_wait_recycled.saturating_add(1);
            } else {
                break;
            }
        }
    }

    fn alloc_ephemeral_port(
        &mut self,
        ns_id: NetNsId,
        sock_type: SockType,
        ip: IpAddr,
    ) -> Result<u16, i32> {
        self.prune_expired_time_wait();
        const RANGE: u16 = 61000 - 32768;
        // Pass 1: O(1) hash probe for a port neither active nor in TIME_WAIT.
        for _ in 0..RANGE {
            let port = self.next_ephemeral_port;
            self.next_ephemeral_port = if self.next_ephemeral_port >= 60999 {
                32768
            } else {
                self.next_ephemeral_port + 1
            };
            let key = (ns_id, sock_type, port);
            if !self.active_ports.contains_key(&key) && !self.time_wait_ports.contains_key(&key) {
                return Ok(port);
            }
        }
        // Pass 2: recycle the oldest TIME_WAIT port if ephemeral space is saturated.
        if let Some(pos) = self.time_wait.iter().position(|&(tw_ns, tw_type, tw_addr, _)| {
            tw_ns == ns_id
                && tw_type == sock_type
                && !self.port_in_use(ns_id, sock_type, SocketAddr::new(ip, tw_addr.port()))
        }) {
            let (tw_ns, tw_type, tw_addr, _) = self.time_wait.remove(pos).unwrap();
            self.untrack_tw_port(tw_ns, tw_type, tw_addr.port());
            self.time_wait_recycled = self.time_wait_recycled.saturating_add(1);
            return Ok(tw_addr.port());
        }
        Err(EADDRINUSE)
    }

    fn autobind_for_dst(
        &mut self,
        ns_id: NetNsId,
        domain: SockDomain,
        sock_type: SockType,
        dst_ip: IpAddr,
    ) -> Result<SocketAddr, i32> {
        let src_ip = self
            .switch
            .namespace(ns_id)
            .ok_or(ENOENT)?
            .select_source_ip(dst_ip)
            .unwrap_or_else(|| domain.unspecified_ip());
        let port = self.alloc_ephemeral_port(ns_id, sock_type, src_ip)?;
        Ok(SocketAddr::new(src_ip, port))
    }

    fn find_listener(&self, dst_ns: NetNsId, remote: SocketAddr) -> Option<VirtSockId> {
        // Exact IP match takes precedence over wildcard (0.0.0.0 / ::) bind.
        let mut wildcard = None;
        for sock in self.sockets.values() {
            if sock.ns_id != dst_ns || sock.sock_type != SockType::Stream {
                continue;
            }
            if !matches!(sock.state, SocketState::Listening { .. }) {
                continue;
            }
            let Some(local) = sock.local_addr else {
                continue;
            };
            if local.port() != remote.port() {
                continue;
            }
            if local.ip() == remote.ip() {
                return Some(sock.id);
            }
            if local.ip().is_unspecified() && sock.domain.matches_ip(remote.ip()) {
                wildcard = Some(sock.id);
            }
        }
        wildcard
    }

    fn find_dgram_target(&self, dst_ns: NetNsId, dst: SocketAddr) -> Option<VirtSockId> {
        let mut wildcard = None;
        for sock in self.sockets.values() {
            if sock.ns_id != dst_ns || sock.sock_type != SockType::Dgram {
                continue;
            }
            let Some(local) = sock.local_addr else {
                continue;
            };
            if local.port() != dst.port() {
                continue;
            }
            if local.ip() == dst.ip() {
                return Some(sock.id);
            }
            if local.ip().is_unspecified() && sock.domain.matches_ip(dst.ip()) {
                wildcard = Some(sock.id);
            }
        }
        wildcard
    }
}

/// Ensure `ESHUTDOWN` is exported/checked if needed by callers.
#[allow(dead_code)]
const _SHUTDOWN_ERRNO_CHECK: i32 = ESHUTDOWN;
