//! Pure-safe (`#![forbid(unsafe_code)]`) kernel adapter wiring `hypercage-uring`
//! into `hypercage-kernel` (`JailedFs`, `FuseTransport`, `VirtNetContext`, and
//! `SharedGuestMemory`).

use std::io::{Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::unix::fs::FileExt;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, Weak};

use hypercage_abi::errno::{EAFNOSUPPORT, EBADF, EFAULT, EINVAL, ENOSYS, EPERM, ESPIPE};
use hypercage_abi::memory::{MemoryError, SharedGuestMemory};
use hypercage_abi::syscall::{
    AF_INET, AF_INET6, AT_EMPTY_PATH, AT_SYMLINK_NOFOLLOW, MSG_DONTWAIT, SOCK_CLOEXEC,
    SOCK_NONBLOCK,
};
use hypercage_fuse::FuseBufPool;
use hypercage_net::{SockDomain, SockType};
use hypercage_uring::{
    IoUringCqe, IoUringSqe, PollSource, RegisteredBufferDesc, RingMemory, UringBackend, POLLIN,
    POLLOUT,
};

use crate::fuse_dev::exec_fuse_uring_cmd;
use crate::vfs::{JailedFsCore, UringFdHandle};
use crate::virtfs::ProcSnapshot;

/// Adapts `hypercage_abi::SharedGuestMemory` (backed by KVM guest RAM) to
/// `hypercage_uring::RingMemory` in 100% safe Rust.
pub struct SharedGuestRingMemory {
    shared: Arc<dyn SharedGuestMemory>,
}

impl SharedGuestRingMemory {
    pub fn new(shared: Arc<dyn SharedGuestMemory>) -> Self {
        Self { shared }
    }
}

fn map_mem_err(err: MemoryError) -> i32 {
    match err {
        MemoryError::Unaligned { .. } => EINVAL,
        _ => EFAULT,
    }
}

impl RingMemory for SharedGuestRingMemory {
    fn read_bytes(&self, addr: u64, buf: &mut [u8]) -> Result<(), i32> {
        self.shared.read_bytes(addr, buf).map_err(map_mem_err)
    }

    fn write_bytes(&self, addr: u64, data: &[u8]) -> Result<(), i32> {
        self.shared.write_bytes(addr, data).map_err(map_mem_err)
    }

    fn atomic_load_u32(&self, addr: u64, order: Ordering) -> Result<u32, i32> {
        self.shared.atomic_load_u32(addr, order).map_err(map_mem_err)
    }

    fn atomic_store_u32(&self, addr: u64, val: u32, order: Ordering) -> Result<(), i32> {
        self.shared
            .atomic_store_u32(addr, val, order)
            .map_err(map_mem_err)
    }

    fn atomic_fetch_or_u32(&self, addr: u64, val: u32, order: Ordering) -> Result<u32, i32> {
        self.shared
            .atomic_fetch_or_u32(addr, val, order)
            .map_err(map_mem_err)
    }

    fn atomic_fetch_and_u32(&self, addr: u64, val: u32, order: Ordering) -> Result<u32, i32> {
        self.shared
            .atomic_fetch_and_u32(addr, val, order)
            .map_err(map_mem_err)
    }
}

/// Thread-safe `hypercage_uring::UringBackend` bridging `IoUringEngine` (`SQPOLL`,
/// `UringWorkerPool`, and `UringReactor`) to `JailedFs`, `FuseTransport`, and `VirtNetContext`.
///
/// Holds only a `Weak<Mutex<JailedFsCore>>` to prevent `Arc` reference cycles, and
/// releases the short `JailedFsCore` lock BEFORE performing any blocking file, FUSE,
/// or socket I/O so worker threads run truly concurrently.
pub struct KernelUringBackend {
    fs: Weak<Mutex<JailedFsCore>>,
    proc_snap: ProcSnapshot,
    umask: u32,
    cap_effective: u64,
    no_net: bool,
    fuse_buf_pool: Mutex<Option<Arc<FuseBufPool>>>,
}

impl KernelUringBackend {
    pub(crate) fn new(
        fs: Weak<Mutex<JailedFsCore>>,
        proc_snap: ProcSnapshot,
        umask: u32,
        cap_effective: u64,
        no_net: bool,
    ) -> Self {
        Self {
            fs,
            proc_snap,
            umask,
            cap_effective,
            no_net,
            fuse_buf_pool: Mutex::new(None),
        }
    }

    fn upgrade_fs(&self) -> Result<Arc<Mutex<JailedFsCore>>, i32> {
        self.fs.upgrade().ok_or(EBADF)
    }
}

impl UringBackend for KernelUringBackend {
    fn read(&self, fd: i32, offset: Option<u64>, buf: &mut [u8]) -> Result<usize, i32> {
        let fs_arc = self.upgrade_fs()?;
        let handle = {
            let guard = fs_arc.lock().unwrap();
            guard.extract_uring_fd_handle(fd)?
        };
        match handle {
            UringFdHandle::RegularFile { file, .. } => match offset {
                Some(off) => file
                    .read_at(buf, off)
                    .map_err(|e| hypercage_abi::errno::from_io_error(&e)),
                None => (&*file)
                    .read(buf)
                    .map_err(|e| hypercage_abi::errno::from_io_error(&e)),
            },
            UringFdHandle::FuseFile {
                vfs,
                handle,
                cur_offset,
                ..
            } => {
                let h_guard = handle.lock().unwrap();
                let h = h_guard.as_ref().ok_or(EBADF)?;
                let use_off = offset.unwrap_or(cur_offset);
                let req_len = buf.len().min(u32::MAX as usize) as u32;
                let data = vfs.read(h, use_off, req_len).map_err(|e| e.to_errno())?;
                let n = data.len().min(buf.len());
                buf[..n].copy_from_slice(&data[..n]);
                drop(h_guard);
                if offset.is_none() {
                    let mut guard = fs_arc.lock().unwrap();
                    guard.advance_fuse_file_offset(fd, n as u64);
                }
                Ok(n)
            }
            UringFdHandle::VirtSocket {
                net,
                sock_id,
                nonblocking,
            } => {
                let (data, _) = net.recvfrom_wait(sock_id, buf.len(), nonblocking)?;
                let n = data.len().min(buf.len());
                buf[..n].copy_from_slice(&data[..n]);
                Ok(n)
            }
            UringFdHandle::PipeRead {
                reader,
                nonblocking,
            } => {
                if offset.is_some() {
                    return Err(ESPIPE);
                }
                reader.read(buf, nonblocking)
            }
            UringFdHandle::PipeWrite { .. } => Err(EBADF),
            UringFdHandle::VirtualPollable | UringFdHandle::Other => {
                let mut guard = fs_arc.lock().unwrap();
                match offset {
                    Some(off) => {
                        let data = guard.read_file_at(fd, off, buf.len())?;
                        let n = data.len().min(buf.len());
                        buf[..n].copy_from_slice(&data[..n]);
                        Ok(n)
                    }
                    None => guard.read(fd, buf),
                }
            }
        }
    }

    fn write(&self, fd: i32, offset: Option<u64>, data: &[u8]) -> Result<usize, i32> {
        let fs_arc = self.upgrade_fs()?;
        let handle = {
            let guard = fs_arc.lock().unwrap();
            guard.extract_uring_fd_handle(fd)?
        };
        match handle {
            UringFdHandle::RegularFile { file, writable } => {
                if !writable {
                    return Err(EBADF);
                }
                match offset {
                    Some(off) => file
                        .write_at(data, off)
                        .map_err(|e| hypercage_abi::errno::from_io_error(&e)),
                    None => (&*file)
                        .write(data)
                        .map_err(|e| hypercage_abi::errno::from_io_error(&e)),
                }
            }
            UringFdHandle::FuseFile {
                vfs,
                handle,
                cur_offset,
                writable,
                append,
            } => {
                if !writable {
                    return Err(EBADF);
                }
                let h_guard = handle.lock().unwrap();
                let h = h_guard.as_ref().ok_or(EBADF)?;
                let use_off = match offset {
                    Some(o) => o,
                    None if append => vfs
                        .getattr(h.ino, Some(h.fh))
                        .map(|a| a.size)
                        .unwrap_or(cur_offset),
                    None => cur_offset,
                };
                let n = vfs.write(h, use_off, data).map_err(|e| e.to_errno())?;
                drop(h_guard);
                if offset.is_none() {
                    let mut guard = fs_arc.lock().unwrap();
                    guard.set_fuse_file_offset(fd, use_off.saturating_add(n as u64));
                }
                Ok(n)
            }
            UringFdHandle::VirtSocket { net, sock_id, .. } => {
                let n = net.router.lock().unwrap().send(sock_id, data)?;
                net.wake_all();
                Ok(n)
            }
            UringFdHandle::PipeWrite {
                writer,
                nonblocking,
            } => {
                if offset.is_some() {
                    return Err(ESPIPE);
                }
                writer.write(data, nonblocking)
            }
            UringFdHandle::PipeRead { .. } => Err(EBADF),
            UringFdHandle::VirtualPollable | UringFdHandle::Other => {
                let mut guard = fs_arc.lock().unwrap();
                match offset {
                    Some(off) => guard.write_file_at(fd, off, data),
                    None => guard.write(fd, data, self.cap_effective),
                }
            }
        }
    }

    fn fsync(&self, fd: i32, datasync: bool) -> Result<(), i32> {
        let fs_arc = self.upgrade_fs()?;
        let handle = {
            let guard = fs_arc.lock().unwrap();
            guard.extract_uring_fd_handle(fd)?
        };
        match handle {
            UringFdHandle::RegularFile { file, .. } => {
                let res = if datasync {
                    file.sync_data()
                } else {
                    file.sync_all()
                };
                res.map_err(|e| hypercage_abi::errno::from_io_error(&e))
            }
            UringFdHandle::FuseFile { vfs, handle, .. } => {
                let h_guard = handle.lock().unwrap();
                let h = h_guard.as_ref().ok_or(EBADF)?;
                vfs.fsync(h, datasync).map_err(|e| e.to_errno())
            }
            _ => {
                let mut guard = fs_arc.lock().unwrap();
                guard.fsync(fd, datasync)
            }
        }
    }

    fn openat(&self, dirfd: i32, path: &str, flags: i32, mode: u32) -> Result<i32, i32> {
        let fs_arc = self.upgrade_fs()?;
        let mut guard = fs_arc.lock().unwrap();
        guard.openat_with_mode(dirfd, path, flags, mode, self.umask, &self.proc_snap)
    }

    fn close(&self, fd: i32) -> Result<(), i32> {
        let fs_arc = self.upgrade_fs()?;
        let mut guard = fs_arc.lock().unwrap();
        guard.close(fd)
    }

    fn statx(&self, dirfd: i32, path: &str, flags: i32, _mask: u32) -> Result<[u8; 256], i32> {
        let fs_arc = self.upgrade_fs()?;
        let guard = fs_arc.lock().unwrap();
        let nofollow = (flags & AT_SYMLINK_NOFOLLOW) != 0;
        let st = if path.is_empty() && (flags & AT_EMPTY_PATH) != 0 {
            guard.fstat(dirfd)?
        } else {
            guard.stat_path_ex(dirfd, path, nofollow, &self.proc_snap)?
        };
        Ok(st.to_statx_bytes())
    }

    fn socket(&self, domain: i32, sock_type: i32, protocol: i32, flags: u32) -> Result<i32, i32> {
        let fs_arc = self.upgrade_fs()?;
        let net = {
            let guard = fs_arc.lock().unwrap();
            match guard.virt_net() {
                Some(n) => n.clone(),
                None => return Err(if self.no_net { EPERM } else { ENOSYS }),
            }
        };
        let sock_domain = SockDomain::from_linux(domain)?;
        let stype = SockType::from_linux(sock_type)?;
        let combined = sock_type | (flags as i32);
        let nonblocking = (combined & SOCK_NONBLOCK) != 0;
        let cloexec = (combined & SOCK_CLOEXEC) != 0;
        let sock_id = net
            .router
            .lock()
            .unwrap()
            .socket(net.ns_id, sock_domain, stype, protocol)?;
        let mut guard = fs_arc.lock().unwrap();
        match guard.alloc_virt_socket_fd(sock_id, nonblocking, cloexec) {
            Ok(fd) => Ok(fd),
            Err(e) => {
                let _ = net.router.lock().unwrap().close(sock_id);
                Err(e)
            }
        }
    }

    fn connect(&self, fd: i32, sockaddr: &[u8]) -> Result<(), i32> {
        let fs_arc = self.upgrade_fs()?;
        let (net, sock_id) = {
            let guard = fs_arc.lock().unwrap();
            let net = match guard.virt_net() {
                Some(n) => n.clone(),
                None => return Err(if self.no_net { EPERM } else { ENOSYS }),
            };
            let (sid, _) = guard.virt_socket_info(fd).ok_or(EBADF)?;
            (net, sid)
        };
        let remote = decode_sockaddr(sockaddr)?;
        net.router.lock().unwrap().connect(sock_id, remote)?;
        net.wake_all();
        Ok(())
    }

    fn accept(&self, fd: i32, flags: u32) -> Result<(i32, Vec<u8>), i32> {
        let fs_arc = self.upgrade_fs()?;
        let (net, sock_id, nonblocking) = {
            let guard = fs_arc.lock().unwrap();
            let net = match guard.virt_net() {
                Some(n) => n.clone(),
                None => return Err(if self.no_net { EPERM } else { ENOSYS }),
            };
            let (sid, nb) = guard.virt_socket_info(fd).ok_or(EBADF)?;
            (net, sid, nb)
        };
        let (child_id, peer_addr) = net.accept_wait(sock_id, nonblocking)?;
        let child_nb = ((flags as i32) & SOCK_NONBLOCK) != 0;
        let child_cloexec = ((flags as i32) & SOCK_CLOEXEC) != 0;
        let mut guard = fs_arc.lock().unwrap();
        match guard.alloc_virt_socket_fd(child_id, child_nb, child_cloexec) {
            Ok(new_fd) => Ok((new_fd, encode_sockaddr(peer_addr))),
            Err(e) => {
                let _ = net.router.lock().unwrap().close(child_id);
                Err(e)
            }
        }
    }

    fn send(&self, fd: i32, data: &[u8], _msg_flags: u32) -> Result<usize, i32> {
        let fs_arc = self.upgrade_fs()?;
        let (net, sock_id) = {
            let guard = fs_arc.lock().unwrap();
            let net = match guard.virt_net() {
                Some(n) => n.clone(),
                None => return Err(if self.no_net { EPERM } else { ENOSYS }),
            };
            let (sid, _) = guard.virt_socket_info(fd).ok_or(EBADF)?;
            (net, sid)
        };
        let sent = net.router.lock().unwrap().send(sock_id, data)?;
        net.wake_all();
        Ok(sent)
    }

    fn sendmsg(
        &self,
        fd: i32,
        data: &[u8],
        dest_sockaddr: Option<&[u8]>,
        msg_flags: u32,
    ) -> Result<usize, i32> {
        let fs_arc = self.upgrade_fs()?;
        let is_unix = fs_arc.lock().unwrap().is_unix_socket(fd);
        if is_unix {
            let mut jfs = crate::vfs::JailedFs::from_core(fs_arc);
            if let Some(raw) = dest_sockaddr {
                if raw.len() < 2 {
                    return Err(EINVAL);
                }
                let family = u16::from_le_bytes([raw[0], raw[1]]);
                if family != 1 /* AF_UNIX */ {
                    return Err(hypercage_abi::errno::EAFNOSUPPORT);
                }
                let path_bytes = &raw[2..];
                let nul_pos = path_bytes
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(path_bytes.len());
                if nul_pos == 0 {
                    if path_bytes.len() <= 1 {
                        return Err(EINVAL);
                    }
                    jfs.unix_socket_connect_abstract(fd, &path_bytes[1..])?;
                } else {
                    let raw_path =
                        std::str::from_utf8(&path_bytes[..nul_pos]).map_err(|_| EINVAL)?;
                    jfs.unix_socket_connect_host(fd, raw_path)?;
                }
            }
            let nonblock = (msg_flags & MSG_DONTWAIT) != 0;
            return match jfs.unix_socket_send(fd, data, nonblock) {
                Some(res) => res,
                None => Err(EBADF),
            };
        }
        let (net, sock_id) = {
            let guard = fs_arc.lock().unwrap();
            let net = match guard.virt_net() {
                Some(n) => n.clone(),
                None => return Err(if self.no_net { EPERM } else { ENOSYS }),
            };
            let (sid, _) = guard.virt_socket_info(fd).ok_or(EBADF)?;
            (net, sid)
        };
        let dest = match dest_sockaddr {
            Some(raw) => Some(decode_sockaddr(raw)?),
            None => None,
        };
        let sent = net.router.lock().unwrap().sendto(sock_id, data, dest)?;
        net.wake_all();
        Ok(sent)
    }

    fn recv(&self, fd: i32, max_len: usize, msg_flags: u32) -> Result<Vec<u8>, i32> {
        let fs_arc = self.upgrade_fs()?;
        let (net, sock_id, sock_nb) = {
            let guard = fs_arc.lock().unwrap();
            let net = match guard.virt_net() {
                Some(n) => n.clone(),
                None => return Err(if self.no_net { EPERM } else { ENOSYS }),
            };
            let (sid, nb) = guard.virt_socket_info(fd).ok_or(EBADF)?;
            (net, sid, nb)
        };
        let nonblocking = sock_nb || (msg_flags & MSG_DONTWAIT) != 0;
        let (data, _) = net.recvfrom_wait(sock_id, max_len, nonblocking)?;
        Ok(data)
    }

    fn splice(
        &self,
        fd_in: i32,
        off_in: Option<u64>,
        fd_out: i32,
        off_out: Option<u64>,
        len: usize,
        _flags: u32,
    ) -> Result<usize, i32> {
        let fs_arc = self.upgrade_fs()?;
        let (in_is_pipe, out_is_pipe) = {
            let guard = fs_arc.lock().unwrap();
            let h_in = guard.extract_uring_fd_handle(fd_in)?;
            let h_out = guard.extract_uring_fd_handle(fd_out)?;
            if matches!(h_in, UringFdHandle::PipeWrite { .. })
                || matches!(h_out, UringFdHandle::PipeRead { .. })
            {
                return Err(EBADF);
            }
            (
                matches!(h_in, UringFdHandle::PipeRead { .. }),
                matches!(h_out, UringFdHandle::PipeWrite { .. }),
            )
        };
        if !in_is_pipe && !out_is_pipe {
            return Err(EINVAL);
        }
        if (in_is_pipe && off_in.is_some()) || (out_is_pipe && off_out.is_some()) {
            return Err(ESPIPE);
        }
        if len == 0 {
            return Ok(0);
        }
        let chunk = len.min(64 * 1024);
        let mut buf = vec![0u8; chunk];
        let n_read = self.read(fd_in, off_in, &mut buf)?;
        if n_read == 0 {
            return Ok(0);
        }
        let mut written = 0usize;
        let mut cur_out_off = off_out;
        while written < n_read {
            match self.write(fd_out, cur_out_off, &buf[written..n_read]) {
                Ok(0) => break,
                Ok(n) => {
                    written += n;
                    if let Some(ref mut o) = cur_out_off {
                        *o = o.saturating_add(n as u64);
                    }
                }
                Err(e) => {
                    if written > 0 {
                        break;
                    }
                    return Err(e);
                }
            }
        }
        Ok(written)
    }

    fn poll_source(&self, fd: i32, poll_mask: u32) -> Result<PollSource, i32> {
        let fs_arc = self.upgrade_fs()?;
        let guard = fs_arc.lock().unwrap();
        let handle = guard.extract_uring_fd_handle(fd)?;
        match handle {
            UringFdHandle::VirtSocket { .. }
            | UringFdHandle::PipeRead { .. }
            | UringFdHandle::PipeWrite { .. }
            | UringFdHandle::VirtualPollable => Ok(PollSource::Virtual),
            UringFdHandle::RegularFile { .. }
            | UringFdHandle::FuseFile { .. }
            | UringFdHandle::Other => Ok(PollSource::Immediate(poll_mask & (POLLIN | POLLOUT))),
        }
    }

    fn check_virtual_poll(&self, fd: i32, poll_mask: u32) -> Result<u32, i32> {
        let fs_arc = self.upgrade_fs()?;
        let guard = fs_arc.lock().unwrap();
        if let Some((sid, _)) = guard.virt_socket_info(fd) {
            let net = guard.virt_net().cloned().ok_or(EBADF)?;
            drop(guard);
            let ready = net.router.lock().unwrap().poll_readiness(sid)?;
            return Ok(ready & (poll_mask | 0x0018));
        }
        let (ready, _) = guard
            .poll_fd_readiness(fd, self.proc_snap.tid)
            .ok_or(EBADF)?;
        // Always include POLLERR / POLLHUP bits alongside requested mask.
        Ok(ready & (poll_mask | 0x0018))
    }

    fn uring_cmd(&self, fd: i32, sqe: &IoUringSqe, mem: &Arc<dyn RingMemory>) -> i32 {
        let Ok(fs_arc) = self.upgrade_fs() else {
            return -EBADF;
        };
        let transport = {
            let guard = fs_arc.lock().unwrap();
            guard.fuse_device_parts(fd).map(|(t, _, _)| t)
        };
        let Some(transport) = transport else {
            return -EBADF;
        };
        if let Some(ref pool) = *self.fuse_buf_pool.lock().unwrap() {
            if transport.buf_pool().is_none() {
                transport.register_buf_pool(Arc::clone(pool));
            }
        }
        exec_fuse_uring_cmd(mem.as_ref(), &transport, sqe)
    }

    fn post_msg_ring(&self, target_fd: i32, cqe: IoUringCqe) -> Result<(), i32> {
        let fs_arc = self.upgrade_fs()?;
        let target_ring = {
            let guard = fs_arc.lock().unwrap();
            guard.io_uring_get(target_fd).ok_or(EBADF)?
        };
        target_ring.post_external_cqe(cqe)
    }

    fn on_buffers_registered(&self, bufs: &[RegisteredBufferDesc]) {
        let count = bufs.len().clamp(1, 256);
        let max_len = bufs
            .iter()
            .map(|b| b.len)
            .max()
            .unwrap_or(4096)
            .clamp(4096, 256 * 1024);
        *self.fuse_buf_pool.lock().unwrap() = Some(Arc::new(FuseBufPool::new(count, max_len)));
    }

    fn on_buffers_unregistered(&self) {
        *self.fuse_buf_pool.lock().unwrap() = None;
    }
}

fn decode_sockaddr(raw: &[u8]) -> Result<SocketAddr, i32> {
    if raw.len() < 2 {
        return Err(EINVAL);
    }
    let family = u16::from_le_bytes([raw[0], raw[1]]);
    match family {
        AF_INET => {
            if raw.len() < 16 {
                return Err(EINVAL);
            }
            let port = u16::from_be_bytes([raw[2], raw[3]]);
            let ip = Ipv4Addr::new(raw[4], raw[5], raw[6], raw[7]);
            Ok(SocketAddr::V4(SocketAddrV4::new(ip, port)))
        }
        AF_INET6 => {
            if raw.len() < 28 {
                return Err(EINVAL);
            }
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

fn encode_sockaddr(addr: SocketAddr) -> Vec<u8> {
    match addr {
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
    }
}
