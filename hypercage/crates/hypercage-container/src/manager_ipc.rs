//! Pure-safe (`#![forbid(unsafe_code)]`) Unix-socket RPC client matching
//! `crates/wc-hl-container/src/protocol.rs` byte-for-byte.
//!
//! Wire format:
//! - Request frame: `[u32 LE payload_len]` (with optional `SCM_RIGHTS` FDs attached)
//!   followed by `[u16 LE opcode][opcode-specific fields...]`.
//! - Response frame: `[u32 LE payload_len]` (with optional `SCM_RIGHTS` FDs attached)
//!   followed by `[i32 LE status][u32 LE body_len][body bytes...]`.

use std::fs::File;
use std::io;
use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::Path;

use hypercage_abi::errno::{EBADF, EINVAL, EIO, EMSGSIZE, EPERM};

pub const MAX_FRAME_LEN: usize = 4 * 1024 * 1024;
pub const MAX_FDS_PER_MSG: usize = 64;
const MAX_MANAGER_REPLY_FDS: usize = 16;
pub const MAX_LIST_BINDS: usize = 4096;

// Exact opcodes matching `crates/wc-hl-container/src/protocol.rs`.
pub const OP_REGISTER: u16 = 1;
pub const OP_EXIT: u16 = 2;
pub const OP_EXEC: u16 = 3;
pub const OP_UNSHARE: u16 = 4;
pub const OP_SET_SUBREAPER: u16 = 5;
pub const OP_GET_SUBREAPER: u16 = 6;
pub const OP_WAIT_CHILD: u16 = 7;
pub const OP_RESOLVE_PID: u16 = 8;
pub const OP_SETHOSTNAME: u16 = 9;
pub const OP_MOUNT: u16 = 10;
pub const OP_UMOUNT: u16 = 11;
pub const OP_LIST_BINDS: u16 = 12;
pub const OP_SET_CRED: u16 = 13;
pub const OP_GET_PEER_CRED: u16 = 14;
pub const OP_CGROUP_MKDIR: u16 = 20;
pub const OP_CGROUP_RMDIR: u16 = 21;
pub const OP_CGROUP_STAT: u16 = 22;
pub const OP_CGROUP_READDIR: u16 = 23;
pub const OP_CGROUP_READ: u16 = 24;
pub const OP_CGROUP_WRITE: u16 = 25;
pub const OP_CGROUP_WATCH: u16 = 26;
pub const OP_PROC_READ: u16 = 30;
pub const OP_PROC_WRITE: u16 = 31;
pub const OP_PROC_READLINK: u16 = 32;
pub const OP_PROC_READDIR: u16 = 33;
pub const OP_SECCOMP_META: u16 = 34;
pub const OP_EVENTFD_CREATE: u16 = 40;
pub const OP_EVENTFD_LOOKUP: u16 = 41;
pub const OP_PING: u16 = 99;

/// Entry type returned by `wc-hl-manager` cgroup/proc VFS RPCs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VfsEntryKind {
    Dir,
    File,
}

/// Stat metadata returned by `OP_CGROUP_STAT`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VfsStat {
    pub ino: u64,
    pub kind: VfsEntryKind,
    pub mode: u32,
    pub size: u64,
    pub nlink: u64,
}

/// Directory entry returned by `OP_CGROUP_READDIR` / `OP_PROC_READDIR`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VfsDirEntry {
    pub name: String,
    pub ino: u64,
    pub kind: VfsEntryKind,
}

/// Little-endian wire encoder matching `wc_hl_container::protocol::Encoder`.
#[derive(Debug, Default)]
pub struct Encoder {
    buf: Vec<u8>,
}

impl Encoder {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    pub fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    pub fn u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn i32(&mut self, v: i32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn opt_u64(&mut self, v: Option<u64>) {
        match v {
            Some(val) => {
                self.u8(1);
                self.u64(val);
            }
            None => self.u8(0),
        }
    }

    pub fn bytes(&mut self, b: &[u8]) {
        self.u32(b.len() as u32);
        self.buf.extend_from_slice(b);
    }

    pub fn str(&mut self, s: &str) {
        self.bytes(s.as_bytes());
    }

    pub fn str_list(&mut self, list: &[String]) {
        self.u32(list.len() as u32);
        for item in list {
            self.str(item);
        }
    }

    pub fn stat(&mut self, st: &VfsStat) {
        self.u64(st.ino);
        self.u8(match st.kind {
            VfsEntryKind::Dir => 1,
            VfsEntryKind::File => 2,
        });
        self.u32(st.mode);
        self.u64(st.size);
        self.u64(st.nlink);
    }

    pub fn dir_entries(&mut self, entries: &[VfsDirEntry]) {
        self.u32(entries.len() as u32);
        for e in entries {
            self.str(&e.name);
            self.u64(e.ino);
            self.u8(match e.kind {
                VfsEntryKind::Dir => 1,
                VfsEntryKind::File => 2,
            });
        }
    }

    pub fn finish(self) -> Vec<u8> {
        self.buf
    }
}

/// Little-endian wire decoder matching `wc_hl_container::protocol::Decoder`.
pub struct Decoder<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Decoder<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub fn has_remaining(&self) -> bool {
        self.pos < self.buf.len()
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], i32> {
        if self.buf.len().saturating_sub(self.pos) < n {
            return Err(-EINVAL);
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    pub fn u8(&mut self) -> Result<u8, i32> {
        Ok(self.take(1)?[0])
    }

    pub fn u16(&mut self) -> Result<u16, i32> {
        Ok(u16::from_le_bytes(
            self.take(2)?.try_into().map_err(|_| -EINVAL)?,
        ))
    }

    pub fn i32(&mut self) -> Result<i32, i32> {
        Ok(i32::from_le_bytes(
            self.take(4)?.try_into().map_err(|_| -EINVAL)?,
        ))
    }

    pub fn u32(&mut self) -> Result<u32, i32> {
        Ok(u32::from_le_bytes(
            self.take(4)?.try_into().map_err(|_| -EINVAL)?,
        ))
    }

    pub fn u64(&mut self) -> Result<u64, i32> {
        Ok(u64::from_le_bytes(
            self.take(8)?.try_into().map_err(|_| -EINVAL)?,
        ))
    }

    pub fn opt_u64(&mut self) -> Result<Option<u64>, i32> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.u64()?)),
            _ => Err(-EINVAL),
        }
    }

    pub fn bytes(&mut self) -> Result<&'a [u8], i32> {
        let len = self.u32()? as usize;
        self.take(len)
    }

    pub fn str(&mut self) -> Result<String, i32> {
        let b = self.bytes()?;
        std::str::from_utf8(b)
            .map(str::to_string)
            .map_err(|_| -EINVAL)
    }

    pub fn str_list(&mut self) -> Result<Vec<String>, i32> {
        let n = self.u32()? as usize;
        if n > 4096 {
            return Err(-EINVAL);
        }
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            out.push(self.str()?);
        }
        Ok(out)
    }

    pub fn stat(&mut self) -> Result<VfsStat, i32> {
        let ino = self.u64()?;
        let kind = match self.u8()? {
            1 => VfsEntryKind::Dir,
            2 => VfsEntryKind::File,
            _ => return Err(-EINVAL),
        };
        let mode = self.u32()?;
        let size = self.u64()?;
        let nlink = self.u64()?;
        Ok(VfsStat {
            ino,
            kind,
            mode,
            size,
            nlink,
        })
    }

    pub fn dir_entries(&mut self) -> Result<Vec<VfsDirEntry>, i32> {
        let n = self.u32()? as usize;
        if n > 65536 {
            return Err(-EINVAL);
        }
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            let name = self.str()?;
            let ino = self.u64()?;
            let kind = match self.u8()? {
                1 => VfsEntryKind::Dir,
                2 => VfsEntryKind::File,
                _ => return Err(-EINVAL),
            };
            out.push(VfsDirEntry { name, ino, kind });
        }
        Ok(out)
    }
}

/// Send one length-prefixed `wc-hl-manager` frame with optional `SCM_RIGHTS` FDs
/// attached to the 4-byte little-endian header.
pub fn send_frame(sock: i32, payload: &[u8], fds: &[i32]) -> io::Result<()> {
    if sock < 0 || fds.iter().any(|&fd| fd < 0) {
        return Err(io::Error::from_raw_os_error(EBADF));
    }
    if payload.len() > MAX_FRAME_LEN || fds.len() > MAX_FDS_PER_MSG {
        return Err(io::Error::from_raw_os_error(EINVAL));
    }
    let header = (payload.len() as u32).to_le_bytes();
    let mut hdr_off = 0usize;
    let mut sent_fds = false;
    while hdr_off < header.len() {
        let attach = if sent_fds { &[][..] } else { fds };
        let n = hypercage_sys::unix_sendmsg_fds(sock, &header[hdr_off..], attach, 0)
            .map_err(io::Error::from_raw_os_error)?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "short header send"));
        }
        sent_fds = true;
        hdr_off += n;
    }
    let mut rest = payload;
    while !rest.is_empty() {
        let n = hypercage_sys::unix_sendmsg_fds(sock, rest, &[], 0)
            .map_err(io::Error::from_raw_os_error)?;
        if n == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        rest = &rest[n..];
    }
    Ok(())
}

/// Receive one length-prefixed `wc-hl-manager` frame and any `SCM_RIGHTS` FDs
/// attached to its 4-byte header, enforcing a strict `max_fds` cap, rejecting
/// `MSG_CTRUNC` immediately, and forbidding `SCM_RIGHTS` FDs on payload
/// continuation chunks.
pub fn recv_frame_with_max_fds(sock: i32, max_fds: usize) -> io::Result<(Vec<u8>, Vec<File>)> {
    if sock < 0 {
        return Err(io::Error::from_raw_os_error(EBADF));
    }
    let fd_cap = max_fds.min(MAX_FDS_PER_MSG);
    let mut hdr = [0u8; 4];
    let mut fds = Vec::new();
    let mut off = 0usize;
    while off < hdr.len() {
        let (n, trunc, rx_fds, _cred) =
            hypercage_sys::unix_recvmsg_ancillary(sock, &mut hdr[off..], 0)
                .map_err(io::Error::from_raw_os_error)?;
        if trunc {
            drop(rx_fds);
            drop(fds);
            return Err(io::Error::from_raw_os_error(EMSGSIZE));
        }
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        if fds.len().saturating_add(rx_fds.len()) > fd_cap {
            drop(rx_fds);
            drop(fds);
            return Err(io::Error::from_raw_os_error(EINVAL));
        }
        fds.extend(rx_fds);
        off += n;
    }
    let len = u32::from_le_bytes(hdr) as usize;
    if len > MAX_FRAME_LEN {
        return Err(io::Error::from_raw_os_error(EMSGSIZE));
    }
    const CHUNK_BYTES: usize = 64 * 1024;
    let mut payload = Vec::with_capacity(len.min(CHUNK_BYTES));
    let mut chunk = [0u8; CHUNK_BYTES];
    let mut remaining = len;
    while remaining > 0 {
        let to_read = remaining.min(chunk.len());
        let (n, trunc, rx_fds, _cred) =
            hypercage_sys::unix_recvmsg_ancillary(sock, &mut chunk[..to_read], 0)
                .map_err(io::Error::from_raw_os_error)?;
        if trunc {
            drop(rx_fds);
            drop(fds);
            return Err(io::Error::from_raw_os_error(EMSGSIZE));
        }
        if !rx_fds.is_empty() {
            drop(rx_fds);
            drop(fds);
            return Err(io::Error::from_raw_os_error(EINVAL));
        }
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated frame",
            ));
        }
        payload.extend_from_slice(&chunk[..n]);
        remaining -= n;
    }
    Ok((payload, fds))
}

/// Receive one length-prefixed `wc-hl-manager` frame and any `SCM_RIGHTS` FDs
/// attached to its 4-byte header.
pub fn recv_frame(sock: i32) -> io::Result<(Vec<u8>, Vec<File>)> {
    recv_frame_with_max_fds(sock, MAX_FDS_PER_MSG)
}

/// Direct pure-safe RPC client for `wc-hl-manager` (`HL_CONTAINER_SOCKET`).
pub struct ManagerClient {
    stream: UnixStream,
}

/// Verify that `SO_PEERCRED` succeeded and matches `expected_uid` (fail closed).
pub fn verify_peer_uid(expected_uid: u32, peercred: Option<(i32, u32, u32)>) -> io::Result<()> {
    match peercred {
        Some((_pid, peer_uid, _gid)) if peer_uid == expected_uid => Ok(()),
        _ => Err(io::Error::from_raw_os_error(EPERM)),
    }
}

impl ManagerClient {
    /// Connect to a `wc-hl-manager` Unix socket and optionally verify `peer_uid == expected_uid`
    /// (failing closed with `EPERM` when `SO_PEERCRED` is unavailable or mismatched).
    pub fn connect(socket_path: &Path, expected_uid: Option<u32>) -> io::Result<Self> {
        let stream = UnixStream::connect(socket_path)?;
        if let Some(uid) = expected_uid {
            verify_peer_uid(uid, hypercage_sys::unix_get_peercred(stream.as_raw_fd()))?;
        }
        Ok(Self { stream })
    }

    /// Wrap an already-connected `UnixStream` (e.g. `UnixStream::pair()` in tests).
    pub fn from_stream(stream: UnixStream) -> Self {
        Self { stream }
    }

    fn call(
        &mut self,
        op: u16,
        build: impl FnOnce(&mut Encoder),
    ) -> Result<(Vec<u8>, Vec<File>), i32> {
        self.call_with_fds(op, &[], build)
    }

    fn call_with_fds(
        &mut self,
        op: u16,
        send_fds: &[i32],
        build: impl FnOnce(&mut Encoder),
    ) -> Result<(Vec<u8>, Vec<File>), i32> {
        let mut enc = Encoder::new();
        enc.u16(op);
        build(&mut enc);
        let sock = self.stream.as_raw_fd();
        send_frame(sock, &enc.finish(), send_fds)
            .map_err(|e| -e.raw_os_error().unwrap_or(EIO))?;
        let (raw, fds) = recv_frame_with_max_fds(sock, MAX_MANAGER_REPLY_FDS)
            .map_err(|e| -e.raw_os_error().unwrap_or(EIO))?;
        let mut dec = Decoder::new(&raw);
        let status = dec.i32()?;
        let body = dec.bytes()?.to_vec();
        if status != 0 {
            return Err(status);
        }
        Ok((body, fds))
    }

    pub fn ping(&mut self) -> Result<String, i32> {
        let (body, _) = self.call(OP_PING, |_| {})?;
        Decoder::new(&body).str()
    }

    pub fn register_process(
        &mut self,
        host_pid: i32,
        parent_vpid: Option<i32>,
        clone_flags: u64,
        comm: &str,
        exe: &str,
        cmdline: &[String],
    ) -> Result<i32, i32> {
        let (body, _) = self.call(OP_REGISTER, |e| {
            e.i32(host_pid);
            e.i32(parent_vpid.unwrap_or(0));
            e.u64(clone_flags);
            e.str(comm);
            e.str(exe);
            e.str_list(cmdline);
        })?;
        Decoder::new(&body).i32()
    }

    pub fn process_exit(&mut self, vpid: i32, wait_status: i32) -> Result<i32, i32> {
        let (body, _) = self.call(OP_EXIT, |e| {
            e.i32(vpid);
            e.i32(wait_status);
        })?;
        Decoder::new(&body).i32()
    }

    pub fn update_exec(
        &mut self,
        vpid: i32,
        comm: &str,
        exe: &str,
        cmdline: &[String],
    ) -> Result<(), i32> {
        self.call(OP_EXEC, |e| {
            e.i32(vpid);
            e.str(comm);
            e.str(exe);
            e.str_list(cmdline);
        })?;
        Ok(())
    }

    pub fn unshare(&mut self, vpid: i32, flags: u64) -> Result<(), i32> {
        self.call(OP_UNSHARE, |e| {
            e.i32(vpid);
            e.u64(flags);
        })?;
        Ok(())
    }

    pub fn wait_child(&mut self, caller: i32, target: i32) -> Result<Option<(i32, i32)>, i32> {
        let (body, _) = self.call(OP_WAIT_CHILD, |e| {
            e.i32(caller);
            e.i32(target);
        })?;
        let mut dec = Decoder::new(&body);
        if dec.u8()? == 0 {
            Ok(None)
        } else {
            Ok(Some((dec.i32()?, dec.i32()?)))
        }
    }

    pub fn resolve_host_pid(&mut self, vpid: i32) -> Result<i32, i32> {
        let (body, _) = self.call(OP_RESOLVE_PID, |e| e.i32(vpid))?;
        Decoder::new(&body).i32()
    }

    pub fn mount(
        &mut self,
        vpid: i32,
        source: &str,
        target: &str,
        fstype: &str,
        options: &str,
    ) -> Result<(), i32> {
        self.call(OP_MOUNT, |e| {
            e.i32(vpid);
            e.str(source);
            e.str(target);
            e.str(fstype);
            e.str(options);
        })?;
        Ok(())
    }

    pub fn umount(&mut self, vpid: i32, target: &str) -> Result<(), i32> {
        self.call(OP_UMOUNT, |e| {
            e.i32(vpid);
            e.str(target);
        })?;
        Ok(())
    }

    pub fn list_binds(&mut self, vpid: i32) -> Result<Vec<(String, String)>, i32> {
        let (body, _) = self.call(OP_LIST_BINDS, |e| e.i32(vpid))?;
        let mut dec = Decoder::new(&body);
        let n = dec.u32()? as usize;
        if n > MAX_LIST_BINDS {
            return Err(-EINVAL);
        }
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            let guest_path = dec.str()?;
            let host_path = dec.str()?;
            out.push((guest_path, host_path));
        }
        Ok(out)
    }

    pub fn cgroup_stat(&mut self, path: &str) -> Result<VfsStat, i32> {
        let (body, _) = self.call(OP_CGROUP_STAT, |e| e.str(path))?;
        Decoder::new(&body).stat()
    }

    pub fn cgroup_readdir(&mut self, path: &str) -> Result<Vec<VfsDirEntry>, i32> {
        let (body, _) = self.call(OP_CGROUP_READDIR, |e| e.str(path))?;
        Decoder::new(&body).dir_entries()
    }

    pub fn cgroup_read(&mut self, path: &str) -> Result<Vec<u8>, i32> {
        let (body, _) = self.call(OP_CGROUP_READ, |e| e.str(path))?;
        Ok(Decoder::new(&body).bytes()?.to_vec())
    }

    pub fn cgroup_write(&mut self, path: &str, data: &[u8]) -> Result<(), i32> {
        self.call(OP_CGROUP_WRITE, |e| {
            e.str(path);
            e.bytes(data);
        })?;
        Ok(())
    }

    pub fn cgroup_watch(&mut self, path: &str) -> Result<File, i32> {
        let (_body, mut fds) = self.call(OP_CGROUP_WATCH, |e| e.str(path))?;
        fds.pop().ok_or(-EIO)
    }

    pub fn proc_read(&mut self, vpid: i32, rel_path: &str) -> Result<Vec<u8>, i32> {
        let (body, _) = self.call(OP_PROC_READ, |e| {
            e.i32(vpid);
            e.str(rel_path);
        })?;
        Ok(Decoder::new(&body).bytes()?.to_vec())
    }

    pub fn proc_readlink(&mut self, caller_vpid: i32, path: &str) -> Result<String, i32> {
        let (body, _) = self.call(OP_PROC_READLINK, |e| {
            e.i32(caller_vpid);
            e.str(path);
        })?;
        Decoder::new(&body).str()
    }

    pub fn proc_readdir(&mut self, path: &str) -> Result<Vec<VfsDirEntry>, i32> {
        let (body, _) = self.call(OP_PROC_READDIR, |e| {
            e.str(path);
        })?;
        Decoder::new(&body).dir_entries()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    #[test]
    fn manager_ipc_matches_wc_hl_manager_wire_protocol() {
        let (client_sock, server_sock) = UnixStream::pair().expect("unix socketpair");
        let srv = thread::spawn(move || {
            let fd = server_sock.as_raw_fd();
            // 1. Handle OP_PING
            let (req1, _) = recv_frame(fd).unwrap();
            let mut d1 = Decoder::new(&req1);
            assert_eq!(d1.u16().unwrap(), OP_PING);
            let mut body1 = Encoder::new();
            body1.str("pong");
            let mut resp1 = Encoder::new();
            resp1.i32(0);
            resp1.bytes(&body1.finish());
            send_frame(fd, &resp1.finish(), &[]).unwrap();

            // 2. Handle OP_REGISTER
            let (req2, _) = recv_frame(fd).unwrap();
            let mut d2 = Decoder::new(&req2);
            assert_eq!(d2.u16().unwrap(), OP_REGISTER);
            assert_eq!(d2.i32().unwrap(), 4242);
            assert_eq!(d2.i32().unwrap(), 1);
            assert_eq!(d2.u64().unwrap(), 0);
            assert_eq!(d2.str().unwrap(), "systemd");
            assert_eq!(d2.str().unwrap(), "/sbin/init");
            assert_eq!(d2.str_list().unwrap(), vec!["/sbin/init".to_string()]);
            let mut body2 = Encoder::new();
            body2.i32(2);
            let mut resp2 = Encoder::new();
            resp2.i32(0);
            resp2.bytes(&body2.finish());
            send_frame(fd, &resp2.finish(), &[]).unwrap();

            // 3. Handle OP_CGROUP_WATCH returning an SCM_RIGHTS wake pipe FD
            let (req3, _) = recv_frame(fd).unwrap();
            let mut d3 = Decoder::new(&req3);
            assert_eq!(d3.u16().unwrap(), OP_CGROUP_WATCH);
            assert_eq!(d3.str().unwrap(), "/system.slice/cgroup.events");
            let (wake_r, _wake_w) = UnixStream::pair().unwrap();
            let mut resp3 = Encoder::new();
            resp3.i32(0);
            resp3.bytes(&[]);
            send_frame(fd, &resp3.finish(), &[wake_r.as_raw_fd()]).unwrap();
        });

        let mut client = ManagerClient::from_stream(client_sock);
        assert_eq!(client.ping().unwrap(), "pong");
        let vpid = client
            .register_process(4242, Some(1), 0, "systemd", "/sbin/init", &["/sbin/init".into()])
            .unwrap();
        assert_eq!(vpid, 2);
        let watch_fd = client.cgroup_watch("/system.slice/cgroup.events").unwrap();
        assert!(watch_fd.as_raw_fd() >= 0);
        srv.join().unwrap();
    }

    #[test]
    fn manager_client_peercred_fails_closed_on_missing_or_mismatched_uid() {
        let uid = hypercage_sys::host_euid_egid().0;
        assert!(verify_peer_uid(uid, Some((123, uid, 0))).is_ok());

        let missing = verify_peer_uid(uid, None).unwrap_err();
        assert_eq!(missing.raw_os_error(), Some(EPERM));

        let wrong_uid = uid.wrapping_add(1);
        let mismatch = verify_peer_uid(uid, Some((123, wrong_uid, 0))).unwrap_err();
        assert_eq!(mismatch.raw_os_error(), Some(EPERM));

        let sock_path = std::env::temp_dir().join(format!(
            "hc_mgr_peercred_{}_{}.sock",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let _ = std::fs::remove_file(&sock_path);
        let listener = std::os::unix::net::UnixListener::bind(&sock_path).expect("bind test sock");
        let accept_t = thread::spawn(move || {
            let _c1 = listener.accept();
            let _c2 = listener.accept();
        });

        let ok_client = ManagerClient::connect(&sock_path, Some(uid));
        assert!(ok_client.is_ok(), "matching UID should connect");

        let err = ManagerClient::connect(&sock_path, Some(wrong_uid))
            .err()
            .expect("mismatched UID must fail closed");
        assert_eq!(err.raw_os_error(), Some(EPERM));

        let _ = accept_t.join();
        let _ = std::fs::remove_file(&sock_path);
    }

    #[test]
    fn recv_frame_forbids_continuation_chunk_fds_and_enforces_max_fds() {
        // 1. Continuation-chunk SCM_RIGHTS FD injection must be rejected immediately mid-stream.
        let (tx, rx) = UnixStream::pair().expect("unix pair");
        let (dummy_a, _dummy_b) = UnixStream::pair().expect("dummy pair");
        let sender = thread::spawn(move || {
            let hdr = (8u32).to_le_bytes();
            hypercage_sys::unix_sendmsg_fds(tx.as_raw_fd(), &hdr, &[], 0).unwrap();
            let _ = hypercage_sys::unix_sendmsg_fds(
                tx.as_raw_fd(),
                b"12345678",
                &[dummy_a.as_raw_fd()],
                0,
            );
        });
        let err = recv_frame_with_max_fds(rx.as_raw_fd(), 4).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(EINVAL));
        sender.join().unwrap();

        // 2. Exceeding caller's `max_fds` cap on header must be rejected immediately.
        let (tx2, rx2) = UnixStream::pair().expect("unix pair 2");
        let (f1, f2) = UnixStream::pair().expect("dummy pair 2");
        let sender2 = thread::spawn(move || {
            send_frame(tx2.as_raw_fd(), b"hi", &[f1.as_raw_fd(), f2.as_raw_fd()]).unwrap();
        });
        let err2 = recv_frame_with_max_fds(rx2.as_raw_fd(), 1).unwrap_err();
        assert_eq!(err2.raw_os_error(), Some(EINVAL));
        sender2.join().unwrap();

        // 3. Valid single-FD frame within `max_fds = 1` succeeds cleanly.
        let (tx3, rx3) = UnixStream::pair().expect("unix pair 3");
        let (f3, _f4) = UnixStream::pair().expect("dummy pair 3");
        let sender3 = thread::spawn(move || {
            send_frame(tx3.as_raw_fd(), b"ok-payload", &[f3.as_raw_fd()]).unwrap();
        });
        let (payload, fds) = recv_frame_with_max_fds(rx3.as_raw_fd(), 1).unwrap();
        assert_eq!(payload, b"ok-payload");
        assert_eq!(fds.len(), 1);
        sender3.join().unwrap();
    }
}
