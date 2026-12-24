//! Multi-process FUSE 7.45–7.48 broker server (`FuseBrokerServer`) and typed RPC client
//! (`FuseBrokerClient`) wired into `wc-hl-manager`.
//!
//! Any FUSE daemon running inside a HyperLinux (`hl`) process can open `/dev/fuse`,
//! register passthrough backing files via `SCM_RIGHTS` (`FUSE_DEV_IOC_BACKING_OPEN` /
//! `CREATE` / `CLOSE`), call `mount("fuse" | "fuse.*")`, and serve requests over either
//! classic `/dev/fuse` or `FUSE_OVER_IO_URING` (`ADD_QUEUE`, `REGISTER`, single-step
//! `COMMIT_AND_FETCH`). Every other `hl` process connected to the same container manager
//! transparently routes VFS operations under the mountpoint through this shared
//! `Arc<FuseBroker>`.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Write};
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::fuse::{
    DirEntry, FUSE_RPC_BACKING_CLOSE, FUSE_RPC_BACKING_CREATE, FUSE_RPC_BACKING_OPEN,
    FUSE_RPC_DEV_READ, FUSE_RPC_DEV_WRITE, FUSE_RPC_LIST_MOUNTS, FUSE_RPC_METRICS, FUSE_RPC_MOUNT,
    FUSE_RPC_SESSION_CLONE, FUSE_RPC_SESSION_CLOSE, FUSE_RPC_SESSION_OPEN, FUSE_RPC_SYNC_INIT,
    FUSE_RPC_UMOUNT, FUSE_RPC_URING_CMD, FUSE_RPC_URING_COMMIT_ONLY, FUSE_RPC_VFS_CLOSE,
    FUSE_RPC_VFS_FSTAT, FUSE_RPC_VFS_FSYNC, FUSE_RPC_VFS_LSEEK, FUSE_RPC_VFS_MKDIR,
    FUSE_RPC_VFS_OPEN, FUSE_RPC_VFS_READ, FUSE_RPC_VFS_READDIR, FUSE_RPC_VFS_READLINK,
    FUSE_RPC_VFS_RENAME, FUSE_RPC_VFS_RESOLVE, FUSE_RPC_VFS_SETATTR, FUSE_RPC_VFS_STAT,
    FUSE_RPC_VFS_STATFS, FUSE_RPC_VFS_SYMLINK, FUSE_RPC_VFS_TRUNCATE, FUSE_RPC_VFS_UNLINK,
    FUSE_RPC_VFS_WRITE, FuseAttr, FuseBroker, FuseError, FuseTransport, FuseVfs, FuseVfsConfig,
    NegotiatedSession, OpenDirHandle, OpenFileHandle, PassthroughTable, RoundTripSnapshot,
    StdBackingFile, abi, fuse_socket_path,
};
use crate::protocol::{self, Decoder, Encoder};

// Linux aarch64 open(2) flags used when interpreting VFS_OPEN requests from `hl`.
const LINUX_O_ACCMODE: u32 = 0o3;
const LINUX_O_WRONLY: u32 = 0o1;
const LINUX_O_RDWR: u32 = 0o2;
const LINUX_O_CREAT: u32 = 0o100;
const LINUX_O_EXCL: u32 = 0o200;
const LINUX_O_TRUNC: u32 = 0o1000;
const LINUX_O_APPEND: u32 = 0o2000;
const LINUX_O_DIRECTORY: u32 = 0o40000;

const S_IFMT: u32 = 0o170000;
const S_IFDIR: u32 = 0o040000;

const MNT_FORCE: i32 = 1;
const MNT_DETACH: i32 = 2;

const DEFAULT_INIT_WAIT: Duration = Duration::from_secs(5);

struct FuseSessionEntry {
    transport: Arc<FuseTransport>,
    vfs: Arc<FuseVfs>,
    mountpoint: Mutex<Option<String>>,
    /// Client-side read stream when opened with `use_stream == 1` (dup'd for `CLONE`).
    stream_rx: Mutex<Option<OwnedFd>>,
    refcount: AtomicUsize,
}

enum OpenVfsKind {
    File {
        handle: OpenFileHandle,
        cursor: u64,
        append: bool,
    },
    Dir {
        handle: OpenDirHandle,
        cursor: u64,
    },
}

struct OpenVfsHandle {
    vfs: Arc<FuseVfs>,
    ino: u64,
    kind: OpenVfsKind,
}

struct BrokerState {
    broker: Arc<FuseBroker>,
    sessions: Mutex<BTreeMap<u64, Arc<FuseSessionEntry>>>,
    next_session_id: AtomicU64,
    handles: Mutex<BTreeMap<u64, Mutex<OpenVfsHandle>>>,
    next_handle_id: AtomicU64,
}

impl BrokerState {
    fn new(broker: Arc<FuseBroker>) -> Self {
        Self {
            broker,
            sessions: Mutex::new(BTreeMap::new()),
            next_session_id: AtomicU64::new(1),
            handles: Mutex::new(BTreeMap::new()),
            next_handle_id: AtomicU64::new(1),
        }
    }

    fn get_session(&self, session_id: u64) -> Result<Arc<FuseSessionEntry>, i32> {
        self.sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&session_id)
            .cloned()
            .ok_or(-libc::EBADF)
    }

    fn create_session(&self, use_stream: bool) -> Result<(u64, Option<OwnedFd>), i32> {
        let transport = Arc::new(FuseTransport::new());
        let config = FuseVfsConfig::default();
        let passthrough = Arc::new(PassthroughTable::new(config.max_stack_depth));
        let vfs = Arc::new(FuseVfs::new(
            Arc::clone(&transport),
            passthrough,
            config,
        ));
        let session_id = self.next_session_id.fetch_add(1, Ordering::Relaxed);

        let (out_rx, stored_rx) = if use_stream {
            let (client_rx, mut pump_tx) = UnixStream::pair().map_err(|_| -libc::EMFILE)?;
            // Generous buffers for bursty FUSE packets.
            let sz: libc::c_int = 262_144;
            // SAFETY: setsockopt takes a c_int borrowed only for this call.
            unsafe {
                libc::setsockopt(
                    client_rx.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_RCVBUF,
                    (&raw const sz).cast(),
                    size_of_val(&sz) as libc::socklen_t,
                );
                libc::setsockopt(
                    pump_tx.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_SNDBUF,
                    (&raw const sz).cast(),
                    size_of_val(&sz) as libc::socklen_t,
                );
                #[cfg(target_os = "macos")]
                {
                    let one: libc::c_int = 1;
                    libc::setsockopt(
                        pump_tx.as_raw_fd(),
                        libc::SOL_SOCKET,
                        libc::SO_NOSIGPIPE,
                        (&raw const one).cast(),
                        size_of_val(&one) as libc::socklen_t,
                    );
                }
            }
            let rx_owned = OwnedFd::from(client_rx);
            let rx_for_client = rx_owned.try_clone().map_err(|_| -libc::EMFILE)?;
            let pump_transport = Arc::clone(&transport);
            let _ = thread::Builder::new()
                .name(format!("wc-fuse-pump-{session_id}"))
                .spawn(move || {
                    loop {
                        match pump_transport.dev_read_vec() {
                            Ok(pkt) => {
                                let len = (pkt.len() as u32).to_le_bytes();
                                if pump_tx.write_all(&len).is_err()
                                    || pump_tx.write_all(&pkt).is_err()
                                {
                                    break;
                                }
                            }
                            Err(_) => {
                                let _ = pump_tx.write_all(&0u32.to_le_bytes());
                                break;
                            }
                        }
                    }
                });
            (Some(rx_for_client), Some(rx_owned))
        } else {
            (None, None)
        };

        let entry = Arc::new(FuseSessionEntry {
            transport,
            vfs,
            mountpoint: Mutex::new(None),
            stream_rx: Mutex::new(stored_rx),
            refcount: AtomicUsize::new(1),
        });
        self.sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(session_id, entry);
        Ok((session_id, out_rx))
    }

    fn clone_session(&self, session_id: u64) -> Result<Option<OwnedFd>, i32> {
        let entry = self.get_session(session_id)?;
        entry.refcount.fetch_add(1, Ordering::AcqRel);
        let guard = entry.stream_rx.lock().unwrap_or_else(|e| e.into_inner());
        match guard.as_ref() {
            Some(fd) => Ok(Some(fd.try_clone().map_err(|_| -libc::EMFILE)?)),
            None => Ok(None),
        }
    }

    fn release_session(&self, session_id: u64, force_abort: bool) {
        let entry_opt = {
            let mut map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = map.get(&session_id) {
                let prev = entry.refcount.fetch_sub(1, Ordering::AcqRel);
                if force_abort || prev <= 1 {
                    map.remove(&session_id)
                } else {
                    None
                }
            } else {
                None
            }
        };
        if let Some(entry) = entry_opt {
            let mp = entry
                .mountpoint
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take();
            if let Some(mp) = mp {
                let _ = self.broker.unmount(&mp);
            }
            entry.transport.abort();
            // Drop stored stream fd so any peer sees EOF promptly.
            let _ = entry
                .stream_rx
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take();
        }
    }

    fn mount_session(
        &self,
        session_id: u64,
        target: &str,
        sync_init: bool,
    ) -> Result<(), i32> {
        let entry = self.get_session(session_id)?;
        if entry.transport.is_aborted() {
            return Err(-libc::ENOTCONN);
        }
        {
            let mut mp = entry.mountpoint.lock().unwrap_or_else(|e| e.into_inner());
            if mp.is_some() {
                return Err(-libc::EBUSY);
            }
            self.broker
                .mount(target, Arc::clone(&entry.vfs))
                .map_err(|e| e.to_wire_error())?;
            *mp = Some(target.to_owned());
        }

        if sync_init {
            if let Err(e) = entry.vfs.init() {
                let _ = self.broker.unmount(target);
                *entry.mountpoint.lock().unwrap_or_else(|e| e.into_inner()) = None;
                return Err(e.to_wire_error());
            }
        } else {
            let vfs = Arc::clone(&entry.vfs);
            let _ = thread::Builder::new()
                .name(format!("wc-fuse-init-{session_id}"))
                .spawn(move || {
                    let _ = vfs.init();
                });
        }
        Ok(())
    }

    fn umount_target(&self, target: &str, flags: i32) -> Result<(), i32> {
        let Some(vfs) = self.broker.mount_table().get(target) else {
            return Err(-libc::ENOENT);
        };
        if (flags & (MNT_FORCE | MNT_DETACH)) == 0 && vfs.negotiated_session().is_some() {
            // Best-effort FUSE_DESTROY with short timeout so stuck daemons cannot hang umount.
            let destroy_vfs = Arc::clone(&vfs);
            let _ = thread::Builder::new()
                .name("wc-fuse-destroy".into())
                .spawn(move || {
                    let _ = destroy_vfs.destroy();
                });
            thread::sleep(Duration::from_millis(20));
        }
        self.broker
            .unmount(target)
            .map_err(|e| e.to_wire_error())?;
        // Clear mountpoint pointer on any matching session entry.
        let sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        for entry in sessions.values() {
            if Arc::ptr_eq(&entry.vfs, &vfs) {
                *entry.mountpoint.lock().unwrap_or_else(|e| e.into_inner()) = None;
            }
        }
        Ok(())
    }

    fn resolve_ready(&self, path: &str) -> Result<(Arc<FuseVfs>, String), i32> {
        let Some((vfs, rel)) = self.broker.resolve_mount(path) else {
            return Err(-libc::ENOENT);
        };
        if vfs.negotiated_session().is_none() {
            vfs.wait_for_session(DEFAULT_INIT_WAIT)
                .map_err(|e| e.to_wire_error())?;
        }
        Ok((vfs, rel))
    }

    fn close_handle(&self, handle_id: u64) -> Result<(), i32> {
        let removed = self
            .handles
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&handle_id);
        let Some(handle_mtx) = removed else {
            return Err(-libc::EBADF);
        };
        let guard = handle_mtx.into_inner().unwrap_or_else(|e| e.into_inner());
        let res = match guard.kind {
            OpenVfsKind::File { handle, .. } => guard.vfs.release(handle),
            OpenVfsKind::Dir { handle, .. } => guard.vfs.releasedir(handle),
        };
        match res {
            Ok(()) | Err(FuseError::Aborted) => Ok(()),
            Err(e) => Err(e.to_wire_error()),
        }
    }

    fn abort_all(&self) {
        self.broker.mount_table().abort_all();
        let sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        for entry in sessions.values() {
            entry.transport.abort();
        }
    }
}

fn split_parent_and_name(rel: &str) -> Result<(&str, &str), i32> {
    let trimmed = rel.trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "/" {
        return Err(-libc::EINVAL);
    }
    match trimmed.rfind('/') {
        Some(0) => Ok(("/", &trimmed[1..])),
        Some(idx) => Ok((&trimmed[..idx], &trimmed[idx + 1..])),
        None => Ok(("/", trimmed)),
    }
}

fn encode_attr(enc: &mut Encoder, attr: &FuseAttr) {
    enc.u64(attr.ino);
    enc.u64(attr.size);
    enc.u64(attr.blocks);
    enc.u64(attr.atime);
    enc.u64(attr.mtime);
    enc.u64(attr.ctime);
    enc.u32(attr.atimensec);
    enc.u32(attr.mtimensec);
    enc.u32(attr.ctimensec);
    enc.u32(attr.mode);
    enc.u32(attr.nlink);
    enc.u32(attr.uid);
    enc.u32(attr.gid);
    enc.u32(attr.rdev);
    enc.u32(attr.blksize);
}

fn decode_attr(dec: &mut Decoder<'_>) -> Result<FuseAttr, i32> {
    Ok(FuseAttr {
        ino: dec.u64()?,
        size: dec.u64()?,
        blocks: dec.u64()?,
        atime: dec.u64()?,
        mtime: dec.u64()?,
        ctime: dec.u64()?,
        atimensec: dec.u32()?,
        mtimensec: dec.u32()?,
        ctimensec: dec.u32()?,
        mode: dec.u32()?,
        nlink: dec.u32()?,
        uid: dec.u32()?,
        gid: dec.u32()?,
        rdev: dec.u32()?,
        blksize: dec.u32()?,
        flags: 0,
    })
}

fn handle_request(
    state: &BrokerState,
    op: u16,
    dec: &mut Decoder<'_>,
    in_fds: Vec<OwnedFd>,
    conn_sessions: &mut Vec<u64>,
    conn_handles: &mut Vec<u64>,
) -> Result<(Vec<u8>, Vec<OwnedFd>), i32> {
    let mut enc = Encoder::new();
    let mut out_fds = Vec::new();

    match op {
        FUSE_RPC_SESSION_OPEN => {
            let use_stream = dec.u8()? != 0;
            let (session_id, rx_fd) = state.create_session(use_stream)?;
            conn_sessions.push(session_id);
            enc.u64(session_id);
            if let Some(fd) = rx_fd {
                out_fds.push(fd);
            }
        }
        FUSE_RPC_SESSION_CLOSE => {
            let session_id = dec.u64()?;
            if let Some(pos) = conn_sessions.iter().position(|&id| id == session_id) {
                conn_sessions.swap_remove(pos);
            }
            state.release_session(session_id, false);
        }
        FUSE_RPC_SESSION_CLONE => {
            let session_id = dec.u64()?;
            let rx_fd = state.clone_session(session_id)?;
            conn_sessions.push(session_id);
            enc.u64(session_id);
            if let Some(fd) = rx_fd {
                out_fds.push(fd);
            }
        }
        FUSE_RPC_MOUNT => {
            let session_id = dec.u64()?;
            let target = dec.str()?;
            let _subtype = dec.str()?;
            let _flags = dec.u64()?;
            let sync_init = dec.u8()? != 0;
            state.mount_session(session_id, &target, sync_init)?;
        }
        FUSE_RPC_UMOUNT => {
            let target = dec.str()?;
            let flags = dec.i32()?;
            state.umount_target(&target, flags)?;
        }
        FUSE_RPC_LIST_MOUNTS => {
            let mounts = state.broker.mount_table().mountpoints();
            enc.str_list(&mounts);
        }
        FUSE_RPC_SYNC_INIT => {
            let session_id = dec.u64()?;
            let timeout_ms = dec.u32()?;
            let entry = state.get_session(session_id)?;
            let timeout = if timeout_ms == 0 {
                DEFAULT_INIT_WAIT
            } else {
                Duration::from_millis(timeout_ms as u64)
            };
            let negotiated = entry
                .vfs
                .wait_for_session(timeout)
                .map_err(|e| e.to_wire_error())?;
            enc.u32(negotiated.major);
            enc.u32(negotiated.minor);
            enc.u64(negotiated.capabilities.bits());
            enc.u32(negotiated.max_write);
            enc.u32(negotiated.max_readahead);
            enc.u16(negotiated.max_pages);
            enc.u32(negotiated.max_stack_depth);
        }
        FUSE_RPC_DEV_READ => {
            let session_id = dec.u64()?;
            let max_len = dec.u32()? as usize;
            let entry = state.get_session(session_id)?;
            let pkt = entry
                .transport
                .dev_read_vec()
                .map_err(|e| e.to_wire_error())?;
            if max_len > 0 && pkt.len() > max_len {
                return Err(-libc::EINVAL);
            }
            enc.bytes(&pkt);
        }
        FUSE_RPC_DEV_WRITE => {
            let session_id = dec.u64()?;
            let data = dec.bytes()?;
            let entry = state.get_session(session_id)?;
            let written = entry
                .transport
                .dev_write(data)
                .map_err(|e| e.to_wire_error())?;
            enc.u32(written as u32);
        }
        FUSE_RPC_BACKING_OPEN => {
            let session_id = dec.u64()?;
            let flags = dec.u32()?;
            let entry = state.get_session(session_id)?;
            let fd = in_fds.into_iter().next().ok_or(-libc::EBADF)?;
            let backing = Arc::new(StdBackingFile::new(File::from(fd)));
            let id = entry
                .vfs
                .passthrough()
                .backing_open(backing, flags)
                .map_err(|e| e.to_wire_error())?;
            enc.i32(id);
        }
        FUSE_RPC_BACKING_CREATE => {
            let session_id = dec.u64()?;
            let flags = dec.u32()?;
            let stack_depth = dec.u32()?;
            let entry = state.get_session(session_id)?;
            let fd = in_fds.into_iter().next().ok_or(-libc::EBADF)?;
            let backing = Arc::new(StdBackingFile::new(File::from(fd)));
            let id = entry
                .vfs
                .passthrough()
                .backing_create(backing, flags, stack_depth)
                .map_err(|e| e.to_wire_error())?;
            enc.i32(id);
        }
        FUSE_RPC_BACKING_CLOSE => {
            let session_id = dec.u64()?;
            let backing_id = dec.i32()?;
            let entry = state.get_session(session_id)?;
            entry
                .vfs
                .passthrough()
                .backing_close(backing_id)
                .map_err(|e| e.to_wire_error())?;
        }
        FUSE_RPC_URING_CMD => {
            let session_id = dec.u64()?;
            let cmd_op = dec.u32()?;
            let qid = dec.u16()?;
            let commit_id = dec.u64()?;
            let flags = dec.u64()?;
            let hdr_bytes = dec.bytes()?;
            let mut payload = dec.bytes()?.to_vec();
            let entry = state.get_session(session_id)?;
            let cmd = abi::FuseIoUringCmd::from_u32(cmd_op).ok_or(-libc::EINVAL)?;
            let mut header = if hdr_bytes.is_empty() {
                abi::FuseUringReqHeader::default()
            } else {
                abi::FuseUringReqHeader::decode(hdr_bytes).map_err(|e| e.to_wire_error())?
            };
            let req = abi::FuseUringCmdReq {
                flags,
                commit_id,
                qid,
                padding: [0; 6],
            };
            let cqe = entry
                .transport
                .uring_cmd(cmd, req, &mut header, Some(&mut payload))
                .map_err(|e| e.to_wire_error())?;
            let mut out_hdr = Vec::with_capacity(abi::FuseUringReqHeader::SIZE);
            header.encode_into(&mut out_hdr);
            enc.u16(cqe.qid);
            enc.u64(cqe.commit_id);
            enc.u64(cqe.unique);
            enc.u32(cqe.opcode);
            enc.bytes(&out_hdr);
            enc.bytes(&payload);
        }
        FUSE_RPC_URING_COMMIT_ONLY => {
            let session_id = dec.u64()?;
            let qid = dec.u16()?;
            let commit_id = dec.u64()?;
            let hdr_bytes = dec.bytes()?;
            let payload = dec.bytes()?;
            let entry = state.get_session(session_id)?;
            let header =
                abi::FuseUringReqHeader::decode(hdr_bytes).map_err(|e| e.to_wire_error())?;
            let payload_opt = if payload.is_empty() {
                None
            } else {
                Some(payload)
            };
            entry
                .transport
                .uring_commit_only(qid, commit_id, &header, payload_opt)
                .map_err(|e| e.to_wire_error())?;
        }
        FUSE_RPC_METRICS => {
            let session_id = dec.u64()?;
            let entry = state.get_session(session_id)?;
            let snap = entry.vfs.metrics_snapshot();
            enc.u64(snap.total_daemon_requests);
            enc.u64(snap.classic_requests);
            enc.u64(snap.uring_requests);
            enc.u64(snap.uring_register_calls);
            enc.u64(snap.uring_commit_and_fetch_calls);
            enc.u64(snap.uring_add_queue_calls);
            enc.u64(snap.uring_zero_copy_ops);
            enc.u64(snap.notifications_received);
            enc.u64(snap.passthrough_ops);
            enc.u64(snap.cache_hits);
            enc.u64(snap.no_open_skips);
            enc.u64(snap.open_atomic_calls);
            enc.u64(snap.writeback_buffered_writes);
        }

        // -------------------------------------------------------------------
        // Multi-process VFS client operations
        // -------------------------------------------------------------------
        FUSE_RPC_VFS_RESOLVE => {
            let path = dec.str()?;
            enc.u8(u8::from(state.broker.resolve_mount(&path).is_some()));
        }
        FUSE_RPC_VFS_STAT => {
            let path = dec.str()?;
            let _follow = dec.u8()?;
            let (vfs, rel) = state.resolve_ready(&path)?;
            let entry = vfs.lookup_path(&rel).map_err(|e| e.to_wire_error())?;
            encode_attr(&mut enc, &entry.attr);
        }
        FUSE_RPC_VFS_OPEN => {
            let path = dec.str()?;
            let flags = dec.u32()?;
            let mode = dec.u32()?;
            let umask = dec.u32()?;
            let (vfs, rel) = state.resolve_ready(&path)?;

            let want_dir = (flags & LINUX_O_DIRECTORY) != 0;
            let want_creat = (flags & LINUX_O_CREAT) != 0;
            let want_excl = (flags & LINUX_O_EXCL) != 0;
            let want_trunc = (flags & LINUX_O_TRUNC) != 0;
            let want_write = (flags & LINUX_O_ACCMODE) == LINUX_O_WRONLY
                || (flags & LINUX_O_ACCMODE) == LINUX_O_RDWR;

            let (ino, attr, kind) = if want_dir {
                let entry = vfs.lookup_path(&rel).map_err(|e| e.to_wire_error())?;
                if (entry.attr.mode & S_IFMT) != S_IFDIR {
                    return Err(-libc::ENOTDIR);
                }
                let dir_h = vfs
                    .opendir(entry.nodeid, flags)
                    .map_err(|e| e.to_wire_error())?;
                (
                    entry.nodeid,
                    entry.attr,
                    OpenVfsKind::Dir {
                        handle: dir_h,
                        cursor: 0,
                    },
                )
            } else {
                // Try existing lookup first unless O_CREAT | O_EXCL.
                let existing = vfs.lookup_path(&rel);
                match existing {
                    Ok(entry) => {
                        if want_creat && want_excl {
                            return Err(-libc::EEXIST);
                        }
                        if (entry.attr.mode & S_IFMT) == S_IFDIR {
                            if want_write {
                                return Err(-libc::EISDIR);
                            }
                            let dir_h = vfs
                                .opendir(entry.nodeid, flags)
                                .map_err(|e| e.to_wire_error())?;
                            (
                                entry.nodeid,
                                entry.attr,
                                OpenVfsKind::Dir {
                                    handle: dir_h,
                                    cursor: 0,
                                },
                            )
                        } else {
                            let file_h = vfs
                                .open(entry.nodeid, flags)
                                .map_err(|e| e.to_wire_error())?;
                            let mut attr = entry.attr;
                            if want_trunc {
                                let set = abi::FuseSetattrIn {
                                    valid: abi::FATTR_SIZE | abi::FATTR_FH,
                                    fh: file_h.fh,
                                    size: 0,
                                    ..Default::default()
                                };
                                if let Ok(updated) = vfs.setattr(entry.nodeid, set) {
                                    attr = updated;
                                }
                            }
                            (
                                entry.nodeid,
                                attr,
                                OpenVfsKind::File {
                                    handle: file_h,
                                    cursor: 0,
                                    append: (flags & LINUX_O_APPEND) != 0,
                                },
                            )
                        }
                    }
                    Err(FuseError::Errno(e)) if e == crate::fuse::errno::ENOENT && want_creat => {
                        let (parent_rel, name) = split_parent_and_name(&rel)?;
                        let parent_entry = vfs
                            .lookup_path(parent_rel)
                            .map_err(|err| err.to_wire_error())?;
                        let (entry, file_h) = vfs
                            .open_atomic(parent_entry.nodeid, name, flags, mode, umask)
                            .map_err(|err| err.to_wire_error())?;
                        (
                            entry.nodeid,
                            entry.attr,
                            OpenVfsKind::File {
                                handle: file_h,
                                cursor: 0,
                                append: (flags & LINUX_O_APPEND) != 0,
                            },
                        )
                    }
                    Err(err) => return Err(err.to_wire_error()),
                }
            };

            let is_dir = matches!(kind, OpenVfsKind::Dir { .. });
            let is_passthrough = matches!(&kind, OpenVfsKind::File { handle, .. } if handle.is_passthrough());
            let handle_id = state.next_handle_id.fetch_add(1, Ordering::Relaxed);
            state
                .handles
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(
                    handle_id,
                    Mutex::new(OpenVfsHandle { vfs, ino, kind }),
                );
            conn_handles.push(handle_id);

            enc.u64(handle_id);
            enc.u8(u8::from(is_dir));
            enc.u8(u8::from(is_passthrough));
            encode_attr(&mut enc, &attr);
        }
        FUSE_RPC_VFS_READ => {
            let handle_id = dec.u64()?;
            let req_offset = dec.u64()?;
            let size = dec.u32()?;
            let use_cursor = dec.u8()? != 0;

            let (vfs, file_handle, offset) = {
                let map = state.handles.lock().unwrap_or_else(|e| e.into_inner());
                let h_mtx = map.get(&handle_id).ok_or(-libc::EBADF)?;
                let h = h_mtx.lock().unwrap_or_else(|e| e.into_inner());
                match &h.kind {
                    OpenVfsKind::File { handle, cursor, .. } => {
                        let off = if use_cursor { *cursor } else { req_offset };
                        (Arc::clone(&h.vfs), handle.clone(), off)
                    }
                    OpenVfsKind::Dir { .. } => return Err(-libc::EISDIR),
                }
            };
            let data = vfs
                .read(&file_handle, offset, size)
                .map_err(|e| e.to_wire_error())?;
            if use_cursor && !data.is_empty() {
                let map = state.handles.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(h_mtx) = map.get(&handle_id) {
                    let mut h = h_mtx.lock().unwrap_or_else(|e| e.into_inner());
                    if let OpenVfsKind::File { cursor, .. } = &mut h.kind {
                        *cursor = offset.saturating_add(data.len() as u64);
                    }
                }
            }
            enc.bytes(&data);
        }
        FUSE_RPC_VFS_WRITE => {
            let handle_id = dec.u64()?;
            let req_offset = dec.u64()?;
            let use_cursor = dec.u8()? != 0;
            let data = dec.bytes()?;

            let (vfs, ino, file_handle, offset, append) = {
                let map = state.handles.lock().unwrap_or_else(|e| e.into_inner());
                let h_mtx = map.get(&handle_id).ok_or(-libc::EBADF)?;
                let h = h_mtx.lock().unwrap_or_else(|e| e.into_inner());
                match &h.kind {
                    OpenVfsKind::File {
                        handle,
                        cursor,
                        append,
                    } => {
                        let off = if use_cursor { *cursor } else { req_offset };
                        (Arc::clone(&h.vfs), h.ino, handle.clone(), off, *append)
                    }
                    OpenVfsKind::Dir { .. } => return Err(-libc::EISDIR),
                }
            };
            let eff_offset = if use_cursor && append {
                vfs.getattr(ino, Some(file_handle.fh))
                    .map(|a| a.size)
                    .unwrap_or(offset)
            } else {
                offset
            };
            let written = vfs
                .write(&file_handle, eff_offset, data)
                .map_err(|e| e.to_wire_error())?;
            if use_cursor {
                let map = state.handles.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(h_mtx) = map.get(&handle_id) {
                    let mut h = h_mtx.lock().unwrap_or_else(|e| e.into_inner());
                    if let OpenVfsKind::File { cursor, .. } = &mut h.kind {
                        *cursor = eff_offset.saturating_add(written as u64);
                    }
                }
            }
            enc.u32(written as u32);
        }
        FUSE_RPC_VFS_LSEEK => {
            let handle_id = dec.u64()?;
            let offset = dec.u64()? as i64;
            let whence = dec.u32()?;

            let (vfs, ino, is_dir, cur_pos, file_handle_opt) = {
                let map = state.handles.lock().unwrap_or_else(|e| e.into_inner());
                let h_mtx = map.get(&handle_id).ok_or(-libc::EBADF)?;
                let h = h_mtx.lock().unwrap_or_else(|e| e.into_inner());
                match &h.kind {
                    OpenVfsKind::File { handle, cursor, .. } => {
                        (Arc::clone(&h.vfs), h.ino, false, *cursor, Some(handle.clone()))
                    }
                    OpenVfsKind::Dir { cursor, .. } => {
                        (Arc::clone(&h.vfs), h.ino, true, *cursor, None)
                    }
                }
            };

            let new_pos: u64 = if is_dir {
                match whence {
                    0 => {
                        if offset < 0 {
                            return Err(-libc::EINVAL);
                        }
                        offset as u64
                    }
                    1 if offset == 0 => cur_pos,
                    _ => return Err(-libc::EINVAL),
                }
            } else {
                let fh = file_handle_opt.as_ref().ok_or(-libc::EBADF)?;
                if fh.is_passthrough() || whence >= 3 {
                    vfs.lseek(fh, offset, whence)
                        .map_err(|e| e.to_wire_error())?
                } else {
                    let base: i64 = match whence {
                        0 => 0,
                        1 => cur_pos as i64,
                        2 => vfs
                            .getattr(ino, Some(fh.fh))
                            .map_err(|e| e.to_wire_error())?
                            .size as i64,
                        _ => return Err(-libc::EINVAL),
                    };
                    let target = base.checked_add(offset).ok_or(-libc::EOVERFLOW)?;
                    if target < 0 {
                        return Err(-libc::EINVAL);
                    }
                    target as u64
                }
            };

            let map = state.handles.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(h_mtx) = map.get(&handle_id) {
                let mut h = h_mtx.lock().unwrap_or_else(|e| e.into_inner());
                match &mut h.kind {
                    OpenVfsKind::File { cursor, .. } | OpenVfsKind::Dir { cursor, .. } => {
                        *cursor = new_pos;
                    }
                }
            }
            enc.u64(new_pos);
        }
        FUSE_RPC_VFS_FSTAT => {
            let handle_id = dec.u64()?;
            let (vfs, ino, fh_opt) = {
                let map = state.handles.lock().unwrap_or_else(|e| e.into_inner());
                let h_mtx = map.get(&handle_id).ok_or(-libc::EBADF)?;
                let h = h_mtx.lock().unwrap_or_else(|e| e.into_inner());
                let fh = match &h.kind {
                    OpenVfsKind::File { handle, .. } if !handle.synthetic_no_open => {
                        Some(handle.fh)
                    }
                    _ => None,
                };
                (Arc::clone(&h.vfs), h.ino, fh)
            };
            let attr = vfs.getattr(ino, fh_opt).map_err(|e| e.to_wire_error())?;
            encode_attr(&mut enc, &attr);
        }
        FUSE_RPC_VFS_FSYNC => {
            let handle_id = dec.u64()?;
            let datasync = dec.u8()? != 0;
            let (vfs, fh) = {
                let map = state.handles.lock().unwrap_or_else(|e| e.into_inner());
                let h_mtx = map.get(&handle_id).ok_or(-libc::EBADF)?;
                let h = h_mtx.lock().unwrap_or_else(|e| e.into_inner());
                match &h.kind {
                    OpenVfsKind::File { handle, .. } => (Arc::clone(&h.vfs), handle.clone()),
                    OpenVfsKind::Dir { .. } => return Ok((enc.finish(), out_fds)),
                }
            };
            vfs.fsync(&fh, datasync).map_err(|e| e.to_wire_error())?;
        }
        FUSE_RPC_VFS_CLOSE => {
            let handle_id = dec.u64()?;
            if let Some(pos) = conn_handles.iter().position(|&id| id == handle_id) {
                conn_handles.swap_remove(pos);
            }
            state.close_handle(handle_id)?;
        }
        FUSE_RPC_VFS_READDIR => {
            let handle_id = dec.u64()?;
            let req_offset = dec.u64()?;
            let max_bytes = dec.u32()?;
            let use_cursor = dec.u8()? != 0;

            let (vfs, dir_h, offset) = {
                let map = state.handles.lock().unwrap_or_else(|e| e.into_inner());
                let h_mtx = map.get(&handle_id).ok_or(-libc::EBADF)?;
                let h = h_mtx.lock().unwrap_or_else(|e| e.into_inner());
                match &h.kind {
                    OpenVfsKind::Dir { handle, cursor } => {
                        let off = if use_cursor { *cursor } else { req_offset };
                        (Arc::clone(&h.vfs), handle.clone(), off)
                    }
                    OpenVfsKind::File { .. } => return Err(-libc::ENOTDIR),
                }
            };
            let entries = vfs
                .readdir(&dir_h, offset, max_bytes)
                .map_err(|e| e.to_wire_error())?;
            if use_cursor && let Some(last) = entries.last() {
                let map = state.handles.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(h_mtx) = map.get(&handle_id) {
                    let mut h = h_mtx.lock().unwrap_or_else(|e| e.into_inner());
                    if let OpenVfsKind::Dir { cursor, .. } = &mut h.kind {
                        *cursor = last.off;
                    }
                }
            }
            enc.u32(entries.len() as u32);
            for e in &entries {
                enc.u64(e.ino);
                enc.u64(e.off);
                enc.u32(e.entry_type);
                enc.str(&e.name);
            }
        }
        FUSE_RPC_VFS_MKDIR => {
            let path = dec.str()?;
            let mode = dec.u32()?;
            let umask = dec.u32()?;
            let (vfs, rel) = state.resolve_ready(&path)?;
            let (parent_rel, name) = split_parent_and_name(&rel)?;
            let parent = vfs
                .lookup_path(parent_rel)
                .map_err(|e| e.to_wire_error())?;
            let entry = vfs
                .mkdir(parent.nodeid, name, mode, umask)
                .map_err(|e| e.to_wire_error())?;
            encode_attr(&mut enc, &entry.attr);
        }
        FUSE_RPC_VFS_UNLINK => {
            let path = dec.str()?;
            let is_rmdir = dec.u8()? != 0;
            let (vfs, rel) = state.resolve_ready(&path)?;
            let (parent_rel, name) = split_parent_and_name(&rel)?;
            let parent = vfs
                .lookup_path(parent_rel)
                .map_err(|e| e.to_wire_error())?;
            if is_rmdir {
                vfs.rmdir(parent.nodeid, name)
                    .map_err(|e| e.to_wire_error())?;
            } else {
                vfs.unlink(parent.nodeid, name)
                    .map_err(|e| e.to_wire_error())?;
            }
        }
        FUSE_RPC_VFS_RENAME => {
            let old_path = dec.str()?;
            let new_path = dec.str()?;
            let flags = dec.u32()?;
            let (old_vfs, old_rel) = state.resolve_ready(&old_path)?;
            let (new_vfs, new_rel) = state.resolve_ready(&new_path)?;
            if !Arc::ptr_eq(&old_vfs, &new_vfs) {
                return Err(-libc::EXDEV);
            }
            let (old_parent_rel, old_name) = split_parent_and_name(&old_rel)?;
            let (new_parent_rel, new_name) = split_parent_and_name(&new_rel)?;
            let old_parent = old_vfs
                .lookup_path(old_parent_rel)
                .map_err(|e| e.to_wire_error())?;
            let new_parent = new_vfs
                .lookup_path(new_parent_rel)
                .map_err(|e| e.to_wire_error())?;
            old_vfs
                .rename(old_parent.nodeid, old_name, new_parent.nodeid, new_name, flags)
                .map_err(|e| e.to_wire_error())?;
        }
        FUSE_RPC_VFS_SYMLINK => {
            let target = dec.str()?;
            let link_path = dec.str()?;
            let (vfs, rel) = state.resolve_ready(&link_path)?;
            let (parent_rel, name) = split_parent_and_name(&rel)?;
            let parent = vfs
                .lookup_path(parent_rel)
                .map_err(|e| e.to_wire_error())?;
            let entry = vfs
                .symlink(parent.nodeid, name, &target)
                .map_err(|e| e.to_wire_error())?;
            encode_attr(&mut enc, &entry.attr);
        }
        FUSE_RPC_VFS_READLINK => {
            let path = dec.str()?;
            let (vfs, rel) = state.resolve_ready(&path)?;
            let entry = vfs.lookup_path(&rel).map_err(|e| e.to_wire_error())?;
            let target = vfs.readlink(entry.nodeid).map_err(|e| e.to_wire_error())?;
            enc.str(&target);
        }
        FUSE_RPC_VFS_TRUNCATE => {
            let path = dec.str()?;
            let handle_id = dec.u64()?;
            let size = dec.u64()?;
            let (vfs, ino, fh) = if handle_id != 0 {
                let map = state.handles.lock().unwrap_or_else(|e| e.into_inner());
                let h_mtx = map.get(&handle_id).ok_or(-libc::EBADF)?;
                let h = h_mtx.lock().unwrap_or_else(|e| e.into_inner());
                let fh = match &h.kind {
                    OpenVfsKind::File { handle, .. } => handle.fh,
                    OpenVfsKind::Dir { .. } => return Err(-libc::EISDIR),
                };
                (Arc::clone(&h.vfs), h.ino, Some(fh))
            } else {
                let (vfs, rel) = state.resolve_ready(&path)?;
                let entry = vfs.lookup_path(&rel).map_err(|e| e.to_wire_error())?;
                (vfs, entry.nodeid, None)
            };
            let set = abi::FuseSetattrIn {
                valid: abi::FATTR_SIZE | if fh.is_some() { abi::FATTR_FH } else { 0 },
                fh: fh.unwrap_or(0),
                size,
                ..Default::default()
            };
            let attr = vfs.setattr(ino, set).map_err(|e| e.to_wire_error())?;
            encode_attr(&mut enc, &attr);
        }
        FUSE_RPC_VFS_STATFS => {
            let path = dec.str()?;
            let (vfs, rel) = state.resolve_ready(&path)?;
            let ino = vfs
                .lookup_path(&rel)
                .map(|e| e.nodeid)
                .unwrap_or(abi::FUSE_ROOT_ID);
            let sf = vfs.statfs(ino).map_err(|e| e.to_wire_error())?;
            enc.u64(sf.st.blocks);
            enc.u64(sf.st.bfree);
            enc.u64(sf.st.bavail);
            enc.u64(sf.st.files);
            enc.u64(sf.st.ffree);
            enc.u32(sf.st.bsize);
            enc.u32(sf.st.namelen);
            enc.u32(sf.st.frsize);
        }
        FUSE_RPC_VFS_SETATTR => {
            let path = dec.str()?;
            let handle_id = dec.u64()?;
            let valid = dec.u32()?;
            let mode = dec.u32()?;
            let uid = dec.u32()?;
            let gid = dec.u32()?;
            let size = dec.u64()?;
            let atime = dec.u64()?;
            let atimensec = dec.u32()?;
            let mtime = dec.u64()?;
            let mtimensec = dec.u32()?;
            let (vfs, ino, fh) = if handle_id != 0 {
                let map = state.handles.lock().unwrap_or_else(|e| e.into_inner());
                let h_mtx = map.get(&handle_id).ok_or(-libc::EBADF)?;
                let h = h_mtx.lock().unwrap_or_else(|e| e.into_inner());
                let fh = match &h.kind {
                    OpenVfsKind::File { handle, .. } => handle.fh,
                    OpenVfsKind::Dir { .. } => 0,
                };
                (Arc::clone(&h.vfs), h.ino, Some(fh))
            } else {
                let (vfs, rel) = state.resolve_ready(&path)?;
                let entry = vfs.lookup_path(&rel).map_err(|e| e.to_wire_error())?;
                (vfs, entry.nodeid, None)
            };
            let set = abi::FuseSetattrIn {
                valid: valid | if fh.is_some() { abi::FATTR_FH } else { 0 },
                fh: fh.unwrap_or(0),
                size,
                atime,
                mtime,
                atimensec,
                mtimensec,
                mode,
                uid,
                gid,
                ..Default::default()
            };
            let attr = vfs.setattr(ino, set).map_err(|e| e.to_wire_error())?;
            encode_attr(&mut enc, &attr);
        }
        _ => return Err(-libc::ENOSYS),
    }

    Ok((enc.finish(), out_fds))
}

fn handle_client(stream: UnixStream, state: Arc<BrokerState>, expected_uid: u32) {
    let sock = stream.as_raw_fd();
    match protocol::peer_uid(sock) {
        Ok(uid) if uid == expected_uid => {}
        _ => return,
    }
    let _ = stream.set_nonblocking(false);

    let mut conn_sessions: Vec<u64> = Vec::new();
    let mut conn_handles: Vec<u64> = Vec::new();

    while let Ok((payload, in_fds)) = protocol::recv_frame(sock) {
        let mut dec = Decoder::new(&payload);
        let reply = match dec.u16() {
            Ok(op) => handle_request(
                &state,
                op,
                &mut dec,
                in_fds,
                &mut conn_sessions,
                &mut conn_handles,
            ),
            Err(e) => Err(e),
        };
        let mut resp = Encoder::new();
        let out_fds = match reply {
            Ok((body, fds)) => {
                resp.i32(0);
                resp.bytes(&body);
                fds
            }
            Err(errno) => {
                resp.i32(errno);
                resp.bytes(&[]);
                Vec::new()
            }
        };
        let raw_fds = protocol::raw_fds(&out_fds);
        if protocol::send_frame(sock, &resp.finish(), &raw_fds).is_err() {
            break;
        }
    }

    // Automatic crash cleanup: if a FUSE daemon crashed without closing `/dev/fuse`,
    // immediately abort its sessions and wake all waiting VFS clients with `-ENOTCONN`.
    for session_id in conn_sessions {
        state.release_session(session_id, true);
    }
    for handle_id in conn_handles {
        let _ = state.close_handle(handle_id);
    }
}

/// Companion multi-process FUSE 7.45–7.48 broker server hosted inside `wc-hl-manager`.
pub struct FuseBrokerServer {
    socket_path: PathBuf,
    state: Arc<BrokerState>,
    stop: Arc<AtomicBool>,
    accept_thread: Option<JoinHandle<()>>,
}

impl FuseBrokerServer {
    /// Start the FUSE broker listening on `<manager_socket>.fuse` (or `HL_FUSE_SOCKET`).
    pub fn start(manager_socket: &Path) -> io::Result<Self> {
        let socket_path = fuse_socket_path(manager_socket);
        Self::start_at(socket_path, Arc::new(FuseBroker::new()))
    }

    /// Start the FUSE broker at an explicit socket path with a shared `Arc<FuseBroker>`.
    pub fn start_at(socket_path: PathBuf, broker: Arc<FuseBroker>) -> io::Result<Self> {
        if let Some(parent) = socket_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let _ = fs::remove_file(&socket_path);
        let listener = UnixListener::bind(&socket_path)?;
        fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600))?;
        listener.set_nonblocking(true)?;

        // SAFETY: geteuid has no preconditions.
        let expected_uid = unsafe { libc::geteuid() };
        let state = Arc::new(BrokerState::new(broker));
        let stop = Arc::new(AtomicBool::new(false));
        let accept_state = Arc::clone(&state);
        let accept_stop = Arc::clone(&stop);

        let accept_thread = thread::Builder::new()
            .name("wc-fuse-broker".into())
            .spawn(move || {
                while !accept_stop.load(Ordering::Acquire) {
                    let mut entries = [wc_unix_ipc::PollEntry::new(listener.as_fd(), libc::POLLIN)];
                    match wc_unix_ipc::poll_fds(&mut entries, -1) {
                        Ok(0) => continue,
                        Ok(_) => {
                            if accept_stop.load(Ordering::Acquire) {
                                break;
                            }
                            loop {
                                match listener.accept() {
                                    Ok((stream, _)) => {
                                        let st = Arc::clone(&accept_state);
                                        let _ = thread::Builder::new()
                                            .name("wc-fuse-client".into())
                                            .spawn(move || handle_client(stream, st, expected_uid));
                                    }
                                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                                    Err(_) => break,
                                }
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(_) => break,
                    }
                }
            })?;

        Ok(Self {
            socket_path,
            state,
            stop,
            accept_thread: Some(accept_thread),
        })
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn broker(&self) -> &Arc<FuseBroker> {
        &self.state.broker
    }

    pub fn stop(mut self) {
        self.stop_inner();
    }

    fn stop_inner(&mut self) {
        self.stop.store(true, Ordering::Release);
        self.state.abort_all();
        // Nudge the listener so poll wakes immediately if blocked.
        let _ = UnixStream::connect(&self.socket_path);
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
        let _ = fs::remove_file(&self.socket_path);
    }
}

impl Drop for FuseBrokerServer {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

// ---------------------------------------------------------------------------
// Typed RPC client (mirrors the exact wire protocol used by `hl_fuse_uring.c`)
// ---------------------------------------------------------------------------

/// Result of `FUSE_RPC_VFS_OPEN`.
#[derive(Debug, Clone)]
pub struct VfsOpenReply {
    pub handle_id: u64,
    pub is_dir: bool,
    pub is_passthrough: bool,
    pub attr: FuseAttr,
}

/// Result of `FUSE_RPC_URING_CMD`.
#[derive(Debug, Clone)]
pub struct UringCmdReply {
    pub qid: u16,
    pub commit_id: u64,
    pub unique: u64,
    pub opcode: u32,
    pub header: abi::FuseUringReqHeader,
    pub payload: Vec<u8>,
}

/// Typed synchronous client for `FuseBrokerServer`.
pub struct FuseBrokerClient {
    stream: UnixStream,
}

impl FuseBrokerClient {
    pub fn connect(socket_path: &Path) -> io::Result<Self> {
        let stream = UnixStream::connect(socket_path)?;
        Ok(Self { stream })
    }

    fn call(
        &mut self,
        payload: &[u8],
        fds: &[i32],
    ) -> Result<(Vec<u8>, Vec<OwnedFd>), i32> {
        let sock = self.stream.as_raw_fd();
        protocol::send_frame(sock, payload, fds).map_err(|_| -libc::EPIPE)?;
        let (resp, out_fds) = protocol::recv_frame(sock).map_err(|_| -libc::EPIPE)?;
        let mut dec = Decoder::new(&resp);
        let status = dec.i32()?;
        let body = dec.bytes()?.to_vec();
        if status != 0 {
            return Err(status);
        }
        Ok((body, out_fds))
    }

    pub fn session_open(&mut self, use_stream: bool) -> Result<(u64, Option<OwnedFd>), i32> {
        let mut enc = Encoder::new();
        enc.u16(FUSE_RPC_SESSION_OPEN);
        enc.u8(u8::from(use_stream));
        let (body, mut fds) = self.call(&enc.finish(), &[])?;
        let mut dec = Decoder::new(&body);
        let session_id = dec.u64()?;
        Ok((session_id, fds.drain(..).next()))
    }

    pub fn session_close(&mut self, session_id: u64) -> Result<(), i32> {
        let mut enc = Encoder::new();
        enc.u16(FUSE_RPC_SESSION_CLOSE);
        enc.u64(session_id);
        let _ = self.call(&enc.finish(), &[])?;
        Ok(())
    }

    pub fn session_clone(&mut self, session_id: u64) -> Result<(u64, Option<OwnedFd>), i32> {
        let mut enc = Encoder::new();
        enc.u16(FUSE_RPC_SESSION_CLONE);
        enc.u64(session_id);
        let (body, mut fds) = self.call(&enc.finish(), &[])?;
        let mut dec = Decoder::new(&body);
        let cloned_id = dec.u64()?;
        Ok((cloned_id, fds.drain(..).next()))
    }

    pub fn mount(
        &mut self,
        session_id: u64,
        target: &str,
        subtype: &str,
        flags: u64,
        sync_init: bool,
    ) -> Result<(), i32> {
        let mut enc = Encoder::new();
        enc.u16(FUSE_RPC_MOUNT);
        enc.u64(session_id);
        enc.str(target);
        enc.str(subtype);
        enc.u64(flags);
        enc.u8(u8::from(sync_init));
        let _ = self.call(&enc.finish(), &[])?;
        Ok(())
    }

    pub fn umount(&mut self, target: &str, flags: i32) -> Result<(), i32> {
        let mut enc = Encoder::new();
        enc.u16(FUSE_RPC_UMOUNT);
        enc.str(target);
        enc.i32(flags);
        let _ = self.call(&enc.finish(), &[])?;
        Ok(())
    }

    pub fn list_mounts(&mut self) -> Result<Vec<String>, i32> {
        let mut enc = Encoder::new();
        enc.u16(FUSE_RPC_LIST_MOUNTS);
        let (body, _) = self.call(&enc.finish(), &[])?;
        let mut dec = Decoder::new(&body);
        dec.str_list()
    }

    pub fn sync_init(&mut self, session_id: u64, timeout_ms: u32) -> Result<NegotiatedSession, i32> {
        let mut enc = Encoder::new();
        enc.u16(FUSE_RPC_SYNC_INIT);
        enc.u64(session_id);
        enc.u32(timeout_ms);
        let (body, _) = self.call(&enc.finish(), &[])?;
        let mut dec = Decoder::new(&body);
        let major = dec.u32()?;
        let minor = dec.u32()?;
        let caps = abi::FuseCapabilities(dec.u64()?);
        let max_write = dec.u32()?;
        let max_readahead = dec.u32()?;
        let max_pages = dec.u16()?;
        let max_stack_depth = dec.u32()?;
        Ok(NegotiatedSession {
            major,
            minor,
            capabilities: caps,
            max_readahead,
            max_write,
            max_pages,
            time_gran: 1,
            max_stack_depth,
            request_timeout: 0,
            no_open_support: caps.contains(abi::FUSE_NO_OPEN_SUPPORT),
            no_opendir_support: caps.contains(abi::FUSE_NO_OPENDIR_SUPPORT),
            writeback_cache: caps.contains(abi::FUSE_WRITEBACK_CACHE),
            cache_symlinks: caps.contains(abi::FUSE_CACHE_SYMLINKS),
            do_readdirplus: caps.contains(abi::FUSE_DO_READDIRPLUS),
            readdirplus_auto: caps.contains(abi::FUSE_READDIRPLUS_AUTO),
            passthrough: caps.contains(abi::FUSE_PASSTHROUGH),
            passthrough_v2: minor >= 47 && caps.contains(abi::FUSE_PASSTHROUGH_V2),
            over_io_uring: caps.contains(abi::FUSE_OVER_IO_URING),
            uring_bufpool: minor >= 46 && caps.contains(abi::FUSE_HAS_IO_URING_BUFPOOL),
            uring_zero_copy: minor >= 46 && caps.contains(abi::FUSE_URING_ZERO_COPY),
            has_syncfs: minor >= 34 || caps.contains(abi::FUSE_HAS_SYNCFS),
            per_inode_no_open: minor >= 48 && caps.contains(abi::FUSE_PER_INODE_NO_OPEN),
            open_atomic: minor >= 48,
        })
    }

    pub fn dev_read(&mut self, session_id: u64, max_len: u32) -> Result<Vec<u8>, i32> {
        let mut enc = Encoder::new();
        enc.u16(FUSE_RPC_DEV_READ);
        enc.u64(session_id);
        enc.u32(max_len);
        let (body, _) = self.call(&enc.finish(), &[])?;
        let mut dec = Decoder::new(&body);
        Ok(dec.bytes()?.to_vec())
    }

    pub fn dev_write(&mut self, session_id: u64, data: &[u8]) -> Result<u32, i32> {
        let mut enc = Encoder::new();
        enc.u16(FUSE_RPC_DEV_WRITE);
        enc.u64(session_id);
        enc.bytes(data);
        let (body, _) = self.call(&enc.finish(), &[])?;
        let mut dec = Decoder::new(&body);
        dec.u32()
    }

    pub fn backing_open(&mut self, session_id: u64, fd: i32, flags: u32) -> Result<i32, i32> {
        let mut enc = Encoder::new();
        enc.u16(FUSE_RPC_BACKING_OPEN);
        enc.u64(session_id);
        enc.u32(flags);
        let (body, _) = self.call(&enc.finish(), &[fd])?;
        let mut dec = Decoder::new(&body);
        dec.i32()
    }

    pub fn backing_create(
        &mut self,
        session_id: u64,
        fd: i32,
        flags: u32,
        stack_depth: u32,
    ) -> Result<i32, i32> {
        let mut enc = Encoder::new();
        enc.u16(FUSE_RPC_BACKING_CREATE);
        enc.u64(session_id);
        enc.u32(flags);
        enc.u32(stack_depth);
        let (body, _) = self.call(&enc.finish(), &[fd])?;
        let mut dec = Decoder::new(&body);
        dec.i32()
    }

    pub fn backing_close(&mut self, session_id: u64, backing_id: i32) -> Result<(), i32> {
        let mut enc = Encoder::new();
        enc.u16(FUSE_RPC_BACKING_CLOSE);
        enc.u64(session_id);
        enc.i32(backing_id);
        let _ = self.call(&enc.finish(), &[])?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn uring_cmd(
        &mut self,
        session_id: u64,
        cmd: abi::FuseIoUringCmd,
        qid: u16,
        commit_id: u64,
        flags: u64,
        header: &abi::FuseUringReqHeader,
        payload: &[u8],
    ) -> Result<UringCmdReply, i32> {
        let mut hdr_bytes = Vec::with_capacity(abi::FuseUringReqHeader::SIZE);
        header.encode_into(&mut hdr_bytes);
        let mut enc = Encoder::new();
        enc.u16(FUSE_RPC_URING_CMD);
        enc.u64(session_id);
        enc.u32(cmd as u32);
        enc.u16(qid);
        enc.u64(commit_id);
        enc.u64(flags);
        enc.bytes(&hdr_bytes);
        enc.bytes(payload);
        let (body, _) = self.call(&enc.finish(), &[])?;
        let mut dec = Decoder::new(&body);
        let out_qid = dec.u16()?;
        let out_commit_id = dec.u64()?;
        let unique = dec.u64()?;
        let opcode = dec.u32()?;
        let out_hdr_bytes = dec.bytes()?;
        let out_payload = dec.bytes()?.to_vec();
        let out_header = abi::FuseUringReqHeader::decode(out_hdr_bytes).map_err(|_| -libc::EPROTO)?;
        Ok(UringCmdReply {
            qid: out_qid,
            commit_id: out_commit_id,
            unique,
            opcode,
            header: out_header,
            payload: out_payload,
        })
    }

    pub fn uring_commit_only(
        &mut self,
        session_id: u64,
        qid: u16,
        commit_id: u64,
        header: &abi::FuseUringReqHeader,
        payload: &[u8],
    ) -> Result<(), i32> {
        let mut hdr_bytes = Vec::with_capacity(abi::FuseUringReqHeader::SIZE);
        header.encode_into(&mut hdr_bytes);
        let mut enc = Encoder::new();
        enc.u16(FUSE_RPC_URING_COMMIT_ONLY);
        enc.u64(session_id);
        enc.u16(qid);
        enc.u64(commit_id);
        enc.bytes(&hdr_bytes);
        enc.bytes(payload);
        let _ = self.call(&enc.finish(), &[])?;
        Ok(())
    }

    pub fn metrics(&mut self, session_id: u64) -> Result<RoundTripSnapshot, i32> {
        let mut enc = Encoder::new();
        enc.u16(FUSE_RPC_METRICS);
        enc.u64(session_id);
        let (body, _) = self.call(&enc.finish(), &[])?;
        let mut dec = Decoder::new(&body);
        Ok(RoundTripSnapshot {
            total_daemon_requests: dec.u64()?,
            classic_requests: dec.u64()?,
            uring_requests: dec.u64()?,
            uring_register_calls: dec.u64()?,
            uring_commit_and_fetch_calls: dec.u64()?,
            uring_add_queue_calls: dec.u64()?,
            uring_zero_copy_ops: dec.u64()?,
            notifications_received: dec.u64()?,
            passthrough_ops: dec.u64()?,
            cache_hits: dec.u64()?,
            no_open_skips: dec.u64()?,
            open_atomic_calls: dec.u64()?,
            writeback_buffered_writes: dec.u64()?,
        })
    }

    pub fn vfs_resolve(&mut self, path: &str) -> Result<bool, i32> {
        let mut enc = Encoder::new();
        enc.u16(FUSE_RPC_VFS_RESOLVE);
        enc.str(path);
        let (body, _) = self.call(&enc.finish(), &[])?;
        let mut dec = Decoder::new(&body);
        Ok(dec.u8()? != 0)
    }

    pub fn vfs_stat(&mut self, path: &str, follow_symlinks: bool) -> Result<FuseAttr, i32> {
        let mut enc = Encoder::new();
        enc.u16(FUSE_RPC_VFS_STAT);
        enc.str(path);
        enc.u8(u8::from(follow_symlinks));
        let (body, _) = self.call(&enc.finish(), &[])?;
        let mut dec = Decoder::new(&body);
        decode_attr(&mut dec)
    }

    pub fn vfs_open(
        &mut self,
        path: &str,
        flags: u32,
        mode: u32,
        umask: u32,
    ) -> Result<VfsOpenReply, i32> {
        let mut enc = Encoder::new();
        enc.u16(FUSE_RPC_VFS_OPEN);
        enc.str(path);
        enc.u32(flags);
        enc.u32(mode);
        enc.u32(umask);
        let (body, _) = self.call(&enc.finish(), &[])?;
        let mut dec = Decoder::new(&body);
        let handle_id = dec.u64()?;
        let is_dir = dec.u8()? != 0;
        let is_passthrough = dec.u8()? != 0;
        let attr = decode_attr(&mut dec)?;
        Ok(VfsOpenReply {
            handle_id,
            is_dir,
            is_passthrough,
            attr,
        })
    }

    pub fn vfs_read(
        &mut self,
        handle_id: u64,
        offset: u64,
        size: u32,
        use_cursor: bool,
    ) -> Result<Vec<u8>, i32> {
        let mut enc = Encoder::new();
        enc.u16(FUSE_RPC_VFS_READ);
        enc.u64(handle_id);
        enc.u64(offset);
        enc.u32(size);
        enc.u8(u8::from(use_cursor));
        let (body, _) = self.call(&enc.finish(), &[])?;
        let mut dec = Decoder::new(&body);
        Ok(dec.bytes()?.to_vec())
    }

    pub fn vfs_write(
        &mut self,
        handle_id: u64,
        offset: u64,
        use_cursor: bool,
        data: &[u8],
    ) -> Result<u32, i32> {
        let mut enc = Encoder::new();
        enc.u16(FUSE_RPC_VFS_WRITE);
        enc.u64(handle_id);
        enc.u64(offset);
        enc.u8(u8::from(use_cursor));
        enc.bytes(data);
        let (body, _) = self.call(&enc.finish(), &[])?;
        let mut dec = Decoder::new(&body);
        dec.u32()
    }

    pub fn vfs_lseek(&mut self, handle_id: u64, offset: i64, whence: u32) -> Result<u64, i32> {
        let mut enc = Encoder::new();
        enc.u16(FUSE_RPC_VFS_LSEEK);
        enc.u64(handle_id);
        enc.u64(offset as u64);
        enc.u32(whence);
        let (body, _) = self.call(&enc.finish(), &[])?;
        let mut dec = Decoder::new(&body);
        dec.u64()
    }

    pub fn vfs_fstat(&mut self, handle_id: u64) -> Result<FuseAttr, i32> {
        let mut enc = Encoder::new();
        enc.u16(FUSE_RPC_VFS_FSTAT);
        enc.u64(handle_id);
        let (body, _) = self.call(&enc.finish(), &[])?;
        let mut dec = Decoder::new(&body);
        decode_attr(&mut dec)
    }

    pub fn vfs_fsync(&mut self, handle_id: u64, datasync: bool) -> Result<(), i32> {
        let mut enc = Encoder::new();
        enc.u16(FUSE_RPC_VFS_FSYNC);
        enc.u64(handle_id);
        enc.u8(u8::from(datasync));
        let _ = self.call(&enc.finish(), &[])?;
        Ok(())
    }

    pub fn vfs_close(&mut self, handle_id: u64) -> Result<(), i32> {
        let mut enc = Encoder::new();
        enc.u16(FUSE_RPC_VFS_CLOSE);
        enc.u64(handle_id);
        let _ = self.call(&enc.finish(), &[])?;
        Ok(())
    }

    pub fn vfs_readdir(
        &mut self,
        handle_id: u64,
        offset: u64,
        max_bytes: u32,
        use_cursor: bool,
    ) -> Result<Vec<DirEntry>, i32> {
        let mut enc = Encoder::new();
        enc.u16(FUSE_RPC_VFS_READDIR);
        enc.u64(handle_id);
        enc.u64(offset);
        enc.u32(max_bytes);
        enc.u8(u8::from(use_cursor));
        let (body, _) = self.call(&enc.finish(), &[])?;
        let mut dec = Decoder::new(&body);
        let n = dec.u32()? as usize;
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            let ino = dec.u64()?;
            let off = dec.u64()?;
            let entry_type = dec.u32()?;
            let name = dec.str()?;
            out.push(DirEntry {
                ino,
                off,
                entry_type,
                name,
                attr: None,
            });
        }
        Ok(out)
    }

    pub fn vfs_mkdir(&mut self, path: &str, mode: u32, umask: u32) -> Result<FuseAttr, i32> {
        let mut enc = Encoder::new();
        enc.u16(FUSE_RPC_VFS_MKDIR);
        enc.str(path);
        enc.u32(mode);
        enc.u32(umask);
        let (body, _) = self.call(&enc.finish(), &[])?;
        let mut dec = Decoder::new(&body);
        decode_attr(&mut dec)
    }

    pub fn vfs_unlink(&mut self, path: &str, is_rmdir: bool) -> Result<(), i32> {
        let mut enc = Encoder::new();
        enc.u16(FUSE_RPC_VFS_UNLINK);
        enc.str(path);
        enc.u8(u8::from(is_rmdir));
        let _ = self.call(&enc.finish(), &[])?;
        Ok(())
    }

    pub fn vfs_rename(&mut self, old_path: &str, new_path: &str, flags: u32) -> Result<(), i32> {
        let mut enc = Encoder::new();
        enc.u16(FUSE_RPC_VFS_RENAME);
        enc.str(old_path);
        enc.str(new_path);
        enc.u32(flags);
        let _ = self.call(&enc.finish(), &[])?;
        Ok(())
    }

    pub fn vfs_symlink(&mut self, target: &str, link_path: &str) -> Result<FuseAttr, i32> {
        let mut enc = Encoder::new();
        enc.u16(FUSE_RPC_VFS_SYMLINK);
        enc.str(target);
        enc.str(link_path);
        let (body, _) = self.call(&enc.finish(), &[])?;
        let mut dec = Decoder::new(&body);
        decode_attr(&mut dec)
    }

    pub fn vfs_readlink(&mut self, path: &str) -> Result<String, i32> {
        let mut enc = Encoder::new();
        enc.u16(FUSE_RPC_VFS_READLINK);
        enc.str(path);
        let (body, _) = self.call(&enc.finish(), &[])?;
        let mut dec = Decoder::new(&body);
        dec.str()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::sync::atomic::AtomicU64;

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

    fn temp_sock(tag: &str) -> (PathBuf, PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "wc-fuse-mgr-{tag}-{}-{}",
            std::process::id(),
            TEST_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("mgr.sock.fuse");
        (dir, sock)
    }

    fn build_reply(unique: u64, error: i32, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(abi::FuseOutHeader::SIZE + body.len());
        abi::FuseOutHeader {
            len: (abi::FuseOutHeader::SIZE + body.len()) as u32,
            error,
            unique,
        }
        .encode_into(&mut out);
        out.extend_from_slice(body);
        out
    }

    fn init_out_748(caps: u64) -> Vec<u8> {
        let (flags, flags2) = abi::FuseCapabilities(caps).to_wire();
        abi::FuseInitOut {
            major: abi::FUSE_KERNEL_VERSION,
            minor: abi::FUSE_KERNEL_MINOR_VERSION,
            max_readahead: 128 * 1024,
            flags,
            max_background: 16,
            congestion_threshold: 12,
            max_write: 128 * 1024,
            time_gran: 1,
            max_pages: 32,
            map_alignment: 0,
            flags2,
            max_stack_depth: 2,
            request_timeout: 0,
            unused: [0; 11],
        }
        .to_bytes()
    }

    fn file_attr(ino: u64, size: u64) -> FuseAttr {
        FuseAttr {
            ino,
            size,
            blocks: size.div_ceil(512),
            mode: 0o100644,
            nlink: 1,
            blksize: 4096,
            ..Default::default()
        }
    }

    fn dir_attr(ino: u64) -> FuseAttr {
        FuseAttr {
            ino,
            size: 4096,
            blocks: 8,
            mode: S_IFDIR | 0o755,
            nlink: 2,
            blksize: 4096,
            ..Default::default()
        }
    }

    fn read_stream_packet(rx: &mut UnixStream) -> io::Result<Vec<u8>> {
        let mut len_buf = [0u8; 4];
        rx.read_exact(&mut len_buf)?;
        let len = u32::from_le_bytes(len_buf) as usize;
        if len == 0 {
            return Err(io::Error::new(io::ErrorKind::ConnectionAborted, "aborted"));
        }
        let mut pkt = vec![0u8; len];
        rx.read_exact(&mut pkt)?;
        Ok(pkt)
    }

    #[test]
    fn multi_client_dev_fuse_init_passthrough_and_readdirplus_cache() {
        let (dir, sock) = temp_sock("multi-pt");
        let server = FuseBrokerServer::start_at(sock.clone(), Arc::new(FuseBroker::new())).unwrap();

        // Backing host file for FUSE_PASSTHROUGH (0 round-trips on read/write!).
        let backing_path = dir.join("backing.bin");
        fs::write(&backing_path, b"hello passthrough world!").unwrap();
        let backing_file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&backing_path)
            .unwrap();

        // Daemon connects, opens `/dev/fuse` with stream fd, mounts `/mnt/fuse`.
        let mut daemon_ctl = FuseBrokerClient::connect(&sock).unwrap();
        let (session_id, rx_fd) = daemon_ctl.session_open(true).unwrap();
        let mut rx_stream = UnixStream::from(rx_fd.unwrap());

        let backing_id = daemon_ctl
            .backing_open(session_id, backing_file.as_raw_fd(), 0)
            .unwrap();
        assert!(backing_id > 0);

        // Async mount queues FUSE_INIT without deadlocking the single-threaded daemon.
        daemon_ctl
            .mount(session_id, "/mnt/fuse", "fuse.test", 0, false)
            .unwrap();
        assert_eq!(daemon_ctl.list_mounts().unwrap(), vec!["/mnt/fuse"]);

        let sock_for_daemon = sock.clone();
        let daemon_thread = thread::spawn(move || {
            let mut wr = FuseBrokerClient::connect(&sock_for_daemon).unwrap();
            let mut open_count = 0usize;
            let mut read_count = 0usize;
            while let Ok(pkt) = read_stream_packet(&mut rx_stream) {
                let hdr = abi::FuseInHeader::decode(&pkt[..abi::FuseInHeader::SIZE]).unwrap();
                let body = &pkt[abi::FuseInHeader::SIZE..];
                match abi::FuseOpcode::from_u32(hdr.opcode) {
                    Some(abi::FuseOpcode::Init) => {
                        let caps = abi::FUSE_INIT_EXT
                            | abi::FUSE_PASSTHROUGH
                            | abi::FUSE_PASSTHROUGH_V2
                            | abi::FUSE_DO_READDIRPLUS
                            | abi::FUSE_READDIRPLUS_AUTO
                            | abi::FUSE_NO_OPENDIR_SUPPORT
                            | abi::FUSE_CACHE_SYMLINKS
                            | abi::FUSE_ABORT_ERROR;
                        let reply = build_reply(hdr.unique, 0, &init_out_748(caps));
                        wr.dev_write(session_id, &reply).unwrap();
                    }
                    Some(abi::FuseOpcode::Getattr) => {
                        let attr = if hdr.nodeid == abi::FUSE_ROOT_ID {
                            dir_attr(abi::FUSE_ROOT_ID)
                        } else {
                            file_attr(hdr.nodeid, 24)
                        };
                        let out = abi::FuseAttrOut {
                            attr_valid: 60,
                            attr_valid_nsec: 0,
                            dummy: 0,
                            attr,
                        };
                        wr.dev_write(session_id, &build_reply(hdr.unique, 0, &out.to_bytes()))
                            .unwrap();
                    }
                    Some(abi::FuseOpcode::Readdirplus) => {
                        let req = abi::FuseReadIn::decode(body).unwrap();
                        let mut dir_bytes = Vec::new();
                        if req.offset == 0 {
                            let entry = abi::FuseEntryOut {
                                nodeid: 2,
                                generation: 1,
                                entry_valid: 60,
                                attr_valid: 60,
                                entry_valid_nsec: 0,
                                attr_valid_nsec: 0,
                                attr: file_attr(2, 24),
                            };
                            abi::encode_direntplus_record(
                                &mut dir_bytes,
                                entry,
                                1,
                                8, // DT_REG
                                "hello.txt",
                            );
                        }
                        wr.dev_write(session_id, &build_reply(hdr.unique, 0, &dir_bytes))
                            .unwrap();
                    }
                    Some(abi::FuseOpcode::Open) => {
                        open_count += 1;
                        let out = abi::FuseOpenOut {
                            fh: 42,
                            open_flags: abi::FOPEN_PASSTHROUGH,
                            backing_id,
                        };
                        wr.dev_write(session_id, &build_reply(hdr.unique, 0, &out.to_bytes()))
                            .unwrap();
                    }
                    Some(abi::FuseOpcode::Read) => {
                        read_count += 1;
                        wr.dev_write(session_id, &build_reply(hdr.unique, -libc::EIO, &[]))
                            .unwrap();
                    }
                    Some(abi::FuseOpcode::Release) => {
                        wr.dev_write(session_id, &build_reply(hdr.unique, 0, &[]))
                            .unwrap();
                    }
                    Some(abi::FuseOpcode::Destroy) => {
                        let _ = wr.dev_write(session_id, &build_reply(hdr.unique, 0, &[]));
                        break;
                    }
                    _ => {
                        let _ = wr.dev_write(session_id, &build_reply(hdr.unique, -libc::ENOSYS, &[]));
                    }
                }
            }
            (open_count, read_count)
        });

        // Wait for INIT 7.45-7.48 negotiation.
        let neg = daemon_ctl.sync_init(session_id, 3000).unwrap();
        assert_eq!(neg.major, 7);
        assert_eq!(neg.minor, 48);
        assert!(neg.passthrough);
        assert!(neg.passthrough_v2);
        assert!(neg.readdirplus_auto);
        assert!(neg.no_opendir_support);

        // Separate client process #2 opens `/mnt/fuse`, runs READDIRPLUS, then opens & reads
        // `/mnt/fuse/hello.txt` via zero-roundtrip FUSE_PASSTHROUGH + cached lookup!
        let mut client2 = FuseBrokerClient::connect(&sock).unwrap();
        assert!(client2.vfs_resolve("/mnt/fuse/hello.txt").unwrap());
        assert!(!client2.vfs_resolve("/etc/passwd").unwrap());

        let dir_open = client2
            .vfs_open("/mnt/fuse", LINUX_O_DIRECTORY, 0, 0)
            .unwrap();
        assert!(dir_open.is_dir);
        let entries = client2
            .vfs_readdir(dir_open.handle_id, 0, 4096, true)
            .unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "hello.txt");
        client2.vfs_close(dir_open.handle_id).unwrap();

        // Lookup of `/mnt/fuse/hello.txt` hits the READDIRPLUS dentry+attr cache (0 LOOKUPs!).
        let st = client2.vfs_stat("/mnt/fuse/hello.txt", true).unwrap();
        assert_eq!(st.ino, 2);
        assert_eq!(st.size, 24);

        let f = client2
            .vfs_open("/mnt/fuse/hello.txt", LINUX_O_RDWR, 0, 0)
            .unwrap();
        assert!(f.is_passthrough);

        // Passthrough reads & writes hit the real host backing file with 0 FUSE_READ/WRITE ops!
        let data = client2.vfs_read(f.handle_id, 0, 64, true).unwrap();
        assert_eq!(&data, b"hello passthrough world!");
        let w = client2
            .vfs_write(f.handle_id, 6, false, b"HYPERLINUX!")
            .unwrap();
        assert_eq!(w, 11);
        let data2 = client2.vfs_read(f.handle_id, 0, 24, false).unwrap();
        assert_eq!(&data2, b"hello HYPERLINUX! world!");
        client2.vfs_fsync(f.handle_id, true).unwrap();
        client2.vfs_close(f.handle_id).unwrap();

        let snap = daemon_ctl.metrics(session_id).unwrap();
        assert!(snap.passthrough_ops >= 4);
        assert!(snap.cache_hits >= 2);
        assert!(snap.no_open_skips >= 1);

        // Clean umount2.
        daemon_ctl.umount("/mnt/fuse", 0).unwrap();
        assert!(daemon_ctl.list_mounts().unwrap().is_empty());

        let (open_count, read_count) = daemon_thread.join().unwrap();
        assert_eq!(open_count, 1);
        assert_eq!(read_count, 0, "passthrough must perform 0 FUSE_READ round-trips");

        daemon_ctl.backing_close(session_id, backing_id).unwrap();
        daemon_ctl.session_close(session_id).unwrap();
        server.stop();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fuse_over_io_uring_add_queue_register_and_commit_and_fetch() {
        let (dir, sock) = temp_sock("uring");
        let server = FuseBrokerServer::start_at(sock.clone(), Arc::new(FuseBroker::new())).unwrap();

        let mut daemon_ctl = FuseBrokerClient::connect(&sock).unwrap();
        let (session_id, _) = daemon_ctl.session_open(false).unwrap();
        daemon_ctl
            .mount(session_id, "/mnt/uring", "fuse.uring", 0, false)
            .unwrap();

        // Complete FUSE_INIT over classic channel advertising FUSE_OVER_IO_URING + NO_OPEN.
        let init_pkt = daemon_ctl.dev_read(session_id, 65536).unwrap();
        let init_hdr = abi::FuseInHeader::decode(&init_pkt[..abi::FuseInHeader::SIZE]).unwrap();
        assert_eq!(init_hdr.opcode, abi::FuseOpcode::Init as u32);
        let caps = abi::FUSE_INIT_EXT
            | abi::FUSE_OVER_IO_URING
            | abi::FUSE_NO_OPEN_SUPPORT
            | abi::FUSE_CACHE_SYMLINKS;
        daemon_ctl
            .dev_write(session_id, &build_reply(init_hdr.unique, 0, &init_out_748(caps)))
            .unwrap();
        let neg = daemon_ctl.sync_init(session_id, 3000).unwrap();
        assert!(neg.over_io_uring);
        assert!(neg.no_open_support);

        // Add queue 0 via FUSE_IO_URING_CMD_ADD_QUEUE.
        let add_reply = daemon_ctl
            .uring_cmd(
                session_id,
                abi::FuseIoUringCmd::AddQueue,
                0,
                0,
                0,
                &abi::FuseUringReqHeader::default(),
                &[],
            )
            .unwrap();
        assert_eq!(add_reply.qid, 0);

        // Spawn a FUSE_OVER_IO_URING worker loop using REGISTER then single-step COMMIT_AND_FETCH!
        let sock_worker = sock.clone();
        let worker = thread::spawn(move || {
            let mut c = FuseBrokerClient::connect(&sock_worker).unwrap();
            let mut reply = match c.uring_cmd(
                session_id,
                abi::FuseIoUringCmd::Register,
                0,
                0,
                0,
                &abi::FuseUringReqHeader::default(),
                &[],
            ) {
                Ok(r) => r,
                Err(_) => return,
            };

            loop {
                let mut hdr = abi::FuseUringReqHeader::default();
                let mut out_payload = Vec::new();
                match abi::FuseOpcode::from_u32(reply.opcode) {
                    Some(abi::FuseOpcode::Lookup) => {
                        let entry = abi::FuseEntryOut {
                            nodeid: 10,
                            generation: 1,
                            entry_valid: 60,
                            attr_valid: 60,
                            entry_valid_nsec: 0,
                            attr_valid_nsec: 0,
                            attr: file_attr(10, 13),
                        };
                        let eb = entry.to_bytes();
                        hdr.set_out_header(&abi::FuseOutHeader {
                            len: (abi::FuseOutHeader::SIZE + eb.len()) as u32,
                            error: 0,
                            unique: reply.unique,
                        });
                        hdr.ring_ent_in_out.payload_sz = eb.len() as u32;
                        out_payload = eb;
                    }
                    Some(abi::FuseOpcode::Read) => {
                        let data = b"uring payload";
                        hdr.set_out_header(&abi::FuseOutHeader {
                            len: (abi::FuseOutHeader::SIZE + data.len()) as u32,
                            error: 0,
                            unique: reply.unique,
                        });
                        hdr.ring_ent_in_out.payload_sz = data.len() as u32;
                        out_payload = data.to_vec();
                    }
                    Some(abi::FuseOpcode::Readlink) => {
                        let target = b"/usr/bin/target";
                        hdr.set_out_header(&abi::FuseOutHeader {
                            len: (abi::FuseOutHeader::SIZE + target.len()) as u32,
                            error: 0,
                            unique: reply.unique,
                        });
                        hdr.ring_ent_in_out.payload_sz = target.len() as u32;
                        out_payload = target.to_vec();
                    }
                    Some(abi::FuseOpcode::Destroy) => {
                        hdr.set_out_header(&abi::FuseOutHeader {
                            len: abi::FuseOutHeader::SIZE as u32,
                            error: 0,
                            unique: reply.unique,
                        });
                        let _ = c.uring_commit_only(session_id, 0, reply.commit_id, &hdr, &[]);
                        return;
                    }
                    _ => {
                        hdr.set_out_header(&abi::FuseOutHeader {
                            len: abi::FuseOutHeader::SIZE as u32,
                            error: -libc::ENOSYS,
                            unique: reply.unique,
                        });
                    }
                }

                match c.uring_cmd(
                    session_id,
                    abi::FuseIoUringCmd::CommitAndFetch,
                    0,
                    reply.commit_id,
                    0,
                    &hdr,
                    &out_payload,
                ) {
                    Ok(next) => reply = next,
                    Err(_) => return,
                }
            }
        });

        // Client performs lookup + open (0 round-trips via NO_OPEN!) + read + readlink twice (2nd cached!).
        let mut client = FuseBrokerClient::connect(&sock).unwrap();
        let f = client.vfs_open("/mnt/uring/data.txt", 0, 0, 0).unwrap();
        let data = client.vfs_read(f.handle_id, 0, 64, true).unwrap();
        assert_eq!(&data, b"uring payload");
        client.vfs_close(f.handle_id).unwrap();

        assert_eq!(
            client.vfs_readlink("/mnt/uring/data.txt").unwrap(),
            "/usr/bin/target"
        );
        assert_eq!(
            client.vfs_readlink("/mnt/uring/data.txt").unwrap(),
            "/usr/bin/target"
        );

        let snap = daemon_ctl.metrics(session_id).unwrap();
        assert!(snap.uring_requests >= 3);
        assert_eq!(snap.uring_add_queue_calls, 1);
        assert_eq!(snap.uring_register_calls, 1);
        assert!(snap.uring_commit_and_fetch_calls >= 3);
        assert!(snap.no_open_skips >= 1);
        assert!(snap.cache_hits >= 2);

        daemon_ctl.umount("/mnt/uring", MNT_DETACH).unwrap();
        worker.join().unwrap();
        server.stop();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn daemon_crash_disconnect_wakes_blocked_vfs_client_with_enotconn() {
        let (dir, sock) = temp_sock("crash");
        let server = FuseBrokerServer::start_at(sock.clone(), Arc::new(FuseBroker::new())).unwrap();

        let mut daemon = FuseBrokerClient::connect(&sock).unwrap();
        let (session_id, _) = daemon.session_open(false).unwrap();
        daemon
            .mount(session_id, "/mnt/crash", "fuse.crash", 0, false)
            .unwrap();

        // Complete INIT so VFS calls proceed to daemon.
        let init_pkt = daemon.dev_read(session_id, 65536).unwrap();
        let init_hdr = abi::FuseInHeader::decode(&init_pkt[..abi::FuseInHeader::SIZE]).unwrap();
        daemon
            .dev_write(
                session_id,
                &build_reply(init_hdr.unique, 0, &init_out_748(abi::FUSE_INIT_EXT)),
            )
            .unwrap();
        daemon.sync_init(session_id, 3000).unwrap();

        // Client starts a stat() that blocks waiting on the daemon.
        let sock_client = sock.clone();
        let waiter = thread::spawn(move || {
            let mut client = FuseBrokerClient::connect(&sock_client).unwrap();
            client.vfs_stat("/mnt/crash/never_replied", true)
        });

        // Give client a moment to enqueue the LOOKUP request.
        thread::sleep(Duration::from_millis(50));

        // Simulate daemon crash (SIGKILL): simply drop its connection without closing/unmounting!
        drop(daemon);

        // Blocked client MUST wake up promptly with -ENOTCONN, never deadlock!
        let err = waiter.join().unwrap().unwrap_err();
        assert_eq!(err, -libc::ENOTCONN);

        // Mountpoint is automatically cleaned up after daemon crash.
        let mut probe = FuseBrokerClient::connect(&sock).unwrap();
        assert!(probe.list_mounts().unwrap().is_empty());

        server.stop();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn namespace_mutations_and_backing_create_stack_depth_enforced() {
        let (dir, sock) = temp_sock("ns-ops");
        let server = FuseBrokerServer::start_at(sock.clone(), Arc::new(FuseBroker::new())).unwrap();

        let backing_path = dir.join("ptv2.bin");
        fs::write(&backing_path, b"v2").unwrap();
        let backing_file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&backing_path)
            .unwrap();

        let mut daemon_ctl = FuseBrokerClient::connect(&sock).unwrap();
        let (session_id, _) = daemon_ctl.session_open(false).unwrap();
        daemon_ctl
            .mount(session_id, "/mnt/ns", "fuse.ns", 0, false)
            .unwrap();

        // Backing create respects max_stack_depth (default 2): depth 2 ok, depth 3 -> ELOOP.
        let bid = daemon_ctl
            .backing_create(session_id, backing_file.as_raw_fd(), 0, 2)
            .unwrap();
        assert!(bid > 0);
        let err = daemon_ctl
            .backing_create(session_id, backing_file.as_raw_fd(), 0, 3)
            .unwrap_err();
        assert_eq!(err, -libc::ELOOP);
        daemon_ctl.backing_close(session_id, bid).unwrap();

        // Session clone increments refcount and preserves mount until all clones close.
        let (cloned_id, _) = daemon_ctl.session_clone(session_id).unwrap();
        assert_eq!(cloned_id, session_id);
        daemon_ctl.session_close(cloned_id).unwrap();
        assert_eq!(daemon_ctl.list_mounts().unwrap(), vec!["/mnt/ns"]);

        let sock_d = sock.clone();
        let daemon_thread = thread::spawn(move || {
            let mut d = FuseBrokerClient::connect(&sock_d).unwrap();
            while let Ok(pkt) = d.dev_read(session_id, 65536) {
                let hdr = abi::FuseInHeader::decode(&pkt[..abi::FuseInHeader::SIZE]).unwrap();
                match abi::FuseOpcode::from_u32(hdr.opcode) {
                    Some(abi::FuseOpcode::Init) => {
                        let caps = abi::FUSE_INIT_EXT
                            | abi::FUSE_PASSTHROUGH
                            | abi::FUSE_PASSTHROUGH_V2
                            | abi::FUSE_CACHE_SYMLINKS;
                        d.dev_write(session_id, &build_reply(hdr.unique, 0, &init_out_748(caps)))
                            .unwrap();
                    }
                    Some(abi::FuseOpcode::Getattr) => {
                        let out = abi::FuseAttrOut {
                            attr_valid: 60,
                            attr_valid_nsec: 0,
                            dummy: 0,
                            attr: dir_attr(hdr.nodeid),
                        };
                        d.dev_write(session_id, &build_reply(hdr.unique, 0, &out.to_bytes()))
                            .unwrap();
                    }
                    Some(abi::FuseOpcode::Mkdir) => {
                        let out = abi::FuseEntryOut {
                            nodeid: 20,
                            generation: 1,
                            entry_valid: 60,
                            attr_valid: 60,
                            entry_valid_nsec: 0,
                            attr_valid_nsec: 0,
                            attr: dir_attr(20),
                        };
                        d.dev_write(session_id, &build_reply(hdr.unique, 0, &out.to_bytes()))
                            .unwrap();
                    }
                    Some(abi::FuseOpcode::Symlink) => {
                        let out = abi::FuseEntryOut {
                            nodeid: 21,
                            generation: 1,
                            entry_valid: 60,
                            attr_valid: 60,
                            entry_valid_nsec: 0,
                            attr_valid_nsec: 0,
                            attr: FuseAttr {
                                ino: 21,
                                mode: 0o120777,
                                nlink: 1,
                                ..Default::default()
                            },
                        };
                        d.dev_write(session_id, &build_reply(hdr.unique, 0, &out.to_bytes()))
                            .unwrap();
                    }
                    Some(abi::FuseOpcode::Rename2 | abi::FuseOpcode::Rename | abi::FuseOpcode::Unlink | abi::FuseOpcode::Rmdir) => {
                        d.dev_write(session_id, &build_reply(hdr.unique, 0, &[]))
                            .unwrap();
                    }
                    Some(abi::FuseOpcode::Destroy) => {
                        let _ = d.dev_write(session_id, &build_reply(hdr.unique, 0, &[]));
                        break;
                    }
                    _ => {
                        let _ = d.dev_write(session_id, &build_reply(hdr.unique, -libc::ENOSYS, &[]));
                    }
                }
            }
        });

        daemon_ctl.sync_init(session_id, 3000).unwrap();
        let mut client = FuseBrokerClient::connect(&sock).unwrap();
        let d_attr = client.vfs_mkdir("/mnt/ns/sub", 0o755, 0o022).unwrap();
        assert_eq!(d_attr.ino, 20);
        let l_attr = client.vfs_symlink("/bin/sh", "/mnt/ns/link").unwrap();
        assert_eq!(l_attr.ino, 21);
        // Symlink target is cached by FUSE_SYMLINK -> 0 READLINK round-trips!
        assert_eq!(client.vfs_readlink("/mnt/ns/link").unwrap(), "/bin/sh");
        client.vfs_rename("/mnt/ns/link", "/mnt/ns/link2", 0).unwrap();
        client.vfs_unlink("/mnt/ns/link2", false).unwrap();
        client.vfs_unlink("/mnt/ns/sub", true).unwrap();

        daemon_ctl.umount("/mnt/ns", 0).unwrap();
        daemon_thread.join().unwrap();
        daemon_ctl.session_close(session_id).unwrap();
        server.stop();
        let _ = fs::remove_dir_all(&dir);
    }
}
