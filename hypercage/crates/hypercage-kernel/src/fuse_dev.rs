//! Live `/dev/fuse` `VirtualCharDevice` + `FUSE_OVER_IO_URING` guest ring adapter
//! wiring `hypercage-fuse` (ABI 7.45–7.48) directly into `hypercage-kernel`.

use std::any::Any;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use hypercage_abi::errno::{EFAULT, EINVAL, ENOTCONN, ENOTTY};
use hypercage_abi::structs::LinuxStat;
use hypercage_fuse::abi::{
    FuseAttr, FuseIoUringCmd, FuseUringCmdReq, FuseUringReqHeader,
    FUSE_URING_ENT_FLAG_BUFPOOL_SLOT,
};
use hypercage_fuse::{FuseBroker, FuseTransport, FuseVfs, FuseVfsConfig, PassthroughTable};
use hypercage_uring::{IoUringEngine, IoUringSqe, RingMemory};

use crate::virtfs::{VirtualCharDevice, VirtualDeviceFactory};

/// Shared open-handle counter so dropping the final `/dev/fuse` FD aborts its
/// FUSE transport cleanly and wakes all blocked client VFS calls with `ENOTCONN`.
#[derive(Clone)]
pub struct FuseCharDevice {
    transport: Arc<FuseTransport>,
    passthrough: Arc<PassthroughTable>,
    vfs: Arc<FuseVfs>,
    open_handles: Arc<AtomicUsize>,
}

impl FuseCharDevice {
    /// Construct a fresh `/dev/fuse` session handle backed by its own transport,
    /// passthrough backing table, and `FuseVfs` instance.
    pub fn new_session() -> Self {
        let config = FuseVfsConfig::default();
        let transport = Arc::new(FuseTransport::new());
        let passthrough = Arc::new(PassthroughTable::new(config.max_stack_depth));
        let vfs = Arc::new(FuseVfs::new(
            Arc::clone(&transport),
            Arc::clone(&passthrough),
            config,
        ));
        Self {
            transport,
            passthrough,
            vfs,
            open_handles: Arc::new(AtomicUsize::new(1)),
        }
    }

    /// Clone a `/dev/fuse` device handle sharing the same underlying FUSE session
    /// (used for `dup`/`dup2`/`fcntl(F_DUPFD)` and `FUSE_DEV_IOC_CLONE`).
    pub fn clone_session(&self) -> Self {
        self.open_handles.fetch_add(1, Ordering::AcqRel);
        Self {
            transport: Arc::clone(&self.transport),
            passthrough: Arc::clone(&self.passthrough),
            vfs: Arc::clone(&self.vfs),
            open_handles: Arc::clone(&self.open_handles),
        }
    }

    pub fn transport(&self) -> &Arc<FuseTransport> {
        &self.transport
    }

    pub fn passthrough(&self) -> &Arc<PassthroughTable> {
        &self.passthrough
    }

    pub fn vfs(&self) -> &Arc<FuseVfs> {
        &self.vfs
    }
}

impl Drop for FuseCharDevice {
    fn drop(&mut self) {
        if self.open_handles.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.transport.abort();
        }
    }
}

impl VirtualCharDevice for FuseCharDevice {
    fn name(&self) -> &str {
        "fuse"
    }

    fn read(&mut self, buf: &mut [u8]) -> Result<usize, i32> {
        self.transport.dev_read(buf).map_err(|e| e.to_errno())
    }

    fn write(&mut self, data: &[u8]) -> Result<usize, i32> {
        self.transport.dev_write(data).map_err(|e| e.to_errno())
    }

    fn ioctl(&mut self, _req: u64, _arg: u64) -> Result<i64, i32> {
        // Memory-reading ioctls (FUSE_DEV_IOC_BACKING_OPEN/CLOSE/CREATE/CLONE)
        // are intercepted directly in `dispatch::sys_ioctl` with GuestMemory access.
        Err(ENOTTY)
    }

    fn as_any(&self) -> Option<&dyn Any> {
        Some(self)
    }

    fn try_clone_device(&self) -> Option<Box<dyn VirtualCharDevice>> {
        Some(Box::new(self.clone_session()))
    }
}

/// Factory registered at `/dev/fuse` whenever a `FuseBroker` is configured.
pub struct FuseDeviceFactory {
    broker: Arc<FuseBroker>,
}

impl FuseDeviceFactory {
    pub fn new(broker: Arc<FuseBroker>) -> Self {
        Self { broker }
    }

    pub fn broker(&self) -> &Arc<FuseBroker> {
        &self.broker
    }
}

impl VirtualDeviceFactory for FuseDeviceFactory {
    fn open(&self, _flags: i32) -> Result<Box<dyn VirtualCharDevice>, i32> {
        Ok(Box::new(FuseCharDevice::new_session()))
    }
}

/// Parse `fd=<N>` from Linux FUSE `mount(2)` options string (e.g. `"fd=3,rootmode=40000"`).
pub fn parse_fuse_mount_fd(opts: &str) -> Option<i32> {
    for part in opts.split(',') {
        let trimmed = part.trim();
        if let Some(val) = trimmed.strip_prefix("fd=") {
            if let Ok(fd) = val.trim().parse::<i32>() {
                if fd >= 0 {
                    return Some(fd);
                }
            }
        }
    }
    None
}

/// Split a mount-relative path (`"/a/b/c"` or `"/file"`) into `(parent_path, leaf_name)`.
pub fn split_fuse_parent(rel: &str) -> Option<(&str, &str)> {
    let trimmed = rel.trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "/" {
        return None;
    }
    match trimmed.rfind('/') {
        Some(0) => Some(("/", &trimmed[1..])),
        Some(idx) => Some((&trimmed[..idx], &trimmed[idx + 1..])),
        None => Some(("/", trimmed)),
    }
}

/// Convert `hypercage_fuse::FuseAttr` into a Linux x86_64 `LinuxStat`.
pub fn fuse_attr_to_linux_stat(attr: &FuseAttr) -> LinuxStat {
    LinuxStat {
        st_dev: 0x0046_5553, // "FUS" pseudo-device ID
        st_ino: attr.ino,
        st_nlink: u64::from(attr.nlink),
        st_mode: attr.mode,
        st_uid: attr.uid,
        st_gid: attr.gid,
        pad0: 0,
        st_rdev: u64::from(attr.rdev),
        st_size: attr.size as i64,
        st_blksize: i64::from(if attr.blksize == 0 { 4096 } else { attr.blksize }),
        st_blocks: attr.blocks as i64,
        st_atime: attr.atime as i64,
        st_atime_nsec: i64::from(attr.atimensec),
        st_mtime: attr.mtime as i64,
        st_mtime_nsec: i64::from(attr.mtimensec),
        st_ctime: attr.ctime as i64,
        st_ctime_nsec: i64::from(attr.ctimensec),
    }
}

/// Re-export of the full general-purpose `hypercage-uring` engine used for both
/// standard `io_uring` operations and `FUSE_OVER_IO_URING`.
pub type IoUringInstance = IoUringEngine;

/// Execute a single `FUSE_OVER_IO_URING` `IORING_OP_URING_CMD` (`ADD_QUEUE`,
/// `REGISTER`, `COMMIT_AND_FETCH`) against `transport`, reading/writing the guest
/// `FuseUringReqHeader` + payload directly through `RingMemory`.
pub fn exec_fuse_uring_cmd(
    mem: &dyn RingMemory,
    transport: &Arc<FuseTransport>,
    sqe: &IoUringSqe,
) -> i32 {
    let Some(cmd) = FuseIoUringCmd::from_u32(sqe.cmd_op()) else {
        return -EINVAL;
    };

    let cmd_req = if sqe.cmd.len() >= FuseUringCmdReq::SIZE {
        match FuseUringCmdReq::decode(&sqe.cmd[..FuseUringCmdReq::SIZE]) {
            Ok(r) => r,
            Err(_) => return -EINVAL,
        }
    } else {
        FuseUringCmdReq::default()
    };

    if matches!(cmd, FuseIoUringCmd::AddQueue) {
        let mut dummy_hdr = FuseUringReqHeader::default();
        return match transport.uring_cmd(cmd, cmd_req, &mut dummy_hdr, None) {
            Ok(cqe) => i32::from(cqe.qid),
            Err(e) => -e.to_errno(),
        };
    }

    let buf_addr = sqe.addr;
    let buf_len = sqe.len as usize;
    if buf_addr == 0 || buf_len < FuseUringReqHeader::SIZE {
        return -EINVAL;
    }

    let mut hdr_bytes = [0u8; FuseUringReqHeader::SIZE];
    if mem.read_bytes(buf_addr, &mut hdr_bytes).is_err() {
        return -EFAULT;
    }
    let mut req_hdr = match FuseUringReqHeader::decode(&hdr_bytes) {
        Ok(h) => h,
        Err(_) => return -EINVAL,
    };

    let payload_cap = buf_len.saturating_sub(FuseUringReqHeader::SIZE);
    let payload_addr = buf_addr + FuseUringReqHeader::SIZE as u64;
    let mut payload_buf = Vec::new();

    if matches!(cmd, FuseIoUringCmd::CommitAndFetch) {
        let reply_payload_sz = req_hdr.ring_ent_in_out.payload_sz as usize;
        if reply_payload_sz > 0 {
            if reply_payload_sz > payload_cap {
                return -EINVAL;
            }
            payload_buf.resize(reply_payload_sz, 0);
            if mem.read_bytes(payload_addr, &mut payload_buf).is_err() {
                return -EFAULT;
            }
            if (req_hdr.ring_ent_in_out.flags & FUSE_URING_ENT_FLAG_BUFPOOL_SLOT) != 0 {
                if let Some(pool) = transport.buf_pool() {
                    let (slot_id, offset) = req_hdr.ring_ent_in_out.unpack_bufpool_slot();
                    if pool
                        .write_slot(slot_id, offset as usize, &payload_buf)
                        .is_err()
                    {
                        return -EINVAL;
                    }
                }
            }
        }
    }

    let cqe = match transport.uring_cmd(cmd, cmd_req, &mut req_hdr, Some(&mut payload_buf)) {
        Ok(c) => c,
        Err(e) => {
            let code = e.to_errno();
            return if code == 0 { -ENOTCONN } else { -code };
        }
    };

    let mut out_hdr_bytes = Vec::with_capacity(FuseUringReqHeader::SIZE);
    req_hdr.encode_into(&mut out_hdr_bytes);
    if mem.write_bytes(buf_addr, &out_hdr_bytes).is_err() {
        return -EFAULT;
    }

    if let Some(slot_id) = cqe.zero_copy_slot {
        if let Some(pool) = transport.buf_pool() {
            let sz = (req_hdr.ring_ent_in_out.payload_sz as usize).min(payload_cap);
            if sz > 0 {
                if let Ok(slot_bytes) = pool.read_slot(slot_id, 0, sz) {
                    if mem.write_bytes(payload_addr, &slot_bytes).is_err() {
                        return -EFAULT;
                    }
                }
            }
        }
    } else if !payload_buf.is_empty() && payload_cap > 0 {
        let n = payload_buf.len().min(payload_cap);
        if mem.write_bytes(payload_addr, &payload_buf[..n]).is_err() {
            return -EFAULT;
        }
    }

    0
}
