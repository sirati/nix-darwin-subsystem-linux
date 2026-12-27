#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::mem::size_of;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use hypercage_fuse::abi::*;
use hypercage_fuse::errno;
use hypercage_fuse::passthrough::{MemoryBackingFile, PassthroughTable, SEEK_END, SEEK_SET};
use hypercage_fuse::transport::{FuseBufPool, FuseTransport};
use hypercage_fuse::vfs::{FuseBroker, FuseVfs, FuseVfsConfig, O_CREAT};
use hypercage_fuse::{FuseError, FuseResult};

// ===========================================================================
// 1. Exact ABI 7.45 (Linux 7.0 linux/fuse.h) + 7.46-7.48 struct size & layout tests
// ===========================================================================

#[test]
fn test_abi_745_748_struct_sizes_and_wire_layouts() {
    // Exact sizes verified against Linux 7.0 include/linux/fuse.h (ABI 7.45).
    assert_eq!(size_of::<FuseInHeader>(), 40);
    assert_eq!(FuseInHeader::SIZE, 40);

    assert_eq!(size_of::<FuseOutHeader>(), 16);
    assert_eq!(FuseOutHeader::SIZE, 16);

    // `struct fuse_init_in` is 64B payload; full INIT wire request = 40B header + 64B = 104B.
    assert_eq!(size_of::<FuseInitIn>(), 64);
    assert_eq!(FuseInitIn::SIZE, 64);
    assert_eq!(FuseInitIn::WIRE_MESSAGE_SIZE, 104);

    // `struct fuse_init_out` is 64B payload; full INIT wire reply = 16B header + 64B = 80B.
    assert_eq!(size_of::<FuseInitOut>(), 64);
    assert_eq!(FuseInitOut::SIZE, 64);
    assert_eq!(FuseInitOut::WIRE_MESSAGE_SIZE, 80);

    assert_eq!(size_of::<FuseAttr>(), 88);
    assert_eq!(size_of::<FuseSxTime>(), 16);
    assert_eq!(size_of::<FuseStatx>(), 256);
    assert_eq!(size_of::<FuseKstatfs>(), 80);
    assert_eq!(size_of::<FuseStatfsOut>(), 80);
    assert_eq!(size_of::<FuseFileLock>(), 24);
    assert_eq!(size_of::<FuseEntryOut>(), 128);
    assert_eq!(size_of::<FuseForgetIn>(), 8);
    assert_eq!(size_of::<FuseForgetOne>(), 16);
    assert_eq!(size_of::<FuseBatchForgetIn>(), 8);
    assert_eq!(size_of::<FuseGetattrIn>(), 16);
    assert_eq!(size_of::<FuseAttrOut>(), 104);
    assert_eq!(size_of::<FuseStatxIn>(), 24);
    assert_eq!(size_of::<FuseStatxOut>(), 288);
    assert_eq!(size_of::<FuseMknodIn>(), 16);
    assert_eq!(size_of::<FuseMkdirIn>(), 8);
    assert_eq!(size_of::<FuseRenameIn>(), 8);
    assert_eq!(size_of::<FuseRename2In>(), 16);
    assert_eq!(size_of::<FuseLinkIn>(), 8);
    assert_eq!(size_of::<FuseSetattrIn>(), 88);
    assert_eq!(size_of::<FuseOpenIn>(), 8);
    assert_eq!(size_of::<FuseCreateIn>(), 16);
    assert_eq!(size_of::<FuseOpenOut>(), 16);
    assert_eq!(size_of::<FuseReleaseIn>(), 24);
    assert_eq!(size_of::<FuseFlushIn>(), 24);
    assert_eq!(size_of::<FuseReadIn>(), 40);
    assert_eq!(size_of::<FuseWriteIn>(), 40);
    assert_eq!(size_of::<FuseWriteOut>(), 8);
    assert_eq!(size_of::<FuseFsyncIn>(), 16);
    assert_eq!(size_of::<FuseSetxattrIn>(), 16);
    assert_eq!(size_of::<FuseGetxattrIn>(), 8);
    assert_eq!(size_of::<FuseGetxattrOut>(), 8);
    assert_eq!(size_of::<FuseLkIn>(), 48);
    assert_eq!(size_of::<FuseLkOut>(), 24);
    assert_eq!(size_of::<FuseAccessIn>(), 8);
    assert_eq!(size_of::<FuseInterruptIn>(), 8);
    assert_eq!(size_of::<FuseBmapIn>(), 16);
    assert_eq!(size_of::<FuseBmapOut>(), 8);
    assert_eq!(size_of::<FuseIoctlIn>(), 32);
    assert_eq!(size_of::<FuseIoctlIovec>(), 16);
    assert_eq!(size_of::<FuseIoctlOut>(), 16);
    assert_eq!(size_of::<FusePollIn>(), 24);
    assert_eq!(size_of::<FusePollOut>(), 8);
    assert_eq!(size_of::<FuseFallocateIn>(), 32);
    assert_eq!(size_of::<FuseLseekIn>(), 24);
    assert_eq!(size_of::<FuseLseekOut>(), 8);
    assert_eq!(size_of::<FuseCopyFileRangeIn>(), 56);
    assert_eq!(size_of::<FuseCopyFileRangeOut>(), 8);
    assert_eq!(size_of::<FuseSetupmappingIn>(), 40);
    assert_eq!(size_of::<FuseRemovemappingIn>(), 4);
    assert_eq!(size_of::<FuseRemovemappingOne>(), 16);
    assert_eq!(size_of::<FuseSyncfsIn>(), 8);
    assert_eq!(size_of::<FuseBackingMap>(), 16);
    assert_eq!(size_of::<FuseDirent>(), 24);
    assert_eq!(size_of::<FuseDirentplus>(), 152);
    assert_eq!(size_of::<FuseNotifyInvalInodeOut>(), 24);
    assert_eq!(size_of::<FuseNotifyInvalEntryOut>(), 16);
    assert_eq!(size_of::<FuseNotifyDeleteOut>(), 24);
    assert_eq!(size_of::<FuseNotifyStoreOut>(), 24);
    assert_eq!(size_of::<FuseNotifyRetrieveOut>(), 32);
    assert_eq!(size_of::<FuseNotifyRetrieveIn>(), 40);
    assert_eq!(size_of::<FuseNotifyPruneOut>(), 16);

    // FUSE_OVER_IO_URING (7.42-7.48)
    assert_eq!(size_of::<FuseUringEntInOut>(), 32);
    assert_eq!(size_of::<FuseUringReqHeader>(), 288);
    assert_eq!(size_of::<FuseUringCmdReq>(), 24);

    // 7.48 FUSE_OPEN_ATOMIC extension
    assert_eq!(size_of::<FuseOpenAtomicIn>(), 24);
    assert_eq!(size_of::<FuseOpenAtomicOut>(), 144);

    // Linux `/dev/fuse` ioctl numbers (magic = 229 = 0xE5).
    assert_eq!(FUSE_DEV_IOC_CLONE, 0x8004_E500);
    assert_eq!(FUSE_DEV_IOC_BACKING_OPEN, 0x4010_E501);
    assert_eq!(FUSE_DEV_IOC_BACKING_CLOSE, 0x4004_E502);
    assert_eq!(FUSE_DEV_IOC_SYNC_INIT, 0x0000_E503);
    assert_eq!(FUSE_DEV_IOC_BACKING_CREATE, 0x4010_E504);

    // 64-bit capability wire split/combine with FUSE_INIT_EXT.
    let caps = FuseCapabilities::full_748();
    let (flags, flags2) = caps.to_wire();
    assert_ne!(flags & (FUSE_INIT_EXT as u32), 0);
    assert_ne!(flags2, 0);
    let restored = FuseCapabilities::from_wire(flags, flags2);
    assert_eq!(restored, caps);
    assert!(restored.contains(FUSE_PASSTHROUGH));
    assert!(restored.contains(FUSE_OVER_IO_URING));
    assert!(restored.contains(FUSE_REQUEST_TIMEOUT));
    assert!(restored.contains(FUSE_HAS_IO_URING_BUFPOOL));
    assert!(restored.contains(FUSE_URING_ZERO_COPY));
    assert!(restored.contains(FUSE_HAS_SYNCFS));
    assert!(restored.contains(FUSE_PASSTHROUGH_V2));
    assert!(restored.contains(FUSE_PER_INODE_NO_OPEN));

    // Wire encode/decode round-trip check on key structs.
    let init_in = FuseInitIn {
        major: FUSE_KERNEL_VERSION,
        minor: FUSE_KERNEL_MINOR_VERSION,
        max_readahead: 65536,
        flags,
        flags2,
        unused: [0; 11],
    };
    let encoded_in = init_in.to_bytes();
    assert_eq!(encoded_in.len(), 64);
    assert_eq!(FuseInitIn::decode(&encoded_in).unwrap(), init_in);

    let init_out = FuseInitOut {
        major: 7,
        minor: 45,
        max_readahead: 131072,
        flags,
        max_background: 12,
        congestion_threshold: 9,
        max_write: 131072,
        time_gran: 1,
        max_pages: 32,
        map_alignment: 12,
        flags2,
        max_stack_depth: 2,
        request_timeout: 30,
        unused: [0; 11],
    };
    let encoded_out = init_out.to_bytes();
    assert_eq!(encoded_out.len(), 64);
    assert_eq!(FuseInitOut::decode(&encoded_out).unwrap(), init_out);
}

// ===========================================================================
// Reusable in-memory POSIX FUSE daemon harness (supports classic + io_uring + passthrough)
// ===========================================================================

const S_IFDIR: u32 = 0o040000;
const S_IFREG: u32 = 0o100000;
const S_IFLNK: u32 = 0o120000;

struct MemNode {
    attr: FuseAttr,
    generation: u64,
    data: Vec<u8>,
    symlink_target: Option<String>,
    children: HashMap<String, u64>,
    backing_id: Option<i32>,
}

struct DaemonOptions {
    minor: u32,
    caps: FuseCapabilities,
    entry_ttl_secs: u64,
    attr_ttl_secs: u64,
    passthrough_table: Option<Arc<PassthroughTable>>,
    auto_passthrough: bool,
    mark_per_inode_no_open: bool,
    reject_open_atomic_enosys: bool,
    statfs_mode: StatfsMode,
}

#[derive(Clone, Copy)]
enum StatfsMode {
    Full80,
    Compat48,
    Enosys,
}

impl Default for DaemonOptions {
    fn default() -> Self {
        Self {
            minor: 45,
            caps: FuseCapabilities(
                FUSE_ASYNC_READ
                    | FUSE_DO_READDIRPLUS
                    | FUSE_READDIRPLUS_AUTO
                    | FUSE_CACHE_SYMLINKS
                    | FUSE_ABORT_ERROR
                    | FUSE_INIT_EXT,
            ),
            entry_ttl_secs: 60,
            attr_ttl_secs: 60,
            passthrough_table: None,
            auto_passthrough: false,
            mark_per_inode_no_open: false,
            reject_open_atomic_enosys: false,
            statfs_mode: StatfsMode::Full80,
        }
    }
}

struct MemFuseDaemon {
    opts: DaemonOptions,
    next_ino: u64,
    next_fh: u64,
    nodes: HashMap<u64, MemNode>,
    backing_files: HashMap<u64, Arc<MemoryBackingFile>>,
    op_counts: HashMap<u32, u64>,
}

impl MemFuseDaemon {
    fn new(opts: DaemonOptions) -> Self {
        let mut nodes = HashMap::new();
        nodes.insert(
            FUSE_ROOT_ID,
            MemNode {
                attr: FuseAttr {
                    ino: FUSE_ROOT_ID,
                    mode: S_IFDIR | 0o755,
                    nlink: 2,
                    blksize: 4096,
                    ..FuseAttr::default()
                },
                generation: 1,
                data: Vec::new(),
                symlink_target: None,
                children: HashMap::new(),
                backing_id: None,
            },
        );
        Self {
            opts,
            next_ino: 2,
            next_fh: 100,
            nodes,
            backing_files: HashMap::new(),
            op_counts: HashMap::new(),
        }
    }

    fn make_entry_out(&self, ino: u64) -> Option<FuseEntryOut> {
        let n = self.nodes.get(&ino)?;
        Some(FuseEntryOut {
            nodeid: ino,
            generation: n.generation,
            entry_valid: self.opts.entry_ttl_secs,
            attr_valid: self.opts.attr_ttl_secs,
            entry_valid_nsec: 0,
            attr_valid_nsec: 0,
            attr: n.attr,
        })
    }

    fn parse_cstr(bytes: &[u8]) -> &str {
        let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
        std::str::from_utf8(&bytes[..end]).unwrap_or("")
    }

    fn alloc_file_node(&mut self, parent: u64, name: &str, mode: u32) -> FuseResult<u64> {
        let ino = self.next_ino;
        self.next_ino += 1;
        let mut attr_flags = 0u32;
        if self.opts.mark_per_inode_no_open {
            attr_flags |= FUSE_ATTR_NO_OPEN;
        }
        let mut backing_id = None;
        if self.opts.auto_passthrough {
            if let Some(ref pt) = self.opts.passthrough_table {
                let bf = Arc::new(MemoryBackingFile::new());
                let bid = if self.opts.caps.contains(FUSE_PASSTHROUGH_V2) {
                    pt.backing_create(Arc::clone(&bf) as Arc<dyn hypercage_fuse::BackingFile>, 0, 1)?
                } else {
                    pt.backing_open(Arc::clone(&bf) as Arc<dyn hypercage_fuse::BackingFile>, 0)?
                };
                self.backing_files.insert(ino, bf);
                backing_id = Some(bid);
            }
        }
        self.nodes.insert(
            ino,
            MemNode {
                attr: FuseAttr {
                    ino,
                    mode: S_IFREG | (mode & 0o7777),
                    nlink: 1,
                    blksize: 4096,
                    flags: attr_flags,
                    ..FuseAttr::default()
                },
                generation: 1,
                data: Vec::new(),
                symlink_target: None,
                children: HashMap::new(),
                backing_id,
            },
        );
        self.nodes
            .get_mut(&parent)
            .ok_or(FuseError::Errno(errno::ENOENT))?
            .children
            .insert(name.to_owned(), ino);
        Ok(ino)
    }

    /// Handle a single FUSE request and return `(wire_error, reply_payload, should_exit)`.
    fn handle(&mut self, hdr: FuseInHeader, body: &[u8]) -> (i32, Vec<u8>, bool) {
        *self.op_counts.entry(hdr.opcode).or_insert(0) += 1;
        let Some(op) = FuseOpcode::from_u32(hdr.opcode) else {
            return (-errno::ENOSYS, Vec::new(), false);
        };

        match op {
            FuseOpcode::Init => {
                let req = match FuseInitIn::decode(body) {
                    Ok(r) => r,
                    Err(e) => return (e.to_wire_error(), Vec::new(), false),
                };
                let client_caps = FuseCapabilities::from_wire(req.flags, req.flags2);
                let agreed = client_caps.intersect(self.opts.caps);
                let (flags, flags2) = agreed.to_wire();
                let out = FuseInitOut {
                    major: FUSE_KERNEL_VERSION,
                    minor: self.opts.minor.min(req.minor),
                    max_readahead: req.max_readahead,
                    flags,
                    max_background: 16,
                    congestion_threshold: 12,
                    max_write: 131072,
                    time_gran: 1,
                    max_pages: 32,
                    map_alignment: 12,
                    flags2,
                    max_stack_depth: 2,
                    request_timeout: 0,
                    unused: [0; 11],
                };
                (0, out.to_bytes(), false)
            }
            FuseOpcode::Lookup => {
                let name = Self::parse_cstr(body);
                let child_ino = self
                    .nodes
                    .get(&hdr.nodeid)
                    .and_then(|p| p.children.get(name).copied());
                match child_ino.and_then(|id| self.make_entry_out(id)) {
                    Some(entry) => (0, entry.to_bytes(), false),
                    None => (-errno::ENOENT, Vec::new(), false),
                }
            }
            FuseOpcode::Getattr => match self.nodes.get(&hdr.nodeid) {
                Some(n) => {
                    let out = FuseAttrOut {
                        attr_valid: self.opts.attr_ttl_secs,
                        attr_valid_nsec: 0,
                        dummy: 0,
                        attr: n.attr,
                    };
                    (0, out.to_bytes(), false)
                }
                None => (-errno::ENOENT, Vec::new(), false),
            },
            FuseOpcode::Setattr => {
                let req = match FuseSetattrIn::decode(body) {
                    Ok(r) => r,
                    Err(e) => return (e.to_wire_error(), Vec::new(), false),
                };
                let Some(n) = self.nodes.get_mut(&hdr.nodeid) else {
                    return (-errno::ENOENT, Vec::new(), false);
                };
                if (req.valid & FATTR_SIZE) != 0 {
                    n.data.resize(req.size as usize, 0);
                    n.attr.size = req.size;
                }
                if (req.valid & FATTR_MODE) != 0 {
                    n.attr.mode = req.mode;
                }
                let out = FuseAttrOut {
                    attr_valid: self.opts.attr_ttl_secs,
                    attr_valid_nsec: 0,
                    dummy: 0,
                    attr: n.attr,
                };
                (0, out.to_bytes(), false)
            }
            FuseOpcode::Mkdir => {
                let req = match FuseMkdirIn::decode(body) {
                    Ok(r) => r,
                    Err(e) => return (e.to_wire_error(), Vec::new(), false),
                };
                let name = Self::parse_cstr(&body[FuseMkdirIn::SIZE..]);
                let ino = self.next_ino;
                self.next_ino += 1;
                self.nodes.insert(
                    ino,
                    MemNode {
                        attr: FuseAttr {
                            ino,
                            mode: S_IFDIR | (req.mode & 0o7777),
                            nlink: 2,
                            blksize: 4096,
                            ..FuseAttr::default()
                        },
                        generation: 1,
                        data: Vec::new(),
                        symlink_target: None,
                        children: HashMap::new(),
                        backing_id: None,
                    },
                );
                if let Some(p) = self.nodes.get_mut(&hdr.nodeid) {
                    p.children.insert(name.to_owned(), ino);
                }
                (0, self.make_entry_out(ino).unwrap().to_bytes(), false)
            }
            FuseOpcode::Create => {
                let req = match FuseCreateIn::decode(body) {
                    Ok(r) => r,
                    Err(e) => return (e.to_wire_error(), Vec::new(), false),
                };
                let name = Self::parse_cstr(&body[FuseCreateIn::SIZE..]);
                let ino = match self.alloc_file_node(hdr.nodeid, name, req.mode) {
                    Ok(id) => id,
                    Err(e) => return (e.to_wire_error(), Vec::new(), false),
                };
                let fh = self.next_fh;
                self.next_fh += 1;
                let bid = self.nodes.get(&ino).and_then(|n| n.backing_id);
                let open_out = FuseOpenOut {
                    fh,
                    open_flags: if bid.is_some() { FOPEN_PASSTHROUGH } else { 0 },
                    backing_id: bid.unwrap_or(0),
                };
                let entry = self.make_entry_out(ino).unwrap();
                let mut reply = Vec::with_capacity(FuseEntryOut::SIZE + FuseOpenOut::SIZE);
                entry.encode_into(&mut reply);
                open_out.encode_into(&mut reply);
                (0, reply, false)
            }
            FuseOpcode::OpenAtomic => {
                if self.opts.reject_open_atomic_enosys {
                    return (-errno::ENOSYS, Vec::new(), false);
                }
                let req = match FuseOpenAtomicIn::decode(body) {
                    Ok(r) => r,
                    Err(e) => return (e.to_wire_error(), Vec::new(), false),
                };
                let name = Self::parse_cstr(&body[FuseOpenAtomicIn::SIZE..]);
                let existing = self
                    .nodes
                    .get(&hdr.nodeid)
                    .and_then(|p| p.children.get(name).copied());
                let ino = match existing {
                    Some(id) => id,
                    None if (req.flags & O_CREAT) != 0 => {
                        match self.alloc_file_node(hdr.nodeid, name, req.mode) {
                            Ok(id) => id,
                            Err(e) => return (e.to_wire_error(), Vec::new(), false),
                        }
                    }
                    None => return (-errno::ENOENT, Vec::new(), false),
                };
                let fh = self.next_fh;
                self.next_fh += 1;
                let bid = self.nodes.get(&ino).and_then(|n| n.backing_id);
                let out = FuseOpenAtomicOut {
                    entry: self.make_entry_out(ino).unwrap(),
                    open: FuseOpenOut {
                        fh,
                        open_flags: if bid.is_some() { FOPEN_PASSTHROUGH } else { 0 },
                        backing_id: bid.unwrap_or(0),
                    },
                };
                (0, out.to_bytes(), false)
            }
            FuseOpcode::Open => {
                let Some(n) = self.nodes.get(&hdr.nodeid) else {
                    return (-errno::ENOENT, Vec::new(), false);
                };
                let fh = self.next_fh;
                self.next_fh += 1;
                let open_out = FuseOpenOut {
                    fh,
                    open_flags: if n.backing_id.is_some() {
                        FOPEN_PASSTHROUGH
                    } else {
                        0
                    },
                    backing_id: n.backing_id.unwrap_or(0),
                };
                (0, open_out.to_bytes(), false)
            }
            FuseOpcode::Read => {
                let req = match FuseReadIn::decode(body) {
                    Ok(r) => r,
                    Err(e) => return (e.to_wire_error(), Vec::new(), false),
                };
                let Some(n) = self.nodes.get(&hdr.nodeid) else {
                    return (-errno::ENOENT, Vec::new(), false);
                };
                let off = req.offset as usize;
                if off >= n.data.len() {
                    return (0, Vec::new(), false);
                }
                let end = (off + req.size as usize).min(n.data.len());
                (0, n.data[off..end].to_vec(), false)
            }
            FuseOpcode::Write => {
                let req = match FuseWriteIn::decode(body) {
                    Ok(r) => r,
                    Err(e) => return (e.to_wire_error(), Vec::new(), false),
                };
                let payload = &body[FuseWriteIn::SIZE..];
                let to_write = &payload[..(req.size as usize).min(payload.len())];
                let Some(n) = self.nodes.get_mut(&hdr.nodeid) else {
                    return (-errno::ENOENT, Vec::new(), false);
                };
                let off = req.offset as usize;
                let end = off + to_write.len();
                if end > n.data.len() {
                    n.data.resize(end, 0);
                }
                n.data[off..end].copy_from_slice(to_write);
                n.attr.size = n.data.len() as u64;
                let out = FuseWriteOut {
                    size: to_write.len() as u32,
                    padding: 0,
                };
                (0, out.to_bytes(), false)
            }
            FuseOpcode::Flush | FuseOpcode::Fsync | FuseOpcode::Release | FuseOpcode::Releasedir
            | FuseOpcode::Syncfs => (0, Vec::new(), false),
            FuseOpcode::Opendir => {
                let fh = self.next_fh;
                self.next_fh += 1;
                let out = FuseOpenOut {
                    fh,
                    open_flags: 0,
                    backing_id: 0,
                };
                (0, out.to_bytes(), false)
            }
            FuseOpcode::Readdir | FuseOpcode::Readdirplus => {
                let req = match FuseReadIn::decode(body) {
                    Ok(r) => r,
                    Err(e) => return (e.to_wire_error(), Vec::new(), false),
                };
                let Some(dir) = self.nodes.get(&hdr.nodeid) else {
                    return (-errno::ENOENT, Vec::new(), false);
                };
                let mut names: Vec<String> = dir.children.keys().cloned().collect();
                names.sort();
                let mut buf = Vec::new();
                for (idx, name) in names.iter().enumerate() {
                    let next_off = (idx + 1) as u64;
                    if next_off <= req.offset {
                        continue;
                    }
                    let child_ino = dir.children[name];
                    let entry = self.make_entry_out(child_ino).unwrap();
                    let dt = (entry.attr.mode >> 12) & 0xf;
                    if op == FuseOpcode::Readdirplus {
                        encode_direntplus_record(&mut buf, entry, next_off, dt, name);
                    } else {
                        encode_dirent_record(&mut buf, child_ino, next_off, dt, name);
                    }
                }
                (0, buf, false)
            }
            FuseOpcode::Unlink | FuseOpcode::Rmdir => {
                let name = Self::parse_cstr(body);
                let removed = self
                    .nodes
                    .get_mut(&hdr.nodeid)
                    .and_then(|p| p.children.remove(name));
                match removed {
                    Some(child_ino) => {
                        self.nodes.remove(&child_ino);
                        (0, Vec::new(), false)
                    }
                    None => (-errno::ENOENT, Vec::new(), false),
                }
            }
            FuseOpcode::Rename2 => {
                let req = match FuseRename2In::decode(body) {
                    Ok(r) => r,
                    Err(e) => return (e.to_wire_error(), Vec::new(), false),
                };
                let rest = &body[FuseRename2In::SIZE..];
                let old_end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
                let old_name = std::str::from_utf8(&rest[..old_end]).unwrap_or("");
                let new_name = Self::parse_cstr(&rest[old_end + 1..]);
                let child = self
                    .nodes
                    .get_mut(&hdr.nodeid)
                    .and_then(|p| p.children.remove(old_name));
                match child {
                    Some(child_ino) => {
                        if let Some(new_p) = self.nodes.get_mut(&req.newdir) {
                            new_p.children.insert(new_name.to_owned(), child_ino);
                            (0, Vec::new(), false)
                        } else {
                            (-errno::ENOENT, Vec::new(), false)
                        }
                    }
                    None => (-errno::ENOENT, Vec::new(), false),
                }
            }
            FuseOpcode::Symlink => {
                let name_end = body.iter().position(|&b| b == 0).unwrap_or(body.len());
                let name = std::str::from_utf8(&body[..name_end]).unwrap_or("");
                let target = Self::parse_cstr(&body[name_end + 1..]);
                let ino = self.next_ino;
                self.next_ino += 1;
                self.nodes.insert(
                    ino,
                    MemNode {
                        attr: FuseAttr {
                            ino,
                            mode: S_IFLNK | 0o777,
                            nlink: 1,
                            size: target.len() as u64,
                            blksize: 4096,
                            ..FuseAttr::default()
                        },
                        generation: 1,
                        data: Vec::new(),
                        symlink_target: Some(target.to_owned()),
                        children: HashMap::new(),
                        backing_id: None,
                    },
                );
                if let Some(p) = self.nodes.get_mut(&hdr.nodeid) {
                    p.children.insert(name.to_owned(), ino);
                }
                (0, self.make_entry_out(ino).unwrap().to_bytes(), false)
            }
            FuseOpcode::Readlink => match self.nodes.get(&hdr.nodeid).and_then(|n| n.symlink_target.as_ref()) {
                Some(t) => (0, t.as_bytes().to_vec(), false),
                None => (-errno::EINVAL, Vec::new(), false),
            },
            FuseOpcode::Statfs => match self.opts.statfs_mode {
                StatfsMode::Enosys => (-errno::ENOSYS, Vec::new(), false),
                StatfsMode::Compat48 => {
                    let out = FuseStatfsOut {
                        st: FuseKstatfs {
                            blocks: 2048,
                            bfree: 1024,
                            bavail: 768,
                            files: 4096,
                            ffree: 3000,
                            bsize: 4096,
                            namelen: 255,
                            frsize: 4096,
                            padding: 0,
                            spare: [0; 6],
                        },
                    };
                    (0, out.to_bytes()[..48].to_vec(), false)
                }
                StatfsMode::Full80 => {
                    let out = FuseStatfsOut {
                        st: FuseKstatfs {
                            blocks: 1024,
                            bfree: 512,
                            bavail: 512,
                            files: 1000,
                            ffree: 900,
                            bsize: 4096,
                            namelen: 255,
                            frsize: 4096,
                            padding: 0,
                            spare: [0; 6],
                        },
                    };
                    (0, out.to_bytes(), false)
                }
            },
            FuseOpcode::Lseek => {
                let req = match FuseLseekIn::decode(body) {
                    Ok(r) => r,
                    Err(e) => return (e.to_wire_error(), Vec::new(), false),
                };
                let Some(n) = self.nodes.get(&hdr.nodeid) else {
                    return (-errno::ENOENT, Vec::new(), false);
                };
                let off = match req.whence {
                    SEEK_SET => req.offset,
                    SEEK_END => (n.data.len() as i64 + req.offset as i64).max(0) as u64,
                    _ => return (-errno::EINVAL, Vec::new(), false),
                };
                (0, FuseLseekOut { offset: off }.to_bytes(), false)
            }
            FuseOpcode::Destroy => (0, Vec::new(), true),
            FuseOpcode::Forget => (0, Vec::new(), false),
            _ => (-errno::ENOSYS, Vec::new(), false),
        }
    }
}

fn spawn_classic_daemon(
    transport: Arc<FuseTransport>,
    daemon: Arc<Mutex<MemFuseDaemon>>,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        while let Ok(raw) = transport.dev_read_vec() {
            let hdr = FuseInHeader::decode(&raw[..FuseInHeader::SIZE]).unwrap();
            let body = &raw[FuseInHeader::SIZE..];
            let (err, reply_body, exit) = daemon.lock().unwrap().handle(hdr, body);
            if hdr.opcode == FuseOpcode::Forget.as_u32() {
                continue;
            }
            let out_hdr = FuseOutHeader {
                len: (FuseOutHeader::SIZE + reply_body.len()) as u32,
                error: err,
                unique: hdr.unique,
            };
            let mut packet = Vec::with_capacity(FuseOutHeader::SIZE + reply_body.len());
            out_hdr.encode_into(&mut packet);
            packet.extend_from_slice(&reply_body);
            let _ = transport.dev_write(&packet);
            if exit {
                break;
            }
        }
    })
}

// ===========================================================================
// 2. Full end-to-end classic `/dev/fuse` test + daemon notifications
// ===========================================================================

#[test]
fn test_classic_dev_fuse_end_to_end_and_notifications() {
    let transport = Arc::new(FuseTransport::new());
    let daemon = Arc::new(Mutex::new(MemFuseDaemon::new(DaemonOptions::default())));
    let handle = spawn_classic_daemon(Arc::clone(&transport), Arc::clone(&daemon));

    let vfs = FuseVfs::with_defaults(Arc::clone(&transport));
    let session = vfs.init().expect("INIT failed");
    assert_eq!(session.major, 7);
    assert_eq!(session.minor, 45);
    assert!(session.readdirplus_auto);
    assert!(session.cache_symlinks);

    // mkdir + create + write + read
    let dir = vfs.mkdir(FUSE_ROOT_ID, "work", 0o755, 0o022).unwrap();
    let (file_entry, fh) = vfs
        .create(dir.nodeid, "hello.txt", 0o2, 0o644, 0o022)
        .unwrap();
    let written = vfs.write(&fh, 0, b"hello hypercage-fuse 7.45!").unwrap();
    assert_eq!(written, 26);

    let read_back = vfs.read(&fh, 0, 64).unwrap();
    assert_eq!(read_back, b"hello hypercage-fuse 7.45!");
    vfs.flush(&fh).unwrap();
    vfs.fsync(&fh, false).unwrap();
    vfs.release(fh).unwrap();

    // readdirplus + rename + symlink + readlink + statfs
    let dh = vfs.opendir(dir.nodeid, 0).unwrap();
    let entries = vfs.readdir(&dh, 0, 4096).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name, "hello.txt");
    assert_eq!(entries[0].attr.unwrap().size, 26);
    vfs.releasedir(dh).unwrap();

    // Daemon-initiated NOTIFY_STORE pushes data into page cache -> 0-roundtrip read.
    let mut store_pkt = Vec::new();
    let store_data = b"pushed-by-daemon";
    let store_body_len = FuseNotifyStoreOut::SIZE + store_data.len();
    FuseOutHeader {
        len: (FuseOutHeader::SIZE + store_body_len) as u32,
        error: FuseNotifyCode::Store as i32,
        unique: 0,
    }
    .encode_into(&mut store_pkt);
    FuseNotifyStoreOut {
        nodeid: file_entry.nodeid,
        offset: 0,
        size: store_data.len() as u32,
        padding: 0,
    }
    .encode_into(&mut store_pkt);
    store_pkt.extend_from_slice(store_data);
    transport.dev_write(&store_pkt).unwrap();
    assert_eq!(
        vfs.cache()
            .read_cached_full(file_entry.nodeid, 0, store_data.len())
            .unwrap(),
        store_data
    );

    // Daemon-initiated NOTIFY_INVAL_INODE invalidates cached attr + stored data.
    let mut inv_pkt = Vec::new();
    FuseOutHeader {
        len: (FuseOutHeader::SIZE + FuseNotifyInvalInodeOut::SIZE) as u32,
        error: FuseNotifyCode::InvalInode as i32,
        unique: 0,
    }
    .encode_into(&mut inv_pkt);
    FuseNotifyInvalInodeOut {
        ino: file_entry.nodeid,
        off: 0,
        len: 0,
    }
    .encode_into(&mut inv_pkt);
    transport.dev_write(&inv_pkt).unwrap();
    assert!(vfs.cache().get_attr(file_entry.nodeid).is_none());

    // Symlink + cached readlink + rename + statfs + unlink + rmdir + destroy
    let sym = vfs.symlink(dir.nodeid, "link", "hello.txt").unwrap();
    assert_eq!(vfs.readlink(sym.nodeid).unwrap(), "hello.txt");
    vfs.rename(dir.nodeid, "hello.txt", dir.nodeid, "renamed.txt", 0)
        .unwrap();
    let st = vfs.statfs(FUSE_ROOT_ID).unwrap();
    assert_eq!(st.st.bsize, 4096);
    vfs.unlink(dir.nodeid, "link").unwrap();
    vfs.unlink(dir.nodeid, "renamed.txt").unwrap();
    vfs.rmdir(FUSE_ROOT_ID, "work").unwrap();
    vfs.destroy().unwrap();

    handle.join().unwrap();
    let m = transport.metrics_snapshot();
    assert!(m.classic_requests > 0);
    assert_eq!(m.notifications_received, 2);
}

// ===========================================================================
// 3. Full end-to-end FUSE_OVER_IO_URING (REGISTER + COMMIT_AND_FETCH + ADD_QUEUE + ZERO_COPY)
// ===========================================================================

#[test]
fn test_fuse_over_io_uring_commit_and_fetch_zero_copy() {
    let transport = Arc::new(FuseTransport::new());
    let pool = Arc::new(FuseBufPool::new(8, 65536));
    transport.register_buf_pool(Arc::clone(&pool));

    let daemon = Arc::new(Mutex::new(MemFuseDaemon::new(DaemonOptions {
        minor: 48,
        caps: FuseCapabilities(
            FUSE_OVER_IO_URING
                | FUSE_HAS_IO_URING_BUFPOOL
                | FUSE_URING_ZERO_COPY
                | FUSE_HAS_SYNCFS
                | FUSE_ABORT_ERROR
                | FUSE_INIT_EXT,
        ),
        ..DaemonOptions::default()
    })));

    // First handle FUSE_INIT over classic `/dev/fuse`, then switch to FUSE_OVER_IO_URING
    // with `ADD_QUEUE`, `REGISTER`, and single-step `COMMIT_AND_FETCH`.
    let t_daemon = Arc::clone(&transport);
    let d_daemon = Arc::clone(&daemon);
    let pool_daemon = Arc::clone(&pool);
    let (ready_tx, ready_rx) = std::sync::mpsc::channel::<()>();

    let daemon_thread = thread::spawn(move || {
        // 1. Handle INIT on classic control channel.
        let init_raw = t_daemon.dev_read_vec().unwrap();
        let init_hdr = FuseInHeader::decode(&init_raw[..FuseInHeader::SIZE]).unwrap();
        assert_eq!(init_hdr.opcode, FuseOpcode::Init.as_u32());
        let (err, init_reply, _) = d_daemon
            .lock()
            .unwrap()
            .handle(init_hdr, &init_raw[FuseInHeader::SIZE..]);
        let mut init_pkt = Vec::new();
        FuseOutHeader {
            len: (FuseOutHeader::SIZE + init_reply.len()) as u32,
            error: err,
            unique: init_hdr.unique,
        }
        .encode_into(&mut init_pkt);
        init_pkt.extend_from_slice(&init_reply);
        t_daemon.dev_write(&init_pkt).unwrap();

        // 2. Add per-core queue 0 via FUSE_IO_URING_CMD_ADD_QUEUE (7.46+).
        let mut req_hdr = FuseUringReqHeader::default();
        let add_cqe = t_daemon
            .uring_cmd(
                FuseIoUringCmd::AddQueue,
                FuseUringCmdReq::default(),
                &mut req_hdr,
                None,
            )
            .unwrap();
        assert_eq!(add_cqe.qid, 0);
        ready_tx.send(()).unwrap();

        // 3. Register ring entry and fetch first request via FUSE_IO_URING_CMD_REGISTER.
        let mut payload_buf = Vec::new();
        let mut cqe = t_daemon
            .uring_cmd(
                FuseIoUringCmd::Register,
                FuseUringCmdReq {
                    flags: 0,
                    commit_id: 0,
                    qid: 0,
                    padding: [0; 6],
                },
                &mut req_hdr,
                Some(&mut payload_buf),
            )
            .unwrap();

        loop {
            let in_hdr = req_hdr.in_header().unwrap();
            let ent = req_hdr.ring_ent_in_out;

            // Read request payload from zero-copy FuseBufPool slot!
            let req_body = if (ent.flags & FUSE_URING_ENT_FLAG_BUFPOOL_SLOT) != 0 {
                let (slot_id, offset) = ent.unpack_bufpool_slot();
                pool_daemon
                    .read_slot(slot_id, offset as usize, ent.payload_sz as usize)
                    .unwrap()
            } else {
                payload_buf.clone()
            };

            let (err, reply_body, exit) = d_daemon.lock().unwrap().handle(in_hdr, &req_body);

            // Write reply back in-place into the SAME zero-copy FuseBufPool slot!
            req_hdr.set_out_header(&FuseOutHeader {
                len: (FuseOutHeader::SIZE + reply_body.len()) as u32,
                error: err,
                unique: in_hdr.unique,
            });
            if let Some(slot_id) = cqe.zero_copy_slot {
                pool_daemon.write_slot(slot_id, 0, &reply_body).unwrap();
                req_hdr.ring_ent_in_out = FuseUringEntInOut {
                    flags: FUSE_URING_ENT_FLAG_ZERO_COPY | FUSE_URING_ENT_FLAG_BUFPOOL_SLOT,
                    commit_id: cqe.commit_id,
                    payload_sz: reply_body.len() as u32,
                    padding: 0,
                    reserved: FuseUringEntInOut::pack_bufpool_slot(slot_id, 0),
                };
            } else {
                payload_buf = reply_body;
                req_hdr.ring_ent_in_out.payload_sz = payload_buf.len() as u32;
            }

            if exit {
                t_daemon
                    .uring_commit_only(0, cqe.commit_id, &req_hdr, Some(&payload_buf))
                    .unwrap();
                break;
            }

            // Single-step COMMIT_AND_FETCH: commits previous reply AND fetches next request!
            cqe = match t_daemon.uring_cmd(
                FuseIoUringCmd::CommitAndFetch,
                FuseUringCmdReq {
                    flags: 0,
                    commit_id: cqe.commit_id,
                    qid: 0,
                    padding: [0; 6],
                },
                &mut req_hdr,
                Some(&mut payload_buf),
            ) {
                Ok(next) => next,
                Err(FuseError::Aborted) => break,
                Err(e) => panic!("unexpected uring error: {e}"),
            };
        }
    });

    let vfs = FuseVfs::with_defaults(Arc::clone(&transport));
    let session = vfs.init().unwrap();
    assert_eq!(session.minor, 48);
    assert!(session.over_io_uring);
    assert!(session.uring_bufpool);
    assert!(session.uring_zero_copy);
    ready_rx.recv().unwrap();

    // Perform 1 create + 10 writes + 10 reads + 1 release + 1 syncfs + 1 destroy = 24 uring ops.
    let (_entry, fh) = vfs
        .create(FUSE_ROOT_ID, "uring.bin", 0o2, 0o644, 0)
        .unwrap();
    for i in 0..10u64 {
        let msg = format!("uring-block-{i:04}");
        let n = vfs.write(&fh, i * 16, msg.as_bytes()).unwrap();
        assert_eq!(n, 16);
        let got = vfs.read(&fh, i * 16, 16).unwrap();
        assert_eq!(got, msg.as_bytes());
    }
    vfs.release(fh).unwrap();
    vfs.syncfs().unwrap();
    vfs.destroy().unwrap();

    daemon_thread.join().unwrap();

    let m = transport.metrics_snapshot();
    // Classic channel handled ONLY FUSE_INIT (1 request).
    assert_eq!(m.classic_requests, 1);
    // All 24 VFS ops ran over FUSE_OVER_IO_URING!
    assert_eq!(m.uring_requests, 24);
    assert_eq!(m.uring_add_queue_calls, 1);
    assert_eq!(m.uring_register_calls, 1);
    // Single-step COMMIT_AND_FETCH executed 23 times for 24 ops (1 REGISTER + 23 COMMIT_AND_FETCH + 1 final commit = 1 step/op instead of 2!).
    assert_eq!(m.uring_commit_and_fetch_calls, 23);
    // Zero-copy bufpool used for every request and every reply (24 * 2 = 48 zero-copy transfers).
    assert_eq!(m.uring_zero_copy_ops, 48);
    // Every bufpool slot cleanly returned (zero leaks).
    assert_eq!(pool.available_slots(), pool.num_slots());
}

// ===========================================================================
// 4. FUSE_PASSTHROUGH & FUSE_PASSTHROUGH_V2 (0 daemon round-trips for 100 R/W ops!)
// ===========================================================================

#[test]
fn test_fuse_passthrough_v2_zero_daemon_roundtrips() {
    let transport = Arc::new(FuseTransport::new());
    let passthrough = Arc::new(PassthroughTable::new(2));

    let daemon = Arc::new(Mutex::new(MemFuseDaemon::new(DaemonOptions {
        minor: 47,
        caps: FuseCapabilities(
            FUSE_PASSTHROUGH | FUSE_PASSTHROUGH_V2 | FUSE_ABORT_ERROR | FUSE_INIT_EXT,
        ),
        passthrough_table: Some(Arc::clone(&passthrough)),
        auto_passthrough: true,
        ..DaemonOptions::default()
    })));
    let handle = spawn_classic_daemon(Arc::clone(&transport), Arc::clone(&daemon));

    let vfs = FuseVfs::new(
        Arc::clone(&transport),
        Arc::clone(&passthrough),
        FuseVfsConfig::default(),
    );
    let session = vfs.init().unwrap();
    assert_eq!(session.minor, 47);
    assert!(session.passthrough);
    assert!(session.passthrough_v2);

    let (_entry, fh) = vfs
        .create(FUSE_ROOT_ID, "fast.dat", 0o2, 0o644, 0)
        .unwrap();
    assert!(fh.is_passthrough());
    let backing_id = fh.backing_id().unwrap();
    assert_eq!(passthrough.open_ref_count(backing_id), 1);

    // Even if daemon calls FUSE_DEV_IOC_BACKING_CLOSE right after OPEN, open file ref keeps it alive!
    passthrough.backing_close(backing_id).unwrap();
    assert_eq!(passthrough.active_count(), 1);

    let before = transport.metrics_snapshot();

    // Execute 100 writes + 100 reads + lseek + fsync directly against the backing file!
    for i in 0..100u64 {
        let data = format!("pt-chunk-{i:04}!!!");
        assert_eq!(vfs.write(&fh, i * 16, data.as_bytes()).unwrap(), 16);
    }
    for i in 0..100u64 {
        let expected = format!("pt-chunk-{i:04}!!!");
        assert_eq!(vfs.read(&fh, i * 16, 16).unwrap(), expected.as_bytes());
    }
    assert_eq!(vfs.lseek(&fh, 0, SEEK_END).unwrap(), 1600);
    vfs.fsync(&fh, true).unwrap();

    let after = transport.metrics_snapshot();
    // PROVEN: 0 FUSE daemon round-trips for all 202 I/O ops!
    assert_eq!(
        after.total_daemon_requests - before.total_daemon_requests,
        0
    );
    assert_eq!(after.passthrough_ops - before.passthrough_ops, 202);

    // Releasing the handle detaches the final ref and reclaims the closed backing entry.
    vfs.release(fh).unwrap();
    assert_eq!(passthrough.active_count(), 0);

    // Verify 7.47 stack depth check on FUSE_DEV_IOC_BACKING_CREATE.
    let err = passthrough
        .backing_create(Arc::new(MemoryBackingFile::new()), 0, 99)
        .unwrap_err();
    assert_eq!(err.to_errno(), errno::ELOOP);

    vfs.destroy().unwrap();
    handle.join().unwrap();
}

// ===========================================================================
// 5. READDIRPLUS + caches + NO_OPEN + PER_INODE_NO_OPEN + OPEN_ATOMIC + WRITEBACK_CACHE
// ===========================================================================

#[test]
fn test_readdirplus_caches_no_open_open_atomic_and_writeback_roundtrips() {
    let transport = Arc::new(FuseTransport::new());
    let daemon = Arc::new(Mutex::new(MemFuseDaemon::new(DaemonOptions {
        minor: 48,
        caps: FuseCapabilities(
            FUSE_DO_READDIRPLUS
                | FUSE_READDIRPLUS_AUTO
                | FUSE_CACHE_SYMLINKS
                | FUSE_NO_OPEN_SUPPORT
                | FUSE_NO_OPENDIR_SUPPORT
                | FUSE_WRITEBACK_CACHE
                | FUSE_PER_INODE_NO_OPEN
                | FUSE_ABORT_ERROR
                | FUSE_INIT_EXT,
        ),
        entry_ttl_secs: 120,
        attr_ttl_secs: 120,
        mark_per_inode_no_open: true,
        ..DaemonOptions::default()
    })));
    let handle = spawn_classic_daemon(Arc::clone(&transport), Arc::clone(&daemon));

    let vfs = FuseVfs::with_defaults(Arc::clone(&transport));
    let session = vfs.init().unwrap();
    assert_eq!(session.minor, 48);
    assert!(session.no_open_support);
    assert!(session.no_opendir_support);
    assert!(session.writeback_cache);
    assert!(session.open_atomic);

    // --- 5a. FUSE_OPEN_ATOMIC (7.48): lookup+create+open in 1 single round-trip ---
    let before_atomic = transport.metrics_snapshot();
    let (atomic_entry, atomic_fh) = vfs
        .open_atomic(FUSE_ROOT_ID, "atomic.txt", O_CREAT | 0o2, 0o644, 0)
        .unwrap();
    let after_atomic = transport.metrics_snapshot();
    assert_eq!(
        after_atomic.total_daemon_requests - before_atomic.total_daemon_requests,
        1
    );
    assert_eq!(after_atomic.open_atomic_calls, 1);

    // --- 5b. FUSE_WRITEBACK_CACHE: 10 small writes = 0 immediate round-trips, coalesced into 1 FUSE_WRITE ---
    let before_wb = transport.metrics_snapshot();
    for i in 0..10u64 {
        vfs.write(&atomic_fh, i * 4, b"ABCD").unwrap();
    }
    let after_wb_writes = transport.metrics_snapshot();
    assert_eq!(
        after_wb_writes.total_daemon_requests - before_wb.total_daemon_requests,
        0
    );
    assert_eq!(after_wb_writes.writeback_buffered_writes, 10);

    // Coherent read directly from writeback cache -> 0 round-trips!
    let cached_read = vfs.read(&atomic_fh, 0, 40).unwrap();
    assert_eq!(cached_read, b"ABCD".repeat(10));
    assert_eq!(
        transport.metrics_snapshot().total_daemon_requests - before_wb.total_daemon_requests,
        0
    );

    // Flushing drains coalesced dirty range in 1 single FUSE_WRITE (+ 1 FUSE_FLUSH)!
    vfs.flush(&atomic_fh).unwrap();
    let writes_seen = *daemon
        .lock()
        .unwrap()
        .op_counts
        .get(&FuseOpcode::Write.as_u32())
        .unwrap_or(&0);
    assert_eq!(writes_seen, 1);
    vfs.release(atomic_fh).unwrap();

    // --- 5c. FUSE_NO_OPEN_SUPPORT & FUSE_NO_OPENDIR_SUPPORT: 0 round-trips for open/release ---
    let before_no_open = transport.metrics_snapshot();
    let fh2 = vfs.open(atomic_entry.nodeid, 0).unwrap();
    assert!(fh2.synthetic_no_open);
    vfs.release(fh2).unwrap();
    let dh = vfs.opendir(FUSE_ROOT_ID, 0).unwrap();
    assert!(dh.synthetic_no_opendir);
    vfs.releasedir(dh).unwrap();
    let after_no_open = transport.metrics_snapshot();
    assert_eq!(
        after_no_open.total_daemon_requests - before_no_open.total_daemon_requests,
        0
    );
    assert_eq!(
        after_no_open.no_open_skips - before_no_open.no_open_skips,
        2
    );

    // --- 5d. READDIRPLUS auto-population: 16 children fetched in 1 round-trip, then 32 lookups/getattrs in 0 round-trips ---
    let sub = vfs.mkdir(FUSE_ROOT_ID, "bulk", 0o755, 0).unwrap();
    for i in 0..16 {
        let name = format!("f{i:02}.txt");
        let (_, fh) = vfs.create(sub.nodeid, &name, 0o2, 0o644, 0).unwrap();
        vfs.release(fh).unwrap();
    }
    // Clear cache via epoch bump to simulate cold client before READDIRPLUS.
    vfs.cache().increment_epoch();

    let before_rdp = transport.metrics_snapshot();
    let dh = vfs.opendir(sub.nodeid, 0).unwrap(); // 0 round-trips (NO_OPENDIR)
    let listed = vfs.readdir(&dh, 0, 65536).unwrap(); // 1 round-trip (READDIRPLUS)
    vfs.releasedir(dh).unwrap(); // 0 round-trips
    assert_eq!(listed.len(), 16);
    assert_eq!(
        transport.metrics_snapshot().total_daemon_requests - before_rdp.total_daemon_requests,
        1
    );

    let after_rdp = transport.metrics_snapshot();
    // Now 16 lookups + 16 getattrs MUST all hit cache with 0 daemon round-trips!
    for i in 0..16 {
        let name = format!("f{i:02}.txt");
        let ent = vfs.lookup(sub.nodeid, &name).unwrap();
        let attr = vfs.getattr(ent.nodeid, None).unwrap();
        assert_eq!(attr.ino, ent.nodeid);
    }
    let after_cached_meta = transport.metrics_snapshot();
    assert_eq!(
        after_cached_meta.total_daemon_requests - after_rdp.total_daemon_requests,
        0
    );
    assert!(after_cached_meta.cache_hits - after_rdp.cache_hits >= 32);

    // --- 5e. FUSE_CACHE_SYMLINKS: repeated readlink takes 0 daemon round-trips ---
    let sym = vfs.symlink(sub.nodeid, "s0", "f00.txt").unwrap();
    let before_sym = transport.metrics_snapshot();
    for _ in 0..5 {
        assert_eq!(vfs.readlink(sym.nodeid).unwrap(), "f00.txt");
    }
    assert_eq!(
        transport.metrics_snapshot().total_daemon_requests - before_sym.total_daemon_requests,
        0
    );

    // --- 5f. Negative dentry cache: 0 round-trips on repeated missing lookup ---
    vfs.cache()
        .insert_negative_dentry(sub.nodeid, "ghost.txt", Duration::from_secs(30));
    let before_neg = transport.metrics_snapshot();
    assert_eq!(
        vfs.lookup(sub.nodeid, "ghost.txt").unwrap_err(),
        FuseError::Errno(errno::ENOENT)
    );
    assert_eq!(
        transport.metrics_snapshot().total_daemon_requests - before_neg.total_daemon_requests,
        0
    );

    vfs.destroy().unwrap();
    handle.join().unwrap();
}

// ===========================================================================
// 6. Multi-threaded concurrent FuseBroker clients + daemon-crash ENOTCONN recovery
// ===========================================================================

#[test]
fn test_multithreaded_fuse_broker_and_daemon_crash_wakeup() {
    let transport = Arc::new(FuseTransport::new());
    let daemon = Arc::new(Mutex::new(MemFuseDaemon::new(DaemonOptions::default())));
    let daemon_handle = spawn_classic_daemon(Arc::clone(&transport), Arc::clone(&daemon));

    let vfs = Arc::new(FuseVfs::with_defaults(Arc::clone(&transport)));
    vfs.init().unwrap();

    let broker = Arc::new(FuseBroker::new());
    broker.mount("/mnt/shared", Arc::clone(&vfs)).unwrap();

    // Spawn 8 concurrent guest worker threads sharing the exact same mounted FUSE daemon.
    let mut workers = Vec::new();
    for tid in 0..8usize {
        let b = Arc::clone(&broker);
        workers.push(thread::spawn(move || {
            let (mounted_vfs, _rel) = b.mount_table().resolve("/mnt/shared/").unwrap();
            let fname = format!("worker-{tid}.dat");
            let (_, fh) = mounted_vfs
                .create(FUSE_ROOT_ID, &fname, 0o2, 0o644, 0)
                .unwrap();
            let payload = format!("hello-from-guest-process-{tid}");
            mounted_vfs.write(&fh, 0, payload.as_bytes()).unwrap();
            let read_back = mounted_vfs.read(&fh, 0, 128).unwrap();
            assert_eq!(read_back, payload.as_bytes());
            mounted_vfs.release(fh).unwrap();

            // Resolve full guest path through FuseBroker!
            let full = format!("/mnt/shared/{fname}");
            let (_, entry) = b.lookup_path(&full).unwrap();
            assert_eq!(entry.attr.size, payload.len() as u64);
        }));
    }
    for w in workers {
        w.join().unwrap();
    }

    vfs.destroy().unwrap();
    daemon_handle.join().unwrap();

    // Now test daemon-crash wake-up: mount a new FUSE session whose daemon stops replying
    // after INIT, block 6 concurrent client threads in-flight, then trigger daemon crash!
    let crash_transport = Arc::new(FuseTransport::new());
    let crash_daemon_t = Arc::clone(&crash_transport);
    let init_only_daemon = thread::spawn(move || {
        // Answer INIT only, then "crash" (exit thread without replying to subsequent ops).
        let raw = crash_daemon_t.dev_read_vec().unwrap();
        let hdr = FuseInHeader::decode(&raw[..FuseInHeader::SIZE]).unwrap();
        let out = FuseInitOut {
            major: 7,
            minor: 45,
            max_readahead: 65536,
            flags: FUSE_ABORT_ERROR as u32,
            max_write: 65536,
            ..FuseInitOut::default()
        };
        let mut pkt = Vec::new();
        FuseOutHeader {
            len: (FuseOutHeader::SIZE + FuseInitOut::SIZE) as u32,
            error: 0,
            unique: hdr.unique,
        }
        .encode_into(&mut pkt);
        out.encode_into(&mut pkt);
        crash_daemon_t.dev_write(&pkt).unwrap();
        // Simulate daemon crash!
    });

    let crash_vfs = Arc::new(FuseVfs::with_defaults(Arc::clone(&crash_transport)));
    crash_vfs.init().unwrap();
    init_only_daemon.join().unwrap();

    let crash_broker = Arc::new(FuseBroker::new());
    crash_broker
        .mount("/mnt/crash", Arc::clone(&crash_vfs))
        .unwrap();

    let (started_tx, started_rx) = std::sync::mpsc::channel::<()>();
    let mut blocked_clients = Vec::new();
    for i in 0..6 {
        let b = Arc::clone(&crash_broker);
        let tx = started_tx.clone();
        blocked_clients.push(thread::spawn(move || {
            tx.send(()).unwrap();
            let err = b
                .lookup_path(&format!("/mnt/crash/blocked-{i}"))
                .unwrap_err();
            assert_eq!(err, FuseError::Aborted);
            assert_eq!(err.to_errno(), errno::ENOTCONN);
        }));
    }
    for _ in 0..6 {
        started_rx.recv().unwrap();
    }
    // Give threads a brief moment to enter the Condvar wait, then crash-abort the mount.
    thread::sleep(Duration::from_millis(25));
    assert!(crash_broker.notify_daemon_crashed("/mnt/crash"));

    for c in blocked_clients {
        c.join().unwrap();
    }
    // Subsequent requests on crashed mount also fail immediately with ENOTCONN.
    assert_eq!(
        crash_broker
            .lookup_path("/mnt/crash/after")
            .unwrap_err()
            .to_errno(),
        errno::ENOTCONN
    );
}

// ===========================================================================
// 7. Minor version downgrade negotiation (7.31 -> 7.45 -> 7.48) & per-inode NO_OPEN
// ===========================================================================

#[test]
fn test_version_downgrade_negotiation_and_per_inode_no_open() {
    // 7a. Daemon advertises 7.31 (no FUSE_INIT_EXT, no 7.46-7.48 flags).
    {
        let transport = Arc::new(FuseTransport::new());
        let daemon = Arc::new(Mutex::new(MemFuseDaemon::new(DaemonOptions {
            minor: 31,
            caps: FuseCapabilities(FUSE_ASYNC_READ | FUSE_DO_READDIRPLUS),
            ..DaemonOptions::default()
        })));
        let handle = spawn_classic_daemon(Arc::clone(&transport), Arc::clone(&daemon));

        let vfs = FuseVfs::with_defaults(Arc::clone(&transport));
        let session = vfs.init().unwrap();
        assert_eq!(session.major, 7);
        assert_eq!(session.minor, 31);
        assert!(!session.passthrough);
        assert!(!session.passthrough_v2);
        assert!(!session.over_io_uring);
        assert!(!session.open_atomic);
        assert!(!session.per_inode_no_open);

        // open_atomic transparently falls back to FUSE_CREATE on pre-7.48 daemons.
        let (entry, fh) = vfs
            .open_atomic(FUSE_ROOT_ID, "compat.txt", O_CREAT | 0o2, 0o644, 0)
            .unwrap();
        assert!(entry.nodeid >= 2);
        vfs.release(fh).unwrap();
        assert_eq!(transport.metrics_snapshot().open_atomic_calls, 0);

        vfs.destroy().unwrap();
        handle.join().unwrap();
    }

    // 7b. Daemon advertises 7.48 with FUSE_PER_INODE_NO_OPEN (without global FUSE_NO_OPEN_SUPPORT).
    {
        let transport = Arc::new(FuseTransport::new());
        let daemon = Arc::new(Mutex::new(MemFuseDaemon::new(DaemonOptions {
            minor: 48,
            caps: FuseCapabilities(FUSE_PER_INODE_NO_OPEN | FUSE_ABORT_ERROR | FUSE_INIT_EXT),
            mark_per_inode_no_open: true,
            ..DaemonOptions::default()
        })));
        let handle = spawn_classic_daemon(Arc::clone(&transport), Arc::clone(&daemon));

        let vfs = FuseVfs::with_defaults(Arc::clone(&transport));
        let session = vfs.init().unwrap();
        assert_eq!(session.minor, 48);
        assert!(!session.no_open_support);
        assert!(session.per_inode_no_open);

        let (entry, fh1) = vfs
            .create(FUSE_ROOT_ID, "ro.bin", 0o2, 0o444, 0)
            .unwrap();
        vfs.release(fh1).unwrap();

        // Inode has FUSE_ATTR_NO_OPEN cached -> subsequent open takes 0 daemon round-trips!
        let before = transport.metrics_snapshot();
        let fh2 = vfs.open(entry.nodeid, 0).unwrap();
        assert!(fh2.synthetic_no_open);
        vfs.release(fh2).unwrap();
        let after = transport.metrics_snapshot();
        assert_eq!(after.total_daemon_requests - before.total_daemon_requests, 0);
        assert_eq!(after.no_open_skips - before.no_open_skips, 1);

        vfs.destroy().unwrap();
        handle.join().unwrap();
    }
}

// ===========================================================================
// 8. Daemon-initiated notifications: INVAL_ENTRY, DELETE, INC_EPOCH, PRUNE
// ===========================================================================

#[test]
fn test_daemon_notifications_inval_entry_delete_epoch_and_prune() {
    let transport = Arc::new(FuseTransport::new());
    let daemon = Arc::new(Mutex::new(MemFuseDaemon::new(DaemonOptions::default())));
    let handle = spawn_classic_daemon(Arc::clone(&transport), Arc::clone(&daemon));

    let vfs = FuseVfs::with_defaults(Arc::clone(&transport));
    vfs.init().unwrap();

    let (e1, fh1) = vfs.create(FUSE_ROOT_ID, "a.txt", 0o2, 0o644, 0).unwrap();
    let (e2, fh2) = vfs.create(FUSE_ROOT_ID, "b.txt", 0o2, 0o644, 0).unwrap();
    let (e3, fh3) = vfs.create(FUSE_ROOT_ID, "c.txt", 0o2, 0o644, 0).unwrap();
    vfs.release(fh1).unwrap();
    vfs.release(fh2).unwrap();
    vfs.release(fh3).unwrap();

    // NOTIFY_INVAL_ENTRY for "a.txt"
    let mut pkt = Vec::new();
    let name_a = b"a.txt";
    FuseOutHeader {
        len: (FuseOutHeader::SIZE + FuseNotifyInvalEntryOut::SIZE + name_a.len()) as u32,
        error: FuseNotifyCode::InvalEntry as i32,
        unique: 0,
    }
    .encode_into(&mut pkt);
    FuseNotifyInvalEntryOut {
        parent: FUSE_ROOT_ID,
        namelen: name_a.len() as u32,
        flags: 0,
    }
    .encode_into(&mut pkt);
    pkt.extend_from_slice(name_a);
    transport.dev_write(&pkt).unwrap();
    assert_eq!(
        vfs.cache().lookup_dentry(FUSE_ROOT_ID, "a.txt"),
        hypercage_fuse::cache::DentryLookup::Miss
    );

    // NOTIFY_DELETE for "b.txt"
    let mut pkt = Vec::new();
    let name_b = b"b.txt";
    FuseOutHeader {
        len: (FuseOutHeader::SIZE + FuseNotifyDeleteOut::SIZE + name_b.len()) as u32,
        error: FuseNotifyCode::Delete as i32,
        unique: 0,
    }
    .encode_into(&mut pkt);
    FuseNotifyDeleteOut {
        parent: FUSE_ROOT_ID,
        child: e2.nodeid,
        namelen: name_b.len() as u32,
        padding: 0,
    }
    .encode_into(&mut pkt);
    pkt.extend_from_slice(name_b);
    transport.dev_write(&pkt).unwrap();
    assert_eq!(
        vfs.cache().lookup_dentry(FUSE_ROOT_ID, "b.txt"),
        hypercage_fuse::cache::DentryLookup::Miss
    );
    assert!(vfs.cache().get_attr(e2.nodeid).is_none());

    // NOTIFY_PRUNE (7.45) for e3.nodeid
    let mut pkt = Vec::new();
    FuseOutHeader {
        len: (FuseOutHeader::SIZE + FuseNotifyPruneOut::SIZE + 8) as u32,
        error: FuseNotifyCode::Prune as i32,
        unique: 0,
    }
    .encode_into(&mut pkt);
    FuseNotifyPruneOut {
        count: 1,
        padding: 0,
        spare: 0,
    }
    .encode_into(&mut pkt);
    pkt.extend_from_slice(&e3.nodeid.to_le_bytes());
    transport.dev_write(&pkt).unwrap();
    assert!(vfs.cache().get_attr(e3.nodeid).is_none());

    // NOTIFY_INC_EPOCH (7.44) bumps cache epoch and invalidates e1 attr
    assert!(vfs.cache().get_attr(e1.nodeid).is_some());
    let mut pkt = Vec::new();
    FuseOutHeader {
        len: FuseOutHeader::SIZE as u32,
        error: FuseNotifyCode::IncEpoch as i32,
        unique: 0,
    }
    .encode_into(&mut pkt);
    transport.dev_write(&pkt).unwrap();
    assert_eq!(vfs.cache().epoch(), 1);
    assert!(vfs.cache().get_attr(e1.nodeid).is_none());

    assert_eq!(transport.metrics_snapshot().notifications_received, 4);
    vfs.destroy().unwrap();
    handle.join().unwrap();
}

// ===========================================================================
// 9. FUSE 7.48 FUSE_OPEN_ATOMIC -ENOSYS latch + transparent fallback & FUSE_STATFS
// ===========================================================================

#[test]
fn test_open_atomic_enosys_latch_and_transparent_fallback() {
    let transport = Arc::new(FuseTransport::new());
    let daemon = Arc::new(Mutex::new(MemFuseDaemon::new(DaemonOptions {
        minor: 48,
        caps: FuseCapabilities(FUSE_ASYNC_READ | FUSE_ABORT_ERROR | FUSE_INIT_EXT),
        entry_ttl_secs: 0,
        attr_ttl_secs: 0,
        reject_open_atomic_enosys: true,
        ..DaemonOptions::default()
    })));
    let handle = spawn_classic_daemon(Arc::clone(&transport), Arc::clone(&daemon));

    let vfs = FuseVfs::with_defaults(Arc::clone(&transport));
    let session = vfs.init().unwrap();
    assert_eq!(session.minor, 48);
    assert!(session.open_atomic);
    assert!(!vfs.is_open_atomic_disabled());

    // First open_atomic with O_CREAT hits daemon -> daemon replies -ENOSYS ->
    // FuseVfs latches open_atomic_disabled and transparently falls back to FUSE_CREATE!
    let (e1, fh1) = vfs
        .open_atomic(FUSE_ROOT_ID, "fallback_create.txt", O_CREAT | 0o2, 0o644, 0)
        .unwrap();
    assert!(vfs.is_open_atomic_disabled());
    assert!(!vfs.negotiated_session().unwrap().open_atomic);
    vfs.write(&fh1, 0, b"hello-fallback").unwrap();
    assert_eq!(vfs.read(&fh1, 0, 64).unwrap(), b"hello-fallback");
    vfs.release(fh1).unwrap();

    // Subsequent open_atomic WITHOUT O_CREAT must skip OpenAtomic completely and use lookup+open.
    let (e2, fh2) = vfs
        .open_atomic(FUSE_ROOT_ID, "fallback_create.txt", 0, 0, 0)
        .unwrap();
    assert_eq!(e2.nodeid, e1.nodeid);
    assert_eq!(vfs.read(&fh2, 0, 64).unwrap(), b"hello-fallback");
    vfs.release(fh2).unwrap();

    // Subsequent open_atomic WITH O_CREAT on an existing file (no O_EXCL) must also succeed!
    let (e3, fh3) = vfs
        .open_atomic(FUSE_ROOT_ID, "fallback_create.txt", O_CREAT | 0o2, 0o644, 0)
        .unwrap();
    assert_eq!(e3.nodeid, e1.nodeid);
    vfs.release(fh3).unwrap();

    // Subsequent open_atomic WITH O_CREAT on a second new file must NOT send OpenAtomic again.
    let (e4, fh4) = vfs
        .open_atomic(FUSE_ROOT_ID, "second_file.txt", O_CREAT | 0o2, 0o644, 0)
        .unwrap();
    assert_ne!(e4.nodeid, e1.nodeid);
    vfs.release(fh4).unwrap();

    // Verify daemon saw OpenAtomic EXACTLY ONCE (never sent again after -ENOSYS latch).
    let counts = daemon.lock().unwrap().op_counts.clone();
    assert_eq!(counts.get(&FuseOpcode::OpenAtomic.as_u32()).copied(), Some(1));
    assert_eq!(transport.metrics_snapshot().open_atomic_calls, 1);
    assert!(counts.get(&FuseOpcode::Create.as_u32()).copied().unwrap_or(0) >= 2);
    assert!(counts.get(&FuseOpcode::Lookup.as_u32()).copied().unwrap_or(0) >= 1);
    assert!(counts.get(&FuseOpcode::Open.as_u32()).copied().unwrap_or(0) >= 1);

    vfs.destroy().unwrap();
    handle.join().unwrap();
}

#[test]
fn test_statfs_full_compat_and_enosys() {
    // 1. Full 80-byte FUSE_STATFS reply
    {
        let transport = Arc::new(FuseTransport::new());
        let daemon = Arc::new(Mutex::new(MemFuseDaemon::new(DaemonOptions {
            minor: 48,
            statfs_mode: StatfsMode::Full80,
            ..DaemonOptions::default()
        })));
        let handle = spawn_classic_daemon(Arc::clone(&transport), Arc::clone(&daemon));
        let vfs = FuseVfs::with_defaults(Arc::clone(&transport));
        vfs.init().unwrap();

        let st = vfs.statfs(FUSE_ROOT_ID).unwrap();
        assert_eq!(st.st.blocks, 1024);
        assert_eq!(st.st.bfree, 512);
        assert_eq!(st.st.bavail, 512);
        assert_eq!(st.st.files, 1000);
        assert_eq!(st.st.ffree, 900);
        assert_eq!(st.st.bsize, 4096);
        assert_eq!(st.st.namelen, 255);
        assert_eq!(st.st.frsize, 4096);

        vfs.destroy().unwrap();
        handle.join().unwrap();
    }

    // 2. 48-byte FUSE_COMPAT_STATFS_SIZE reply from older daemon
    {
        let transport = Arc::new(FuseTransport::new());
        let daemon = Arc::new(Mutex::new(MemFuseDaemon::new(DaemonOptions {
            minor: 31,
            statfs_mode: StatfsMode::Compat48,
            ..DaemonOptions::default()
        })));
        let handle = spawn_classic_daemon(Arc::clone(&transport), Arc::clone(&daemon));
        let vfs = FuseVfs::with_defaults(Arc::clone(&transport));
        vfs.init().unwrap();

        let st = vfs.statfs(FUSE_ROOT_ID).unwrap();
        assert_eq!(st.st.blocks, 2048);
        assert_eq!(st.st.bfree, 1024);
        assert_eq!(st.st.bavail, 768);
        assert_eq!(st.st.files, 4096);
        assert_eq!(st.st.ffree, 3000);
        assert_eq!(st.st.bsize, 4096);
        assert_eq!(st.st.namelen, 255);
        assert_eq!(st.st.frsize, 4096);

        vfs.destroy().unwrap();
        handle.join().unwrap();
    }

    // 3. Daemon returns -ENOSYS for FUSE_STATFS -> cleanly surfaced as FuseError::Errno(ENOSYS)
    {
        let transport = Arc::new(FuseTransport::new());
        let daemon = Arc::new(Mutex::new(MemFuseDaemon::new(DaemonOptions {
            minor: 48,
            statfs_mode: StatfsMode::Enosys,
            ..DaemonOptions::default()
        })));
        let handle = spawn_classic_daemon(Arc::clone(&transport), Arc::clone(&daemon));
        let vfs = FuseVfs::with_defaults(Arc::clone(&transport));
        vfs.init().unwrap();

        assert_eq!(
            vfs.statfs(FUSE_ROOT_ID).unwrap_err(),
            FuseError::Errno(errno::ENOSYS)
        );

        vfs.destroy().unwrap();
        handle.join().unwrap();
    }
}

// ===========================================================================
// 11. Milestone 5H: FUSE_NO_OPEN_SUPPORT read caching + full invalidation
// ===========================================================================

#[test]
fn test_no_open_support_read_cache_and_invalidation() {
    let transport = Arc::new(FuseTransport::new());
    let daemon = Arc::new(Mutex::new(MemFuseDaemon::new(DaemonOptions {
        minor: 48,
        caps: FuseCapabilities(
            FUSE_NO_OPEN_SUPPORT
                | FUSE_NO_OPENDIR_SUPPORT
                | FUSE_AUTO_INVAL_DATA
                | FUSE_EXPLICIT_INVAL_DATA
                | FUSE_ABORT_ERROR
                | FUSE_INIT_EXT,
        ),
        entry_ttl_secs: 60,
        attr_ttl_secs: 60,
        ..DaemonOptions::default()
    })));
    let handle = spawn_classic_daemon(Arc::clone(&transport), Arc::clone(&daemon));

    let vfs = FuseVfs::with_defaults(Arc::clone(&transport));
    let session = vfs.init().unwrap();
    assert!(session.no_open_support);

    // Create a file and populate it with 4096 bytes.
    let (entry, create_fh) = vfs
        .create(FUSE_ROOT_ID, "cached_no_open.bin", 0o2, 0o644, 0)
        .unwrap();
    let payload_a = vec![0xAAu8; 4096];
    assert_eq!(vfs.write(&create_fh, 0, &payload_a).unwrap(), 4096);
    vfs.release(create_fh).unwrap();

    // Synthetic open under FUSE_NO_OPEN_SUPPORT enables FOPEN_KEEP_CACHE by default.
    let fh = vfs.open(entry.nodeid, 0).unwrap();
    assert!(fh.synthetic_no_open);
    assert_ne!(fh.open_flags & FOPEN_KEEP_CACHE, 0);
    assert!(!fh.is_direct_io());

    // First read fetches from daemon; next 500 reads must all hit in-VMM page cache!
    let reads_before = *daemon
        .lock()
        .unwrap()
        .op_counts
        .get(&FuseOpcode::Read.as_u32())
        .unwrap_or(&0);
    for _ in 0..501 {
        let data = vfs.read(&fh, 0, 4096).unwrap();
        assert_eq!(data, payload_a);
    }
    let reads_after_cached = *daemon
        .lock()
        .unwrap()
        .op_counts
        .get(&FuseOpcode::Read.as_u32())
        .unwrap_or(&0);
    assert_eq!(
        reads_after_cached - reads_before,
        1,
        "FUSE_NO_OPEN_SUPPORT must cache reads after first FUSE_READ"
    );

    // 1. O_DIRECT bypasses the in-VMM read cache even under FUSE_NO_OPEN_SUPPORT.
    let direct_fh = vfs
        .open(entry.nodeid, hypercage_fuse::vfs::O_DIRECT)
        .unwrap();
    assert!(direct_fh.synthetic_no_open);
    assert!(direct_fh.is_direct_io());
    let _ = vfs.read(&direct_fh, 0, 4096).unwrap();
    let reads_after_direct = *daemon
        .lock()
        .unwrap()
        .op_counts
        .get(&FuseOpcode::Read.as_u32())
        .unwrap_or(&0);
    assert_eq!(reads_after_direct - reads_after_cached, 1);

    // 2. Write invalidates the affected cached range so subsequent read sees new bytes.
    let patch = vec![0xBBu8; 64];
    assert_eq!(vfs.write(&fh, 0, &patch).unwrap(), 64);
    let after_write = vfs.read(&fh, 0, 4096).unwrap();
    assert_eq!(&after_write[..64], &patch[..]);
    assert_eq!(&after_write[64..], &payload_a[64..]);

    // 3. ftruncate / setattr FATTR_SIZE invalidates cached pages beyond new size.
    vfs.setattr(
        entry.nodeid,
        FuseSetattrIn {
            valid: FATTR_SIZE,
            size: 128,
            ..Default::default()
        },
    )
    .unwrap();
    let after_trunc = vfs.read(&fh, 0, 4096).unwrap();
    assert_eq!(after_trunc.len(), 128);

    // 4. setattr FATTR_MTIME invalidates cached read pages.
    let reads_before_mtime = *daemon
        .lock()
        .unwrap()
        .op_counts
        .get(&FuseOpcode::Read.as_u32())
        .unwrap_or(&0);
    vfs.setattr(
        entry.nodeid,
        FuseSetattrIn {
            valid: hypercage_fuse::abi::FATTR_MTIME,
            mtime: 1_700_000_000,
            ..Default::default()
        },
    )
    .unwrap();
    let _ = vfs.read(&fh, 0, 128).unwrap();
    let reads_after_mtime = *daemon
        .lock()
        .unwrap()
        .op_counts
        .get(&FuseOpcode::Read.as_u32())
        .unwrap_or(&0);
    assert_eq!(
        reads_after_mtime - reads_before_mtime,
        1,
        "setattr FATTR_MTIME must invalidate cached read pages"
    );

    // 5. Explicit FUSE_NOTIFY_INVAL_INODE invalidates cached read pages.
    let reads_before_inval = reads_after_mtime;
    let mut pkt = Vec::new();
    FuseOutHeader {
        len: (FuseOutHeader::SIZE + FuseNotifyInvalInodeOut::SIZE) as u32,
        error: FuseNotifyCode::InvalInode as i32,
        unique: 0,
    }
    .encode_into(&mut pkt);
    FuseNotifyInvalInodeOut {
        ino: entry.nodeid,
        off: 0,
        len: 0,
    }
    .encode_into(&mut pkt);
    transport.dev_write(&pkt).unwrap();
    let _ = vfs.read(&fh, 0, 128).unwrap();
    let reads_after_inval = *daemon
        .lock()
        .unwrap()
        .op_counts
        .get(&FuseOpcode::Read.as_u32())
        .unwrap_or(&0);
    assert_eq!(
        reads_after_inval - reads_before_inval,
        1,
        "FUSE_NOTIFY_INVAL_INODE must invalidate cached read pages"
    );

    // 6. Rename + unlink invalidate cached read pages for affected inodes.
    vfs.rename(
        FUSE_ROOT_ID,
        "cached_no_open.bin",
        FUSE_ROOT_ID,
        "renamed_no_open.bin",
        0,
    )
    .unwrap();
    assert!(
        vfs.cache().read_cached_for_read(entry.nodeid, 0, 128).is_none(),
        "rename must invalidate cached read pages of moved inode"
    );
    let _ = vfs.read(&fh, 0, 128).unwrap();
    assert!(vfs.cache().read_cached_for_read(entry.nodeid, 0, 128).is_some());
    vfs.unlink(FUSE_ROOT_ID, "renamed_no_open.bin").unwrap();
    assert!(
        vfs.cache().read_cached_for_read(entry.nodeid, 0, 128).is_none(),
        "unlink must invalidate cached read pages of deleted inode"
    );

    vfs.release(direct_fh).unwrap();
    vfs.release(fh).unwrap();
    vfs.destroy().unwrap();
    handle.join().unwrap();
}
