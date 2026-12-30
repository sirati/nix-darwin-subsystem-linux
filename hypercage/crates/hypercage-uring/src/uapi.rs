#![forbid(unsafe_code)]

//! Linux `io_uring` UAPI structs, offsets, flags, register opcodes, and SQE opcodes.
//!
//! All wire encodings follow the exact Linux x86_64/arm64 `include/uapi/linux/io_uring.h`
//! binary layout so unmodified Linux binaries and `liburing` applications work natively.

use crate::errno::EINVAL;

// ---------------------------------------------------------------------------
// `io_uring_setup` flags
// ---------------------------------------------------------------------------
pub const IORING_SETUP_IOPOLL: u32 = 1 << 0;
pub const IORING_SETUP_SQPOLL: u32 = 1 << 1;
pub const IORING_SETUP_SQ_AFF: u32 = 1 << 2;
pub const IORING_SETUP_CQSIZE: u32 = 1 << 3;
pub const IORING_SETUP_CLAMP: u32 = 1 << 4;
pub const IORING_SETUP_ATTACH_WQ: u32 = 1 << 5;
pub const IORING_SETUP_R_DISABLED: u32 = 1 << 6;
pub const IORING_SETUP_SUBMIT_ALL: u32 = 1 << 7;
pub const IORING_SETUP_COOP_TASKRUN: u32 = 1 << 8;
pub const IORING_SETUP_TASKRUN_FLAG: u32 = 1 << 9;
pub const IORING_SETUP_SQE128: u32 = 1 << 10;
pub const IORING_SETUP_CQE32: u32 = 1 << 11;
pub const IORING_SETUP_SINGLE_ISSUER: u32 = 1 << 12;
pub const IORING_SETUP_DEFER_TASKRUN: u32 = 1 << 13;

/// Bitmask of all recognized `io_uring_setup` flags.
pub const IORING_SETUP_KNOWN_FLAGS: u32 = IORING_SETUP_IOPOLL
    | IORING_SETUP_SQPOLL
    | IORING_SETUP_SQ_AFF
    | IORING_SETUP_CQSIZE
    | IORING_SETUP_CLAMP
    | IORING_SETUP_ATTACH_WQ
    | IORING_SETUP_R_DISABLED
    | IORING_SETUP_SUBMIT_ALL
    | IORING_SETUP_COOP_TASKRUN
    | IORING_SETUP_TASKRUN_FLAG
    | IORING_SETUP_SQE128
    | IORING_SETUP_CQE32
    | IORING_SETUP_SINGLE_ISSUER
    | IORING_SETUP_DEFER_TASKRUN;

// ---------------------------------------------------------------------------
// `io_uring_params.features` flags
// ---------------------------------------------------------------------------
pub const IORING_FEAT_SINGLE_MMAP: u32 = 1 << 0;
pub const IORING_FEAT_NODROP: u32 = 1 << 1;
pub const IORING_FEAT_SUBMIT_STABLE: u32 = 1 << 2;
pub const IORING_FEAT_RW_CUR_POS: u32 = 1 << 3;
pub const IORING_FEAT_CUR_PERSONALITY: u32 = 1 << 4;
pub const IORING_FEAT_FAST_POLL: u32 = 1 << 5;
pub const IORING_FEAT_POLL_32BITS: u32 = 1 << 6;
pub const IORING_FEAT_SQPOLL_NONFIXED: u32 = 1 << 7;
pub const IORING_FEAT_EXT_ARG: u32 = 1 << 8;
pub const IORING_FEAT_NATIVE_WORKERS: u32 = 1 << 9;
pub const IORING_FEAT_RSRC_TAGS: u32 = 1 << 10;
pub const IORING_FEAT_CQE_SKIP: u32 = 1 << 11;
pub const IORING_FEAT_LINKED_FILE: u32 = 1 << 12;

/// Advertised feature set of `hypercage-uring`.
pub const HYPERCAGE_URING_FEATURES: u32 = IORING_FEAT_NODROP
    | IORING_FEAT_SUBMIT_STABLE
    | IORING_FEAT_RW_CUR_POS
    | IORING_FEAT_FAST_POLL
    | IORING_FEAT_POLL_32BITS
    | IORING_FEAT_SQPOLL_NONFIXED
    | IORING_FEAT_NATIVE_WORKERS
    | IORING_FEAT_CQE_SKIP
    | IORING_FEAT_LINKED_FILE;

// ---------------------------------------------------------------------------
// `mmap` ring offsets
// ---------------------------------------------------------------------------
pub const IORING_OFF_SQ_RING: u64 = 0;
pub const IORING_OFF_CQ_RING: u64 = 0x0800_0000;
pub const IORING_OFF_SQES: u64 = 0x1000_0000;

// ---------------------------------------------------------------------------
// SQ / CQ ring flags
// ---------------------------------------------------------------------------
pub const IORING_SQ_NEED_WAKEUP: u32 = 1 << 0;
pub const IORING_SQ_CQ_OVERFLOW: u32 = 1 << 1;
pub const IORING_SQ_TASKRUN: u32 = 1 << 2;

pub const IORING_CQ_EVENTFD_DISABLED: u32 = 1 << 0;

// ---------------------------------------------------------------------------
// `io_uring_enter` flags
// ---------------------------------------------------------------------------
pub const IORING_ENTER_GETEVENTS: u32 = 1 << 0;
pub const IORING_ENTER_SQ_WAKEUP: u32 = 1 << 1;
pub const IORING_ENTER_SQ_WAIT: u32 = 1 << 2;
pub const IORING_ENTER_EXT_ARG: u32 = 1 << 3;
pub const IORING_ENTER_REGISTERED_RING: u32 = 1 << 4;

/// Bitmask of all recognized `io_uring_enter` flags.
pub const IORING_ENTER_KNOWN_FLAGS: u32 = IORING_ENTER_GETEVENTS
    | IORING_ENTER_SQ_WAKEUP
    | IORING_ENTER_SQ_WAIT
    | IORING_ENTER_EXT_ARG
    | IORING_ENTER_REGISTERED_RING;

// ---------------------------------------------------------------------------
// SQE flags (`sqe.flags`)
// ---------------------------------------------------------------------------
pub const IOSQE_FIXED_FILE: u8 = 1 << 0;
pub const IOSQE_IO_DRAIN: u8 = 1 << 1;
pub const IOSQE_IO_LINK: u8 = 1 << 2;
pub const IOSQE_IO_HARDLINK: u8 = 1 << 3;
pub const IOSQE_ASYNC: u8 = 1 << 4;
pub const IOSQE_BUFFER_SELECT: u8 = 1 << 5;
pub const IOSQE_CQE_SKIP_SUCCESS: u8 = 1 << 6;

// ---------------------------------------------------------------------------
// `io_uring_register` opcodes
// ---------------------------------------------------------------------------
pub const IORING_REGISTER_BUFFERS: u32 = 0;
pub const IORING_UNREGISTER_BUFFERS: u32 = 1;
pub const IORING_REGISTER_FILES: u32 = 2;
pub const IORING_UNREGISTER_FILES: u32 = 3;
pub const IORING_REGISTER_EVENTFD: u32 = 4;
pub const IORING_UNREGISTER_EVENTFD: u32 = 5;
pub const IORING_REGISTER_FILES_UPDATE: u32 = 6;
pub const IORING_REGISTER_PROBE: u32 = 8;
pub const IORING_REGISTER_RESTRICTIONS: u32 = 11;
pub const IORING_REGISTER_RING_FDS: u32 = 20;
pub const IORING_UNREGISTER_RING_FDS: u32 = 21;

pub const IO_URING_OP_SUPPORTED: u16 = 1 << 0;

// ---------------------------------------------------------------------------
// SQE opcodes (`sqe.opcode`)
// ---------------------------------------------------------------------------
pub const IORING_OP_NOP: u8 = 0;
pub const IORING_OP_READV: u8 = 1;
pub const IORING_OP_WRITEV: u8 = 2;
pub const IORING_OP_FSYNC: u8 = 3;
pub const IORING_OP_READ_FIXED: u8 = 4;
pub const IORING_OP_WRITE_FIXED: u8 = 5;
pub const IORING_OP_POLL_ADD: u8 = 6;
pub const IORING_OP_POLL_REMOVE: u8 = 7;
pub const IORING_OP_SENDMSG: u8 = 9;
pub const IORING_OP_TIMEOUT: u8 = 11;
pub const IORING_OP_TIMEOUT_REMOVE: u8 = 12;
pub const IORING_OP_ACCEPT: u8 = 13;
pub const IORING_OP_ASYNC_CANCEL: u8 = 14;
pub const IORING_OP_CONNECT: u8 = 16;
pub const IORING_OP_OPENAT: u8 = 18;
pub const IORING_OP_CLOSE: u8 = 19;
pub const IORING_OP_STATX: u8 = 21;
pub const IORING_OP_READ: u8 = 22;
pub const IORING_OP_WRITE: u8 = 23;
pub const IORING_OP_SEND: u8 = 26;
pub const IORING_OP_RECV: u8 = 27;
pub const IORING_OP_SPLICE: u8 = 30;
pub const IORING_OP_MSG_RING: u8 = 40;
pub const IORING_OP_SOCKET: u8 = 45;
pub const IORING_OP_URING_CMD: u8 = 46;
pub const IORING_OP_LAST: u8 = 47;

/// All opcodes supported by `hypercage-uring` (used for `IORING_REGISTER_PROBE`).
pub const SUPPORTED_OPCODES: &[u8] = &[
    IORING_OP_NOP,
    IORING_OP_READV,
    IORING_OP_WRITEV,
    IORING_OP_FSYNC,
    IORING_OP_READ_FIXED,
    IORING_OP_WRITE_FIXED,
    IORING_OP_POLL_ADD,
    IORING_OP_POLL_REMOVE,
    IORING_OP_SENDMSG,
    IORING_OP_TIMEOUT,
    IORING_OP_TIMEOUT_REMOVE,
    IORING_OP_ACCEPT,
    IORING_OP_ASYNC_CANCEL,
    IORING_OP_CONNECT,
    IORING_OP_OPENAT,
    IORING_OP_CLOSE,
    IORING_OP_STATX,
    IORING_OP_READ,
    IORING_OP_WRITE,
    IORING_OP_SEND,
    IORING_OP_RECV,
    IORING_OP_SPLICE,
    IORING_OP_MSG_RING,
    IORING_OP_SOCKET,
    IORING_OP_URING_CMD,
];

// ---------------------------------------------------------------------------
// Per-opcode flags
// ---------------------------------------------------------------------------
pub const IORING_FSYNC_DATASYNC: u32 = 1 << 0;

pub const IORING_TIMEOUT_ABS: u32 = 1 << 0;
pub const IORING_TIMEOUT_UPDATE: u32 = 1 << 1;
pub const IORING_TIMEOUT_BOOTTIME: u32 = 1 << 2;
pub const IORING_TIMEOUT_REALTIME: u32 = 1 << 3;
pub const IORING_TIMEOUT_ETIME_SUCCESS: u32 = 1 << 5;
pub const IORING_TIMEOUT_MULTISHOT: u32 = 1 << 6;

pub const IORING_POLL_ADD_MULTI: u32 = 1 << 0;
pub const IORING_POLL_UPDATE_EVENTS: u32 = 1 << 1;
pub const IORING_POLL_UPDATE_USER_DATA: u32 = 1 << 2;
pub const IORING_POLL_ADD_LEVEL: u32 = 1 << 3;

pub const IORING_ACCEPT_MULTISHOT: u16 = 1 << 0;

pub const IORING_ASYNC_CANCEL_ALL: u32 = 1 << 0;
pub const IORING_ASYNC_CANCEL_FD: u32 = 1 << 1;
pub const IORING_ASYNC_CANCEL_ANY: u32 = 1 << 2;
pub const IORING_ASYNC_CANCEL_FD_FIXED: u32 = 1 << 3;

pub const SPLICE_F_FD_IN_FIXED: u32 = 1 << 31;

pub const IORING_MSG_DATA: u64 = 0;
pub const IORING_MSG_SEND_FD: u64 = 1;
pub const IORING_MSG_RING_CQE_SKIP: u32 = 1 << 0;
pub const IORING_MSG_RING_FLAGS_PASS: u32 = 1 << 1;

pub const IORING_CQE_F_MORE: u32 = 1 << 1;

pub const IORING_FILE_INDEX_ALLOC: u32 = u32::MAX;

// Standard Linux `poll(2)` event masks.
pub const POLLIN: u32 = 0x0001;
pub const POLLPRI: u32 = 0x0002;
pub const POLLOUT: u32 = 0x0004;
pub const POLLERR: u32 = 0x0008;
pub const POLLHUP: u32 = 0x0010;
pub const POLLNVAL: u32 = 0x0020;

// Ring header layout constants (compatible with `liburing` and HyperCage FUSE_OVER_IO_URING).
pub const SQ_RING_HEAD_OFF: u32 = 0;
pub const SQ_RING_TAIL_OFF: u32 = 4;
pub const SQ_RING_MASK_OFF: u32 = 8;
pub const SQ_RING_ENTRIES_OFF: u32 = 12;
pub const SQ_RING_FLAGS_OFF: u32 = 16;
pub const SQ_RING_DROPPED_OFF: u32 = 20;
pub const SQ_RING_ARRAY_OFF: u32 = 64;

pub const CQ_RING_HEAD_OFF: u32 = 0;
pub const CQ_RING_TAIL_OFF: u32 = 4;
pub const CQ_RING_MASK_OFF: u32 = 8;
pub const CQ_RING_ENTRIES_OFF: u32 = 12;
pub const CQ_RING_OVERFLOW_OFF: u32 = 16;
pub const CQ_RING_FLAGS_OFF: u32 = 24;
pub const CQ_RING_CQES_OFF: u32 = 64;

pub const MAX_SQ_ENTRIES: u32 = 32_768;
pub const MAX_CQ_ENTRIES: u32 = 65_536;
pub const MAX_SQ_IDLE_MS: u32 = 10_000;
pub const MAX_LINK_CHAIN_DEPTH: usize = 256;
pub const MAX_CQ_OVERFLOW: usize = 16_384;
pub const MAX_REGISTERED_FILES: usize = 16_384;
pub const MAX_REGISTERED_BUFFERS: usize = 16_384;
pub const MAX_REGISTERED_BUFFER_TOTAL_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_REGISTERED_RINGS: usize = 256;
pub const MAX_RESTRICTIONS: usize = 256;
pub const MAX_PENDING_POLLS: usize = 4096;
pub const MAX_PENDING_TIMEOUTS: usize = 4096;
pub const MAX_WORKER_QUEUE_JOBS: usize = 4096;

// ---------------------------------------------------------------------------
// Wire structs (`io_sqring_offsets`, `io_cqring_offsets`, `io_uring_params`,
//               `io_uring_sqe`, `io_uring_cqe`, `io_uring_files_update`, etc.)
// ---------------------------------------------------------------------------

/// Linux `struct io_sqring_offsets` (40 bytes).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IoSqringOffsets {
    pub head: u32,
    pub tail: u32,
    pub ring_mask: u32,
    pub ring_entries: u32,
    pub flags: u32,
    pub dropped: u32,
    pub array: u32,
    pub resv1: u32,
    pub user_addr: u64,
}

impl IoSqringOffsets {
    pub const SIZE: usize = 40;

    pub const fn standard() -> Self {
        Self {
            head: SQ_RING_HEAD_OFF,
            tail: SQ_RING_TAIL_OFF,
            ring_mask: SQ_RING_MASK_OFF,
            ring_entries: SQ_RING_ENTRIES_OFF,
            flags: SQ_RING_FLAGS_OFF,
            dropped: SQ_RING_DROPPED_OFF,
            array: SQ_RING_ARRAY_OFF,
            resv1: 0,
            user_addr: 0,
        }
    }

    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut b = [0u8; Self::SIZE];
        b[0..4].copy_from_slice(&self.head.to_le_bytes());
        b[4..8].copy_from_slice(&self.tail.to_le_bytes());
        b[8..12].copy_from_slice(&self.ring_mask.to_le_bytes());
        b[12..16].copy_from_slice(&self.ring_entries.to_le_bytes());
        b[16..20].copy_from_slice(&self.flags.to_le_bytes());
        b[20..24].copy_from_slice(&self.dropped.to_le_bytes());
        b[24..28].copy_from_slice(&self.array.to_le_bytes());
        b[28..32].copy_from_slice(&self.resv1.to_le_bytes());
        b[32..40].copy_from_slice(&self.user_addr.to_le_bytes());
        b
    }

    pub fn decode(b: &[u8]) -> Result<Self, i32> {
        if b.len() < Self::SIZE {
            return Err(EINVAL);
        }
        Ok(Self {
            head: u32::from_le_bytes(b[0..4].try_into().unwrap()),
            tail: u32::from_le_bytes(b[4..8].try_into().unwrap()),
            ring_mask: u32::from_le_bytes(b[8..12].try_into().unwrap()),
            ring_entries: u32::from_le_bytes(b[12..16].try_into().unwrap()),
            flags: u32::from_le_bytes(b[16..20].try_into().unwrap()),
            dropped: u32::from_le_bytes(b[20..24].try_into().unwrap()),
            array: u32::from_le_bytes(b[24..28].try_into().unwrap()),
            resv1: u32::from_le_bytes(b[28..32].try_into().unwrap()),
            user_addr: u64::from_le_bytes(b[32..40].try_into().unwrap()),
        })
    }
}

/// Linux `struct io_cqring_offsets` (40 bytes).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IoCqringOffsets {
    pub head: u32,
    pub tail: u32,
    pub ring_mask: u32,
    pub ring_entries: u32,
    pub overflow: u32,
    pub cqes: u32,
    pub flags: u32,
    pub resv1: u32,
    pub user_addr: u64,
}

impl IoCqringOffsets {
    pub const SIZE: usize = 40;

    pub const fn standard() -> Self {
        Self {
            head: CQ_RING_HEAD_OFF,
            tail: CQ_RING_TAIL_OFF,
            ring_mask: CQ_RING_MASK_OFF,
            ring_entries: CQ_RING_ENTRIES_OFF,
            overflow: CQ_RING_OVERFLOW_OFF,
            cqes: CQ_RING_CQES_OFF,
            flags: CQ_RING_FLAGS_OFF,
            resv1: 0,
            user_addr: 0,
        }
    }

    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut b = [0u8; Self::SIZE];
        b[0..4].copy_from_slice(&self.head.to_le_bytes());
        b[4..8].copy_from_slice(&self.tail.to_le_bytes());
        b[8..12].copy_from_slice(&self.ring_mask.to_le_bytes());
        b[12..16].copy_from_slice(&self.ring_entries.to_le_bytes());
        b[16..20].copy_from_slice(&self.overflow.to_le_bytes());
        b[20..24].copy_from_slice(&self.cqes.to_le_bytes());
        b[24..28].copy_from_slice(&self.flags.to_le_bytes());
        b[28..32].copy_from_slice(&self.resv1.to_le_bytes());
        b[32..40].copy_from_slice(&self.user_addr.to_le_bytes());
        b
    }

    pub fn decode(b: &[u8]) -> Result<Self, i32> {
        if b.len() < Self::SIZE {
            return Err(EINVAL);
        }
        Ok(Self {
            head: u32::from_le_bytes(b[0..4].try_into().unwrap()),
            tail: u32::from_le_bytes(b[4..8].try_into().unwrap()),
            ring_mask: u32::from_le_bytes(b[8..12].try_into().unwrap()),
            ring_entries: u32::from_le_bytes(b[12..16].try_into().unwrap()),
            overflow: u32::from_le_bytes(b[16..20].try_into().unwrap()),
            cqes: u32::from_le_bytes(b[20..24].try_into().unwrap()),
            flags: u32::from_le_bytes(b[24..28].try_into().unwrap()),
            resv1: u32::from_le_bytes(b[28..32].try_into().unwrap()),
            user_addr: u64::from_le_bytes(b[32..40].try_into().unwrap()),
        })
    }
}

/// Linux `struct io_uring_params` (120 bytes).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IoUringParams {
    pub sq_entries: u32,
    pub cq_entries: u32,
    pub flags: u32,
    pub sq_thread_cpu: u32,
    pub sq_thread_idle: u32,
    pub features: u32,
    pub wq_fd: u32,
    pub resv: [u32; 3],
    pub sq_off: IoSqringOffsets,
    pub cq_off: IoCqringOffsets,
}

impl IoUringParams {
    pub const SIZE: usize = 120;

    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut p = [0u8; Self::SIZE];
        p[0..4].copy_from_slice(&self.sq_entries.to_le_bytes());
        p[4..8].copy_from_slice(&self.cq_entries.to_le_bytes());
        p[8..12].copy_from_slice(&self.flags.to_le_bytes());
        p[12..16].copy_from_slice(&self.sq_thread_cpu.to_le_bytes());
        p[16..20].copy_from_slice(&self.sq_thread_idle.to_le_bytes());
        p[20..24].copy_from_slice(&self.features.to_le_bytes());
        p[24..28].copy_from_slice(&self.wq_fd.to_le_bytes());
        p[28..32].copy_from_slice(&self.resv[0].to_le_bytes());
        p[32..36].copy_from_slice(&self.resv[1].to_le_bytes());
        p[36..40].copy_from_slice(&self.resv[2].to_le_bytes());
        p[40..80].copy_from_slice(&self.sq_off.encode());
        p[80..120].copy_from_slice(&self.cq_off.encode());
        p
    }

    pub fn decode(p: &[u8]) -> Result<Self, i32> {
        if p.len() < Self::SIZE {
            return Err(EINVAL);
        }
        Ok(Self {
            sq_entries: u32::from_le_bytes(p[0..4].try_into().unwrap()),
            cq_entries: u32::from_le_bytes(p[4..8].try_into().unwrap()),
            flags: u32::from_le_bytes(p[8..12].try_into().unwrap()),
            sq_thread_cpu: u32::from_le_bytes(p[12..16].try_into().unwrap()),
            sq_thread_idle: u32::from_le_bytes(p[16..20].try_into().unwrap()),
            features: u32::from_le_bytes(p[20..24].try_into().unwrap()),
            wq_fd: u32::from_le_bytes(p[24..28].try_into().unwrap()),
            resv: [
                u32::from_le_bytes(p[28..32].try_into().unwrap()),
                u32::from_le_bytes(p[32..36].try_into().unwrap()),
                u32::from_le_bytes(p[36..40].try_into().unwrap()),
            ],
            sq_off: IoSqringOffsets::decode(&p[40..80])?,
            cq_off: IoCqringOffsets::decode(&p[80..120])?,
        })
    }
}

/// Decoded Linux `struct io_uring_sqe` (64 bytes, or 128 bytes with `IORING_SETUP_SQE128`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IoUringSqe {
    pub opcode: u8,
    pub flags: u8,
    pub ioprio: u16,
    pub fd: i32,
    /// `off` / `addr2` / `(cmd_op: u32, __pad1: u32)`
    pub off: u64,
    /// `addr` / `splice_off_in`
    pub addr: u64,
    pub len: u32,
    /// Union of `rw_flags`, `fsync_flags`, `poll_events`, `timeout_flags`, `open_flags`,
    /// `msg_flags`, `accept_flags`, `statx_flags`, `uring_cmd_flags`, etc.
    pub op_flags: u32,
    pub user_data: u64,
    pub buf_index: u16,
    pub personality: u16,
    /// `splice_fd_in` / `file_index` / `addr_len`
    pub file_index: i32,
    /// Bytes `48..64` (standard 64B SQE) or `48..128` (`IORING_SETUP_SQE128`).
    pub cmd: Vec<u8>,
}

impl Default for IoUringSqe {
    fn default() -> Self {
        Self {
            opcode: 0,
            flags: 0,
            ioprio: 0,
            fd: -1,
            off: 0,
            addr: 0,
            len: 0,
            op_flags: 0,
            user_data: 0,
            buf_index: 0,
            personality: 0,
            file_index: 0,
            cmd: vec![0u8; 16],
        }
    }
}

impl IoUringSqe {
    pub const SIZE_64: usize = 64;
    pub const SIZE_128: usize = 128;

    /// Extract the 32-bit `cmd_op` for `IORING_OP_URING_CMD` (low 32 bits of `off`).
    #[inline]
    pub fn cmd_op(&self) -> u32 {
        self.off as u32
    }

    /// Decode a 64-byte or 128-byte SQE from raw little-endian bytes.
    pub fn decode(raw: &[u8]) -> Result<Self, i32> {
        if raw.len() < Self::SIZE_64 {
            return Err(EINVAL);
        }
        Ok(Self {
            opcode: raw[0],
            flags: raw[1],
            ioprio: u16::from_le_bytes([raw[2], raw[3]]),
            fd: i32::from_le_bytes(raw[4..8].try_into().unwrap()),
            off: u64::from_le_bytes(raw[8..16].try_into().unwrap()),
            addr: u64::from_le_bytes(raw[16..24].try_into().unwrap()),
            len: u32::from_le_bytes(raw[24..28].try_into().unwrap()),
            op_flags: u32::from_le_bytes(raw[28..32].try_into().unwrap()),
            user_data: u64::from_le_bytes(raw[32..40].try_into().unwrap()),
            buf_index: u16::from_le_bytes([raw[40], raw[41]]),
            personality: u16::from_le_bytes([raw[42], raw[43]]),
            file_index: i32::from_le_bytes(raw[44..48].try_into().unwrap()),
            cmd: raw[48..].to_vec(),
        })
    }

    /// Encode this SQE into a 64-byte (or 128-byte if `sqe128`) little-endian buffer.
    pub fn encode(&self, sqe128: bool) -> Vec<u8> {
        let sz = if sqe128 { Self::SIZE_128 } else { Self::SIZE_64 };
        let mut raw = vec![0u8; sz];
        raw[0] = self.opcode;
        raw[1] = self.flags;
        raw[2..4].copy_from_slice(&self.ioprio.to_le_bytes());
        raw[4..8].copy_from_slice(&self.fd.to_le_bytes());
        raw[8..16].copy_from_slice(&self.off.to_le_bytes());
        raw[16..24].copy_from_slice(&self.addr.to_le_bytes());
        raw[24..28].copy_from_slice(&self.len.to_le_bytes());
        raw[28..32].copy_from_slice(&self.op_flags.to_le_bytes());
        raw[32..40].copy_from_slice(&self.user_data.to_le_bytes());
        raw[40..42].copy_from_slice(&self.buf_index.to_le_bytes());
        raw[42..44].copy_from_slice(&self.personality.to_le_bytes());
        raw[44..48].copy_from_slice(&self.file_index.to_le_bytes());
        let copy_cmd = self.cmd.len().min(sz - 48);
        raw[48..48 + copy_cmd].copy_from_slice(&self.cmd[..copy_cmd]);
        raw
    }
}

/// Linux `struct io_uring_cqe` (16 bytes, or 32 bytes with `IORING_SETUP_CQE32`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IoUringCqe {
    pub user_data: u64,
    pub res: i32,
    pub flags: u32,
    pub big_cqe: [u64; 2],
}

impl IoUringCqe {
    pub const SIZE_16: usize = 16;
    pub const SIZE_32: usize = 32;

    pub const fn new(user_data: u64, res: i32, flags: u32) -> Self {
        Self {
            user_data,
            res,
            flags,
            big_cqe: [0; 2],
        }
    }

    pub fn encode_16(&self) -> [u8; Self::SIZE_16] {
        let mut b = [0u8; Self::SIZE_16];
        b[0..8].copy_from_slice(&self.user_data.to_le_bytes());
        b[8..12].copy_from_slice(&self.res.to_le_bytes());
        b[12..16].copy_from_slice(&self.flags.to_le_bytes());
        b
    }

    pub fn encode_32(&self) -> [u8; Self::SIZE_32] {
        let mut b = [0u8; Self::SIZE_32];
        b[0..16].copy_from_slice(&self.encode_16());
        b[16..24].copy_from_slice(&self.big_cqe[0].to_le_bytes());
        b[24..32].copy_from_slice(&self.big_cqe[1].to_le_bytes());
        b
    }

    pub fn decode(raw: &[u8]) -> Result<Self, i32> {
        if raw.len() < Self::SIZE_16 {
            return Err(EINVAL);
        }
        let big_cqe = if raw.len() >= Self::SIZE_32 {
            [
                u64::from_le_bytes(raw[16..24].try_into().unwrap()),
                u64::from_le_bytes(raw[24..32].try_into().unwrap()),
            ]
        } else {
            [0; 2]
        };
        Ok(Self {
            user_data: u64::from_le_bytes(raw[0..8].try_into().unwrap()),
            res: i32::from_le_bytes(raw[8..12].try_into().unwrap()),
            flags: u32::from_le_bytes(raw[12..16].try_into().unwrap()),
            big_cqe,
        })
    }
}

/// Linux `struct __kernel_timespec` (16 bytes).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KernelTimespec {
    pub tv_sec: i64,
    pub tv_nsec: i64,
}

impl KernelTimespec {
    pub const SIZE: usize = 16;

    pub fn decode(raw: &[u8]) -> Result<Self, i32> {
        if raw.len() < Self::SIZE {
            return Err(EINVAL);
        }
        Ok(Self {
            tv_sec: i64::from_le_bytes(raw[0..8].try_into().unwrap()),
            tv_nsec: i64::from_le_bytes(raw[8..16].try_into().unwrap()),
        })
    }

    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut b = [0u8; Self::SIZE];
        b[0..8].copy_from_slice(&self.tv_sec.to_le_bytes());
        b[8..16].copy_from_slice(&self.tv_nsec.to_le_bytes());
        b
    }
}

/// Linux `struct iovec` (16 bytes on 64-bit).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IoVec {
    pub iov_base: u64,
    pub iov_len: u64,
}

impl IoVec {
    pub const SIZE: usize = 16;

    pub fn decode(raw: &[u8]) -> Result<Self, i32> {
        if raw.len() < Self::SIZE {
            return Err(EINVAL);
        }
        Ok(Self {
            iov_base: u64::from_le_bytes(raw[0..8].try_into().unwrap()),
            iov_len: u64::from_le_bytes(raw[8..16].try_into().unwrap()),
        })
    }

    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut b = [0u8; Self::SIZE];
        b[0..8].copy_from_slice(&self.iov_base.to_le_bytes());
        b[8..16].copy_from_slice(&self.iov_len.to_le_bytes());
        b
    }
}

/// Linux `struct io_uring_files_update` / `struct io_uring_rsrc_update` (16 bytes).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IoUringFilesUpdate {
    pub offset: u32,
    pub resv: u32,
    pub data: u64,
}

impl IoUringFilesUpdate {
    pub const SIZE: usize = 16;

    pub fn decode(raw: &[u8]) -> Result<Self, i32> {
        if raw.len() < Self::SIZE {
            return Err(EINVAL);
        }
        Ok(Self {
            offset: u32::from_le_bytes(raw[0..4].try_into().unwrap()),
            resv: u32::from_le_bytes(raw[4..8].try_into().unwrap()),
            data: u64::from_le_bytes(raw[8..16].try_into().unwrap()),
        })
    }

    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut b = [0u8; Self::SIZE];
        b[0..4].copy_from_slice(&self.offset.to_le_bytes());
        b[4..8].copy_from_slice(&self.resv.to_le_bytes());
        b[8..16].copy_from_slice(&self.data.to_le_bytes());
        b
    }
}

// Type aliases matching Linux C UAPI names for ergonomic cross-reference.
#[allow(non_camel_case_types)]
pub type io_uring_params = IoUringParams;
#[allow(non_camel_case_types)]
pub type io_sqring_offsets = IoSqringOffsets;
#[allow(non_camel_case_types)]
pub type io_cqring_offsets = IoCqringOffsets;
#[allow(non_camel_case_types)]
pub type io_uring_sqe = IoUringSqe;
#[allow(non_camel_case_types)]
pub type io_uring_cqe = IoUringCqe;
