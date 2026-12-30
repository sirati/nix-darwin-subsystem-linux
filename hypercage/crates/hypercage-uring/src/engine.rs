#![forbid(unsafe_code)]

//! General-purpose cross-platform `io_uring` submission/completion engine (`IoUringEngine`).
//!
//! Supports:
//! - Full SQ/CQ ring state machine with `IORING_FEAT_NODROP` overflow handling
//! - `IORING_SETUP_SQPOLL` background poller thread with atomic `Acquire`/`Release` ring
//!   polling, configurable `sq_thread_idle` timeout, and `IORING_SQ_NEED_WAKEUP` zero-CPU idle sleep
//! - Bounded async disk worker pool (`UringWorkerPool`) executing file I/O directly against
//!   shared guest `RingMemory`
//! - Cross-platform non-blocking `UringReactor` (`epoll` on Linux, `kqueue` on macOS)
//! - `IOSQE_IO_LINK`, `IOSQE_IO_HARDLINK`, `IOSQE_IO_DRAIN`, `IOSQE_FIXED_FILE`, `IOSQE_ASYNC`,
//!   `IOSQE_CQE_SKIP_SUCCESS`
//! - Fixed files (`REGISTER_FILES` / `UNREGISTER_FILES` / `FILES_UPDATE`), fixed buffers
//!   (`REGISTER_BUFFERS` / `UNREGISTER_BUFFERS`), registered ring FDs (`REGISTER_RING_FDS` /
//!   `UNREGISTER_RING_FDS`), and `IORING_REGISTER_PROBE`
//! - All 22 opcodes including `IORING_OP_URING_CMD` (`FUSE_OVER_IO_URING`) and `IORING_OP_MSG_RING`

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::backend::{PollSource, RegisteredBufferDesc, UringBackend};
use crate::errno::{
    EAGAIN, EBADF, EBUSY, ECANCELED, EFAULT, EINVAL, ENOENT, ENOMEM, ENOSPC, ENXIO, EOPNOTSUPP,
    ETIME,
};
use crate::memory::RingMemory;
use crate::reactor::UringReactor;
use crate::uapi::{
    IoCqringOffsets, IoSqringOffsets, IoUringCqe, IoUringFilesUpdate, IoUringParams, IoUringSqe,
    IoVec, KernelTimespec, CQ_RING_CQES_OFF, CQ_RING_ENTRIES_OFF, CQ_RING_FLAGS_OFF,
    CQ_RING_HEAD_OFF, CQ_RING_MASK_OFF, CQ_RING_OVERFLOW_OFF, CQ_RING_TAIL_OFF,
    HYPERCAGE_URING_FEATURES, IORING_ASYNC_CANCEL_ALL, IORING_ASYNC_CANCEL_ANY,
    IORING_ASYNC_CANCEL_FD, IORING_ASYNC_CANCEL_FD_FIXED, IORING_ENTER_GETEVENTS,
    IORING_ENTER_KNOWN_FLAGS, IORING_ENTER_SQ_WAKEUP, IORING_FILE_INDEX_ALLOC,
    IORING_FSYNC_DATASYNC, IORING_MSG_RING_CQE_SKIP, IORING_MSG_RING_FLAGS_PASS,
    IORING_OFF_CQ_RING, IORING_OFF_SQES, IORING_OFF_SQ_RING, IORING_OP_ACCEPT,
    IORING_OP_ASYNC_CANCEL, IORING_OP_CLOSE, IORING_OP_CONNECT, IORING_OP_FSYNC, IORING_OP_LAST,
    IORING_OP_MSG_RING, IORING_OP_NOP, IORING_OP_OPENAT, IORING_OP_POLL_ADD,
    IORING_OP_POLL_REMOVE, IORING_OP_READ, IORING_OP_READV, IORING_OP_READ_FIXED, IORING_OP_RECV,
    IORING_OP_SEND, IORING_OP_SENDMSG, IORING_OP_SOCKET, IORING_OP_SPLICE, IORING_OP_STATX,
    IORING_OP_TIMEOUT, IORING_OP_TIMEOUT_REMOVE, IORING_OP_URING_CMD, IORING_OP_WRITE,
    IORING_OP_WRITEV, IORING_OP_WRITE_FIXED, IORING_POLL_ADD_LEVEL, IORING_POLL_ADD_MULTI,
    IORING_POLL_UPDATE_EVENTS, IORING_POLL_UPDATE_USER_DATA, IORING_REGISTER_BUFFERS,
    IORING_REGISTER_FILES, IORING_REGISTER_FILES_UPDATE, IORING_REGISTER_PROBE,
    IORING_REGISTER_RESTRICTIONS, IORING_REGISTER_RING_FDS, IORING_SETUP_CLAMP, IORING_SETUP_CQE32,
    IORING_SETUP_CQSIZE, IORING_SETUP_KNOWN_FLAGS, IORING_SETUP_R_DISABLED, IORING_SETUP_SQE128,
    IORING_SETUP_SQPOLL, IORING_SETUP_SQ_AFF, IORING_SQ_CQ_OVERFLOW, IORING_SQ_NEED_WAKEUP,
    IORING_TIMEOUT_ABS, IORING_TIMEOUT_ETIME_SUCCESS, IORING_TIMEOUT_MULTISHOT,
    IORING_TIMEOUT_REALTIME, IORING_TIMEOUT_UPDATE, IORING_UNREGISTER_BUFFERS,
    IORING_UNREGISTER_FILES, IORING_UNREGISTER_RING_FDS, IOSQE_CQE_SKIP_SUCCESS, IOSQE_FIXED_FILE,
    IOSQE_IO_DRAIN, IOSQE_IO_HARDLINK, IOSQE_IO_LINK, IO_URING_OP_SUPPORTED, MAX_CQ_ENTRIES,
    MAX_CQ_OVERFLOW, MAX_LINK_CHAIN_DEPTH, MAX_REGISTERED_BUFFERS,
    MAX_REGISTERED_BUFFER_TOTAL_BYTES, MAX_REGISTERED_FILES, MAX_REGISTERED_RINGS,
    MAX_RESTRICTIONS, MAX_SQ_ENTRIES, MAX_SQ_IDLE_MS, POLLIN, SPLICE_F_FD_IN_FIXED,
    SQ_RING_ARRAY_OFF, SQ_RING_DROPPED_OFF, SQ_RING_ENTRIES_OFF, SQ_RING_FLAGS_OFF,
    SQ_RING_HEAD_OFF, SQ_RING_MASK_OFF, SQ_RING_TAIL_OFF, SUPPORTED_OPCODES,
};
use crate::worker::{InFlightTracker, UringWorkerPool, DEFAULT_WORKER_THREADS};

const MAX_IO_BYTES: usize = 4 * 1024 * 1024;
const MAX_IOVECS: usize = 1024;
const MAX_PATH_LEN: usize = 4096;
const DEFAULT_SQ_IDLE_MS: u32 = 1000;

/// Telemetry snapshot for an `IoUringEngine` instance.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UringMetrics {
    pub sqes_submitted: u64,
    pub cqes_completed: u64,
    pub sqpoll_submissions: u64,
    pub sqpoll_wakeups: u64,
    pub sqpoll_idle_sleeps: u64,
}

#[derive(Default)]
struct RingMappings {
    sq_ring_addr: Option<u64>,
    cq_ring_addr: Option<u64>,
    sqes_addr: Option<u64>,
    mem: Option<Arc<dyn RingMemory>>,
}

impl RingMappings {
    fn all_ready(&self) -> Option<(u64, u64, u64, Arc<dyn RingMemory>)> {
        Some((
            self.sq_ring_addr?,
            self.cq_ring_addr?,
            self.sqes_addr?,
            Arc::clone(self.mem.as_ref()?),
        ))
    }
}

struct CqState {
    cq_tail: u32,
    overflow: VecDeque<IoUringCqe>,
    overflow_count: u32,
}

#[derive(Default)]
struct RegisteredResources {
    fixed_files: Vec<i32>,
    fixed_buffers: Vec<RegisteredBufferDesc>,
    registered_rings: Vec<Option<i32>>,
}

struct SqpollControl {
    shutdown: Arc<AtomicBool>,
    wake_lock: Arc<Mutex<bool>>,
    wake_cv: Arc<Condvar>,
    handle: Mutex<Option<JoinHandle<()>>>,
}

impl SqpollControl {
    fn wake(&self) {
        let mut g = self.wake_lock.lock().unwrap();
        *g = true;
        self.wake_cv.notify_one();
    }

    fn shutdown(&self) {
        self.shutdown.store(true, Ordering::Release);
        {
            let mut g = self.wake_lock.lock().unwrap();
            *g = true;
            self.wake_cv.notify_all();
        }
        if let Some(h) = self.handle.lock().unwrap().take() {
            let _ = h.join();
        }
    }
}

/// Shared inner state so worker threads, reactor, and `SQPOLL` thread can hold `Arc<EngineCore>`.
struct EngineCore {
    params: IoUringParams,
    sq_entries: u32,
    cq_entries: u32,
    sq_mask: u32,
    cq_mask: u32,
    sqe_size: usize,
    cqe_size: usize,
    flags: u32,
    sq_thread_idle: Duration,
    mappings: RwLock<RingMappings>,
    sq_submit_lock: Mutex<()>,
    sq_head: AtomicU32,
    cq_state: Mutex<CqState>,
    cq_notify: Condvar,
    shutting_down: AtomicBool,
    start_instant: Instant,
    resources: RwLock<RegisteredResources>,
    in_flight: Arc<InFlightTracker>,
    workers: UringWorkerPool,
    reactor: Mutex<Option<Arc<UringReactor>>>,
    sqpoll: Mutex<Option<SqpollControl>>,
    backend: Arc<dyn UringBackend>,
    sqes_submitted: AtomicU64,
    cqes_completed: AtomicU64,
    sqpoll_submissions: AtomicU64,
    sqpoll_wakeups: AtomicU64,
    sqpoll_idle_sleeps: AtomicU64,
}

/// General-purpose cross-platform `io_uring` engine.
pub struct IoUringEngine {
    core: Arc<EngineCore>,
}

impl IoUringEngine {
    /// Construct a new `io_uring` engine from `entries` and `params_in`.
    pub fn new(
        entries: u32,
        params_in: &IoUringParams,
        backend: Arc<dyn UringBackend>,
    ) -> Result<Self, i32> {
        Self::with_workers(entries, params_in, backend, DEFAULT_WORKER_THREADS)
    }

    /// Construct a new `io_uring` engine with an explicit async worker pool thread count.
    pub fn with_workers(
        entries: u32,
        params_in: &IoUringParams,
        backend: Arc<dyn UringBackend>,
        worker_threads: usize,
    ) -> Result<Self, i32> {
        let flags = params_in.flags;
        if params_in.resv != [0, 0, 0] {
            return Err(EINVAL);
        }
        if (flags & !IORING_SETUP_KNOWN_FLAGS) != 0 {
            return Err(EINVAL);
        }
        if (flags & IORING_SETUP_SQ_AFF) != 0 && (flags & IORING_SETUP_SQPOLL) == 0 {
            return Err(EINVAL);
        }
        let clamp = (flags & IORING_SETUP_CLAMP) != 0;

        if entries == 0 {
            return Err(EINVAL);
        }
        let clamped_sq = if entries > MAX_SQ_ENTRIES {
            if clamp {
                MAX_SQ_ENTRIES
            } else {
                return Err(EINVAL);
            }
        } else {
            entries
        };
        let sq_entries = clamped_sq.next_power_of_two().min(MAX_SQ_ENTRIES);

        let cq_entries = if (flags & IORING_SETUP_CQSIZE) != 0 {
            if params_in.cq_entries == 0 || params_in.cq_entries < sq_entries {
                return Err(EINVAL);
            }
            let clamped_cq = if params_in.cq_entries > MAX_CQ_ENTRIES {
                if clamp {
                    MAX_CQ_ENTRIES
                } else {
                    return Err(EINVAL);
                }
            } else {
                params_in.cq_entries
            };
            clamped_cq.next_power_of_two().min(MAX_CQ_ENTRIES)
        } else {
            sq_entries.saturating_mul(2).min(MAX_CQ_ENTRIES)
        };

        let sqe_size = if (flags & IORING_SETUP_SQE128) != 0 {
            IoUringSqe::SIZE_128
        } else {
            IoUringSqe::SIZE_64
        };
        let cqe_size = if (flags & IORING_SETUP_CQE32) != 0 {
            IoUringCqe::SIZE_32
        } else {
            IoUringCqe::SIZE_16
        };

        let idle_ms = if params_in.sq_thread_idle == 0 {
            DEFAULT_SQ_IDLE_MS
        } else {
            params_in.sq_thread_idle.min(MAX_SQ_IDLE_MS)
        };

        let params = IoUringParams {
            sq_entries,
            cq_entries,
            flags,
            sq_thread_cpu: params_in.sq_thread_cpu,
            sq_thread_idle: idle_ms,
            features: HYPERCAGE_URING_FEATURES,
            wq_fd: params_in.wq_fd,
            resv: [0; 3],
            sq_off: IoSqringOffsets::standard(),
            cq_off: IoCqringOffsets::standard(),
        };

        let core = Arc::new(EngineCore {
            params,
            sq_entries,
            cq_entries,
            sq_mask: sq_entries - 1,
            cq_mask: cq_entries - 1,
            sqe_size,
            cqe_size,
            flags,
            sq_thread_idle: Duration::from_millis(u64::from(idle_ms)),
            mappings: RwLock::new(RingMappings::default()),
            sq_submit_lock: Mutex::new(()),
            sq_head: AtomicU32::new(0),
            cq_state: Mutex::new(CqState {
                cq_tail: 0,
                overflow: VecDeque::new(),
                overflow_count: 0,
            }),
            cq_notify: Condvar::new(),
            shutting_down: AtomicBool::new(false),
            start_instant: Instant::now(),
            resources: RwLock::new(RegisteredResources::default()),
            in_flight: Arc::new(InFlightTracker::new()),
            workers: UringWorkerPool::new(worker_threads),
            reactor: Mutex::new(None),
            sqpoll: Mutex::new(None),
            backend,
            sqes_submitted: AtomicU64::new(0),
            cqes_completed: AtomicU64::new(0),
            sqpoll_submissions: AtomicU64::new(0),
            sqpoll_wakeups: AtomicU64::new(0),
            sqpoll_idle_sleeps: AtomicU64::new(0),
        });

        Ok(Self { core })
    }

    pub fn params(&self) -> IoUringParams {
        self.core.params
    }

    pub fn encode_params(&self) -> [u8; IoUringParams::SIZE] {
        self.core.params.encode()
    }

    pub fn flags(&self) -> u32 {
        self.core.flags
    }

    pub fn sq_entries(&self) -> u32 {
        self.core.sq_entries
    }

    pub fn cq_entries(&self) -> u32 {
        self.core.cq_entries
    }

    pub fn metrics(&self) -> UringMetrics {
        UringMetrics {
            sqes_submitted: self.core.sqes_submitted.load(Ordering::Relaxed),
            cqes_completed: self.core.cqes_completed.load(Ordering::Relaxed),
            sqpoll_submissions: self.core.sqpoll_submissions.load(Ordering::Relaxed),
            sqpoll_wakeups: self.core.sqpoll_wakeups.load(Ordering::Relaxed),
            sqpoll_idle_sleeps: self.core.sqpoll_idle_sleeps.load(Ordering::Relaxed),
        }
    }

    /// Post an external CQE directly into this ring (used by `IORING_OP_MSG_RING`).
    pub fn post_external_cqe(&self, cqe: IoUringCqe) -> Result<(), i32> {
        self.core.post_cqe(cqe, false)
    }

    /// Record a guest/caller `mmap` for `IORING_OFF_SQ_RING`, `IORING_OFF_CQ_RING`, or
    /// `IORING_OFF_SQES`, initializing ring headers and starting `SQPOLL` once all 3 are mapped.
    pub fn record_mmap(
        &self,
        offset: u64,
        addr: u64,
        mem: Arc<dyn RingMemory>,
    ) -> Result<(), i32> {
        let should_start_sqpoll = {
            let mut m = self.core.mappings.write().unwrap();
            match offset {
                IORING_OFF_SQ_RING => {
                    let span = u64::from(SQ_RING_ARRAY_OFF)
                        .checked_add(u64::from(self.core.sq_entries) * 4)
                        .ok_or(EFAULT)?;
                    let end = addr.checked_add(span).ok_or(EFAULT)?;
                    let mut probe = [0u8; 1];
                    mem.read_bytes(end - 1, &mut probe)?;
                    mem.atomic_store_u32(
                        addr.checked_add(u64::from(SQ_RING_HEAD_OFF)).ok_or(EFAULT)?,
                        0,
                        Ordering::Relaxed,
                    )?;
                    mem.atomic_store_u32(
                        addr.checked_add(u64::from(SQ_RING_TAIL_OFF)).ok_or(EFAULT)?,
                        0,
                        Ordering::Relaxed,
                    )?;
                    mem.write_u32(
                        addr.checked_add(u64::from(SQ_RING_MASK_OFF)).ok_or(EFAULT)?,
                        self.core.sq_mask,
                    )?;
                    mem.write_u32(
                        addr.checked_add(u64::from(SQ_RING_ENTRIES_OFF))
                            .ok_or(EFAULT)?,
                        self.core.sq_entries,
                    )?;
                    mem.atomic_store_u32(
                        addr.checked_add(u64::from(SQ_RING_FLAGS_OFF)).ok_or(EFAULT)?,
                        0,
                        Ordering::Relaxed,
                    )?;
                    mem.write_u32(
                        addr.checked_add(u64::from(SQ_RING_DROPPED_OFF))
                            .ok_or(EFAULT)?,
                        0,
                    )?;
                    for i in 0..self.core.sq_entries {
                        let slot_addr = addr
                            .checked_add(u64::from(SQ_RING_ARRAY_OFF))
                            .and_then(|a| a.checked_add(u64::from(i) * 4))
                            .ok_or(EFAULT)?;
                        mem.write_u32(slot_addr, i)?;
                    }
                    m.mem = Some(Arc::clone(&mem));
                    m.sq_ring_addr = Some(addr);
                }
                IORING_OFF_CQ_RING => {
                    let span = u64::from(CQ_RING_CQES_OFF)
                        .checked_add(u64::from(self.core.cq_entries) * (self.core.cqe_size as u64))
                        .ok_or(EFAULT)?;
                    let end = addr.checked_add(span).ok_or(EFAULT)?;
                    let mut probe = [0u8; 1];
                    mem.read_bytes(end - 1, &mut probe)?;
                    mem.atomic_store_u32(
                        addr.checked_add(u64::from(CQ_RING_HEAD_OFF)).ok_or(EFAULT)?,
                        0,
                        Ordering::Relaxed,
                    )?;
                    mem.atomic_store_u32(
                        addr.checked_add(u64::from(CQ_RING_TAIL_OFF)).ok_or(EFAULT)?,
                        0,
                        Ordering::Relaxed,
                    )?;
                    mem.write_u32(
                        addr.checked_add(u64::from(CQ_RING_MASK_OFF)).ok_or(EFAULT)?,
                        self.core.cq_mask,
                    )?;
                    mem.write_u32(
                        addr.checked_add(u64::from(CQ_RING_ENTRIES_OFF))
                            .ok_or(EFAULT)?,
                        self.core.cq_entries,
                    )?;
                    mem.write_u32(
                        addr.checked_add(u64::from(CQ_RING_OVERFLOW_OFF))
                            .ok_or(EFAULT)?,
                        0,
                    )?;
                    mem.write_u32(
                        addr.checked_add(u64::from(CQ_RING_FLAGS_OFF)).ok_or(EFAULT)?,
                        0,
                    )?;
                    m.mem = Some(Arc::clone(&mem));
                    m.cq_ring_addr = Some(addr);
                }
                IORING_OFF_SQES => {
                    let span = u64::from(self.core.sq_entries)
                        .checked_mul(self.core.sqe_size as u64)
                        .ok_or(EFAULT)?;
                    let end = addr.checked_add(span).ok_or(EFAULT)?;
                    let mut probe = [0u8; 1];
                    mem.read_bytes(addr, &mut probe)?;
                    mem.read_bytes(end - 1, &mut probe)?;
                    m.mem = Some(Arc::clone(&mem));
                    m.sqes_addr = Some(addr);
                }
                _ => return Err(EINVAL),
            }
            (self.core.flags & IORING_SETUP_SQPOLL) != 0 && m.all_ready().is_some()
        };

        if should_start_sqpoll {
            self.core.ensure_sqpoll_started();
        }
        Ok(())
    }

    /// Execute `io_uring_enter(to_submit, min_complete, flags)`.
    pub fn enter(&self, to_submit: u32, min_complete: u32, flags: u32) -> Result<u32, i32> {
        if (flags & !IORING_ENTER_KNOWN_FLAGS) != 0 {
            return Err(EINVAL);
        }
        // Flush any CQ overflow entries before checking available completions.
        self.core.flush_cq_overflow();

        // Wake SQPOLL thread if requested or if SQPOLL is active.
        let is_sqpoll = (self.core.flags & IORING_SETUP_SQPOLL) != 0;
        if (flags & IORING_ENTER_SQ_WAKEUP) != 0 || is_sqpoll {
            if let Some(ref ctrl) = *self.core.sqpoll.lock().unwrap() {
                if (flags & IORING_ENTER_SQ_WAKEUP) != 0 {
                    self.core.sqpoll_wakeups.fetch_add(1, Ordering::Relaxed);
                }
                ctrl.wake();
            }
        }

        let bounded_submit = to_submit.min(self.core.sq_entries);
        let submitted = if is_sqpoll {
            // In SQPOLL mode, kernel poller drains SQEs; if caller passed to_submit > 0
            // with SQ_WAKEUP or synchronously, also ensure pending SQEs are consumed promptly.
            if bounded_submit > 0 {
                self.core.consume_and_dispatch(bounded_submit, false)?
            } else {
                0
            }
        } else if bounded_submit > 0 {
            self.core.consume_and_dispatch(bounded_submit, false)?
        } else {
            0
        };

        if (flags & IORING_ENTER_GETEVENTS) != 0 && min_complete > 0 {
            self.core.wait_cqes(min_complete)?;
        }

        Ok(submitted)
    }

    /// Execute `io_uring_register(opcode, arg, nr_args)`.
    pub fn register(
        &self,
        opcode: u32,
        arg: u64,
        nr_args: u32,
        mem: &dyn RingMemory,
    ) -> Result<i32, i32> {
        match opcode {
            IORING_REGISTER_BUFFERS => {
                if nr_args == 0 || (nr_args as usize) > MAX_REGISTERED_BUFFERS {
                    return Err(EINVAL);
                }
                if arg == 0 {
                    return Err(EFAULT);
                }
                let count = nr_args as usize;
                {
                    let res = self.core.resources.read().unwrap();
                    if !res.fixed_buffers.is_empty() {
                        return Err(EBUSY);
                    }
                }
                let mut bufs = Vec::with_capacity(count);
                let mut total_bytes: usize = 0;
                for i in 0..count {
                    let iov_addr = arg.checked_add((i * IoVec::SIZE) as u64).ok_or(EFAULT)?;
                    let mut raw = [0u8; IoVec::SIZE];
                    mem.read_bytes(iov_addr, &mut raw)?;
                    let iov = IoVec::decode(&raw)?;
                    if iov.iov_len > MAX_IO_BYTES as u64 {
                        return Err(EINVAL);
                    }
                    total_bytes = total_bytes
                        .checked_add(iov.iov_len as usize)
                        .ok_or(ENOMEM)?;
                    if total_bytes > MAX_REGISTERED_BUFFER_TOTAL_BYTES {
                        return Err(ENOMEM);
                    }
                    if iov.iov_len > 0 && iov.iov_base != 0 {
                        if iov.iov_base.checked_add(iov.iov_len).is_none() {
                            return Err(EFAULT);
                        }
                        // Probe first and last byte of registered buffer in guest memory.
                        let mut probe = [0u8; 1];
                        mem.read_bytes(iov.iov_base, &mut probe)?;
                        mem.read_bytes(iov.iov_base + iov.iov_len - 1, &mut probe)?;
                    }
                    bufs.push(RegisteredBufferDesc {
                        addr: iov.iov_base,
                        len: iov.iov_len as usize,
                    });
                }
                self.core.backend.on_buffers_registered(&bufs);
                self.core.resources.write().unwrap().fixed_buffers = bufs;
                Ok(0)
            }
            IORING_UNREGISTER_BUFFERS => {
                let mut res = self.core.resources.write().unwrap();
                if res.fixed_buffers.is_empty() {
                    return Err(ENXIO);
                }
                res.fixed_buffers.clear();
                drop(res);
                self.core.backend.on_buffers_unregistered();
                Ok(0)
            }
            IORING_REGISTER_FILES => {
                if nr_args == 0 || (nr_args as usize) > MAX_REGISTERED_FILES {
                    return Err(EINVAL);
                }
                if arg == 0 {
                    return Err(EFAULT);
                }
                let count = nr_args as usize;
                {
                    let res = self.core.resources.read().unwrap();
                    if !res.fixed_files.is_empty() {
                        return Err(EBUSY);
                    }
                }
                let mut files = Vec::with_capacity(count);
                for i in 0..count {
                    let fd_addr = arg.checked_add((i * 4) as u64).ok_or(EFAULT)?;
                    let fd = mem.read_u32(fd_addr)? as i32;
                    files.push(fd);
                }
                self.core.resources.write().unwrap().fixed_files = files;
                Ok(0)
            }
            IORING_UNREGISTER_FILES => {
                let mut res = self.core.resources.write().unwrap();
                if res.fixed_files.is_empty() {
                    return Err(ENXIO);
                }
                res.fixed_files.clear();
                Ok(0)
            }
            IORING_REGISTER_FILES_UPDATE => {
                if (nr_args as usize) > MAX_REGISTERED_FILES {
                    return Err(EINVAL);
                }
                if arg == 0 {
                    return Err(EFAULT);
                }
                let count = nr_args as usize;
                let mut raw = [0u8; IoUringFilesUpdate::SIZE];
                mem.read_bytes(arg, &mut raw)?;
                let upd = IoUringFilesUpdate::decode(&raw)?;
                if upd.resv != 0 {
                    return Err(EINVAL);
                }
                if upd.data == 0 && count > 0 {
                    return Err(EFAULT);
                }
                let mut res = self.core.resources.write().unwrap();
                let start = upd.offset as usize;
                if start > res.fixed_files.len() {
                    return Err(EINVAL);
                }
                let mut updated = 0i32;
                for i in 0..count {
                    let Some(slot) = start.checked_add(i) else {
                        return Err(EINVAL);
                    };
                    if slot >= res.fixed_files.len() {
                        break;
                    }
                    let fd_addr = upd.data.checked_add((i * 4) as u64).ok_or(EFAULT)?;
                    let new_fd = mem.read_u32(fd_addr)? as i32;
                    res.fixed_files[slot] = new_fd;
                    updated += 1;
                }
                Ok(updated)
            }
            IORING_REGISTER_RING_FDS => {
                if nr_args == 0 || (nr_args as usize) > MAX_REGISTERED_RINGS {
                    return Err(EINVAL);
                }
                if arg == 0 {
                    return Err(EFAULT);
                }
                let count = nr_args as usize;
                let mut res = self.core.resources.write().unwrap();
                let mut registered = 0i32;
                for i in 0..count {
                    let entry_addr = arg
                        .checked_add((i * IoUringFilesUpdate::SIZE) as u64)
                        .ok_or(EFAULT)?;
                    let mut raw = [0u8; IoUringFilesUpdate::SIZE];
                    mem.read_bytes(entry_addr, &mut raw)?;
                    let mut upd = IoUringFilesUpdate::decode(&raw)?;
                    if upd.resv != 0 {
                        return Err(EINVAL);
                    }
                    let ring_fd = upd.data as i32;
                    let slot = if upd.offset == u32::MAX {
                        if let Some(pos) = res.registered_rings.iter().position(|r| r.is_none()) {
                            res.registered_rings[pos] = Some(ring_fd);
                            pos as u32
                        } else if res.registered_rings.len() < MAX_REGISTERED_RINGS {
                            let pos = res.registered_rings.len() as u32;
                            res.registered_rings.push(Some(ring_fd));
                            pos
                        } else {
                            return Err(ENOSPC);
                        }
                    } else {
                        let idx = upd.offset as usize;
                        if idx >= MAX_REGISTERED_RINGS {
                            return Err(EINVAL);
                        }
                        if idx >= res.registered_rings.len() {
                            res.registered_rings.resize(idx + 1, None);
                        }
                        res.registered_rings[idx] = Some(ring_fd);
                        upd.offset
                    };
                    upd.offset = slot;
                    mem.write_bytes(entry_addr, &upd.encode())?;
                    registered += 1;
                }
                Ok(registered)
            }
            IORING_UNREGISTER_RING_FDS => {
                if nr_args == 0 || (nr_args as usize) > MAX_REGISTERED_RINGS {
                    return Err(EINVAL);
                }
                if arg == 0 {
                    return Err(EFAULT);
                }
                let count = nr_args as usize;
                let mut res = self.core.resources.write().unwrap();
                let mut unregistered = 0i32;
                for i in 0..count {
                    let entry_addr = arg
                        .checked_add((i * IoUringFilesUpdate::SIZE) as u64)
                        .ok_or(EFAULT)?;
                    let mut raw = [0u8; IoUringFilesUpdate::SIZE];
                    mem.read_bytes(entry_addr, &mut raw)?;
                    let upd = IoUringFilesUpdate::decode(&raw)?;
                    let idx = upd.offset as usize;
                    if let Some(slot) = res.registered_rings.get_mut(idx) {
                        if slot.take().is_some() {
                            unregistered += 1;
                        }
                    }
                }
                Ok(unregistered)
            }
            IORING_REGISTER_RESTRICTIONS => {
                if (self.core.flags & IORING_SETUP_R_DISABLED) == 0 {
                    return Err(EINVAL);
                }
                if nr_args == 0 || (nr_args as usize) > MAX_RESTRICTIONS {
                    return Err(EINVAL);
                }
                if arg == 0 {
                    return Err(EFAULT);
                }
                // Validate guest memory range (`struct io_uring_restriction` is 16 bytes) without OOM.
                for i in 0..(nr_args as usize) {
                    let entry_addr = arg.checked_add((i * 16) as u64).ok_or(EFAULT)?;
                    let mut raw = [0u8; 16];
                    mem.read_bytes(entry_addr, &mut raw)?;
                }
                Err(EINVAL)
            }
            IORING_REGISTER_PROBE => {
                if arg == 0 {
                    return Err(EFAULT);
                }
                // struct io_uring_probe { last_op: u8, ops_len: u8, resv: u16, resv2: [u32; 3], ops: [io_uring_probe_op] }
                let ops_len = nr_args.min(u32::from(u8::MAX)) as u8;
                let mut hdr = [0u8; 16];
                hdr[0] = IORING_OP_LAST - 1;
                hdr[1] = ops_len;
                mem.write_bytes(arg, &hdr)?;
                for op in 0..u16::from(ops_len) {
                    let op_u8 = op as u8;
                    let supported = SUPPORTED_OPCODES.contains(&op_u8);
                    let mut entry = [0u8; 8];
                    entry[0] = op_u8;
                    let flags = if supported { IO_URING_OP_SUPPORTED } else { 0 };
                    entry[2..4].copy_from_slice(&flags.to_le_bytes());
                    let entry_addr = arg
                        .checked_add(16 + u64::from(op) * 8)
                        .ok_or(EFAULT)?;
                    mem.write_bytes(entry_addr, &entry)?;
                }
                Ok(0)
            }
            _ => Err(EINVAL),
        }
    }

    /// Explicitly stop the `SQPOLL` thread, reactor, and worker pool.
    pub fn shutdown(&self) {
        self.core.shutting_down.store(true, Ordering::Release);
        self.core.in_flight.abort();
        {
            let _guard = self.core.cq_state.lock().unwrap();
            self.core.cq_notify.notify_all();
        }
        if let Some(ctrl) = self.core.sqpoll.lock().unwrap().take() {
            ctrl.shutdown();
        }
        if let Some(reactor) = self.core.reactor.lock().unwrap().take() {
            reactor.shutdown();
        }
        self.core.workers.shutdown();
    }
}

impl Drop for IoUringEngine {
    fn drop(&mut self) {
        self.shutdown();
    }
}

enum ExecutionUnit {
    Single(IoUringSqe),
    Chain(Vec<IoUringSqe>),
}

impl EngineCore {
    fn ensure_reactor(self: &Arc<Self>) -> Result<Arc<UringReactor>, i32> {
        let mut guard = self.reactor.lock().unwrap();
        if let Some(ref r) = *guard {
            return Ok(Arc::clone(r));
        }
        let weak = Arc::downgrade(self);
        let sink = Arc::new(move |cqe: IoUringCqe, is_done: bool| {
            if let Some(core) = weak.upgrade() {
                if cqe.flags != u32::MAX {
                    let _ = core.post_cqe(cqe, true);
                }
                if is_done {
                    core.in_flight.dec();
                }
            }
        });
        let reactor = Arc::new(UringReactor::new(Arc::clone(&self.backend), sink)?);
        *guard = Some(Arc::clone(&reactor));
        Ok(reactor)
    }

    fn ensure_sqpoll_started(self: &Arc<Self>) {
        let mut guard = self.sqpoll.lock().unwrap();
        if guard.is_some() {
            return;
        }
        let shutdown = Arc::new(AtomicBool::new(false));
        let wake_lock = Arc::new(Mutex::new(false));
        let wake_cv = Arc::new(Condvar::new());

        let core = Arc::clone(self);
        let s_shutdown = Arc::clone(&shutdown);
        let s_lock = Arc::clone(&wake_lock);
        let s_cv = Arc::clone(&wake_cv);

        let handle = thread::Builder::new()
            .name("hc-uring-sqpoll".to_string())
            .spawn(move || {
                core.sqpoll_loop(&s_shutdown, &s_lock, &s_cv);
            })
            .expect("failed to spawn hypercage-uring SQPOLL thread");

        *guard = Some(SqpollControl {
            shutdown,
            wake_lock,
            wake_cv,
            handle: Mutex::new(Some(handle)),
        });
    }

    fn sqpoll_loop(
        self: &Arc<Self>,
        shutdown: &AtomicBool,
        wake_lock: &Mutex<bool>,
        wake_cv: &Condvar,
    ) {
        let (sq_ring, _, _, mem) = {
            let m = self.mappings.read().unwrap();
            let Some(ready) = m.all_ready() else {
                return;
            };
            ready
        };
        let tail_addr = sq_ring + u64::from(SQ_RING_TAIL_OFF);
        let flags_addr = sq_ring + u64::from(SQ_RING_FLAGS_OFF);

        let mut last_active = Instant::now();
        let mut idle_spins: u32 = 0;

        loop {
            if shutdown.load(Ordering::Acquire) {
                break;
            }

            let sq_tail = match mem.atomic_load_u32(tail_addr, Ordering::Acquire) {
                Ok(t) => t,
                Err(_) => break,
            };
            let sq_head = self.sq_head.load(Ordering::Acquire);

            if sq_tail != sq_head {
                match self.consume_and_dispatch(u32::MAX, true) {
                    Ok(n) if n > 0 => {
                        self.sqpoll_submissions
                            .fetch_add(u64::from(n), Ordering::Relaxed);
                        last_active = Instant::now();
                        idle_spins = 0;
                        continue;
                    }
                    Ok(_) => {}
                    Err(_) => break,
                }
            }

            if last_active.elapsed() < self.sq_thread_idle {
                idle_spins = idle_spins.saturating_add(1);
                if idle_spins < 128 {
                    std::hint::spin_loop();
                } else if idle_spins < 512 {
                    thread::yield_now();
                } else {
                    thread::sleep(Duration::from_micros(50));
                }
                continue;
            }

            // Idle timeout expired -> advertise `IORING_SQ_NEED_WAKEUP` and sleep at 0.00% CPU.
            // Recheck `sq_tail` AFTER setting the flag to guarantee zero lost wakeups!
            let _ = mem.atomic_fetch_or_u32(flags_addr, IORING_SQ_NEED_WAKEUP, Ordering::SeqCst);

            let recheck_tail = match mem.atomic_load_u32(tail_addr, Ordering::SeqCst) {
                Ok(t) => t,
                Err(_) => break,
            };
            if recheck_tail != self.sq_head.load(Ordering::Acquire) {
                let _ = mem.atomic_fetch_and_u32(
                    flags_addr,
                    !IORING_SQ_NEED_WAKEUP,
                    Ordering::Release,
                );
                last_active = Instant::now();
                idle_spins = 0;
                continue;
            }

            self.sqpoll_idle_sleeps.fetch_add(1, Ordering::Relaxed);
            {
                let mut g = wake_lock.lock().unwrap();
                while !*g && !shutdown.load(Ordering::Acquire) {
                    g = wake_cv.wait(g).unwrap();
                }
                *g = false;
            }
            if shutdown.load(Ordering::Acquire) {
                break;
            }
            let _ = mem.atomic_fetch_and_u32(
                flags_addr,
                !IORING_SQ_NEED_WAKEUP,
                Ordering::Release,
            );
            last_active = Instant::now();
            idle_spins = 0;
        }
    }

    /// Consume up to `max_submit` SQEs from the SQ ring, advance `sq_head` atomically,
    /// partition into standalone ops / link chains, and dispatch them.
    fn consume_and_dispatch(
        self: &Arc<Self>,
        max_submit: u32,
        from_sqpoll: bool,
    ) -> Result<u32, i32> {
        let (sq_ring, _cq_ring, sqes_addr, mem) = {
            let m = self.mappings.read().unwrap();
            m.all_ready().ok_or(EINVAL)?
        };

        let batch = {
            let _lock = self.sq_submit_lock.lock().unwrap();
            let sq_tail =
                mem.atomic_load_u32(sq_ring + u64::from(SQ_RING_TAIL_OFF), Ordering::Acquire)?;
            let mut head = self.sq_head.load(Ordering::Acquire);
            // Strictly bound per-enter drain to `sq_entries` so a guest corrupting `sq_tail`
            // in shared ring memory can never cause an unbounded loop or OOM.
            let pending = sq_tail.wrapping_sub(head);
            let limit = max_submit.min(self.sq_entries).min(pending);
            let mut sqes = Vec::with_capacity(limit as usize);
            let mut raw = vec![0u8; self.sqe_size];
            let mut dropped: u32 = 0;

            for _ in 0..limit {
                let arr_slot = head & self.sq_mask;
                let sqe_idx = mem.read_u32(
                    sq_ring + u64::from(SQ_RING_ARRAY_OFF) + u64::from(arr_slot) * 4,
                )?;
                head = head.wrapping_add(1);
                if sqe_idx >= self.sq_entries {
                    dropped = dropped.saturating_add(1);
                    continue;
                }
                let sqe_off = u64::from(sqe_idx) * (self.sqe_size as u64);
                let sqe_addr = sqes_addr.checked_add(sqe_off).ok_or(EFAULT)?;
                mem.read_bytes(sqe_addr, &mut raw)?;
                let sqe = IoUringSqe::decode(&raw)?;
                sqes.push(sqe);
            }

            if dropped > 0 {
                let dropped_addr = sq_ring + u64::from(SQ_RING_DROPPED_OFF);
                let prev = mem.read_u32(dropped_addr).unwrap_or(0);
                let _ = mem.write_u32(dropped_addr, prev.saturating_add(dropped));
            }

            if limit > 0 {
                self.sq_head.store(head, Ordering::Release);
                mem.atomic_store_u32(
                    sq_ring + u64::from(SQ_RING_HEAD_OFF),
                    head,
                    Ordering::Release,
                )?;
            }
            sqes
        };

        let submitted = batch.len() as u32;
        if submitted == 0 {
            return Ok(0);
        }
        self.sqes_submitted
            .fetch_add(u64::from(submitted), Ordering::Relaxed);

        // Partition batch into standalone ops and LINK/HARDLINK chains.
        let units = partition_units(batch);

        for unit in units {
            match unit {
                ExecutionUnit::Single(sqe) => {
                    if (sqe.flags & IOSQE_IO_DRAIN) != 0 {
                        self.in_flight.wait_drained();
                    }
                    self.dispatch_single(sqe, Arc::clone(&mem), from_sqpoll);
                }
                ExecutionUnit::Chain(chain) => {
                    if let Some(first) = chain.first() {
                        if (first.flags & IOSQE_IO_DRAIN) != 0 {
                            self.in_flight.wait_drained();
                        }
                    }
                    // Dispatch link chain onto bounded worker pool so it executes sequentially
                    // without blocking the SQPOLL poller or other independent SQEs.
                    let core = Arc::clone(self);
                    let mem_c = Arc::clone(&mem);
                    let user_datas: Vec<u64> = chain.iter().map(|s| s.user_data).collect();
                    self.in_flight.inc();
                    if !self.workers.try_spawn(move || {
                        core.execute_link_chain(chain, &mem_c);
                        core.in_flight.dec();
                    }) {
                        self.in_flight.dec();
                        for ud in user_datas {
                            let _ = self.post_cqe(IoUringCqe::new(ud, -EAGAIN, 0), false);
                        }
                    }
                }
            }
        }

        Ok(submitted)
    }

    fn dispatch_single(
        self: &Arc<Self>,
        sqe: IoUringSqe,
        mem: Arc<dyn RingMemory>,
        from_sqpoll: bool,
    ) {
        let skip_success = (sqe.flags & IOSQE_CQE_SKIP_SUCCESS) != 0;

        match sqe.opcode {
            // Fast inline ops: zero thread-pool hop overhead.
            IORING_OP_NOP => {
                if !skip_success {
                    let _ = self.post_cqe(IoUringCqe::new(sqe.user_data, 0, 0), false);
                }
            }
            IORING_OP_MSG_RING => {
                let (res, skip_src) = self.exec_msg_ring(&sqe);
                if !(skip_src && res >= 0) && !(skip_success && res >= 0) {
                    let _ = self.post_cqe(IoUringCqe::new(sqe.user_data, res, 0), false);
                }
            }
            IORING_OP_POLL_REMOVE => {
                let res = self.exec_poll_remove(&sqe);
                if !(skip_success && res >= 0) {
                    let _ = self.post_cqe(IoUringCqe::new(sqe.user_data, res, 0), false);
                }
            }
            IORING_OP_TIMEOUT_REMOVE => {
                let res = self.exec_timeout_remove(&sqe, &mem);
                if !(skip_success && res >= 0) {
                    let _ = self.post_cqe(IoUringCqe::new(sqe.user_data, res, 0), false);
                }
            }
            IORING_OP_ASYNC_CANCEL => {
                let res = self.exec_async_cancel(&sqe);
                if !(skip_success && res >= 0) {
                    let _ = self.post_cqe(IoUringCqe::new(sqe.user_data, res, 0), false);
                }
            }
            // Non-blocking reactor ops (`epoll` / `kqueue` + timers).
            IORING_OP_POLL_ADD => {
                self.dispatch_poll_add(sqe);
            }
            IORING_OP_TIMEOUT => {
                self.dispatch_timeout(sqe, &mem);
            }
            // Readiness-gated network/stream ops: arm reactor waiter if not yet ready so
            // `IORING_OP_ASYNC_CANCEL` cancels idle `ACCEPT`/`RECV` immediately with `-ECANCELED`
            // without pinning worker pool threads.
            IORING_OP_ACCEPT | IORING_OP_RECV => {
                self.dispatch_readiness_gated_op(sqe, mem, skip_success);
            }
            // Blocking file/socket/FUSE ops -> bounded `UringWorkerPool`.
            _ => {
                let core = Arc::clone(self);
                let ud = sqe.user_data;
                self.in_flight.inc();
                let _ = from_sqpoll;
                if !self.workers.try_spawn(move || {
                    let res = core.execute_sync_op(&sqe, &mem);
                    if !(skip_success && res >= 0) {
                        let _ = core.post_cqe(IoUringCqe::new(sqe.user_data, res, 0), false);
                    }
                    core.in_flight.dec();
                }) {
                    self.in_flight.dec();
                    let _ = self.post_cqe(IoUringCqe::new(ud, -EAGAIN, 0), false);
                }
            }
        }
    }

    fn execute_link_chain(self: &Arc<Self>, chain: Vec<IoUringSqe>, mem: &Arc<dyn RingMemory>) {
        let mut chain_failed = false;
        for (depth, sqe) in chain.into_iter().enumerate() {
            if chain_failed
                || depth >= MAX_LINK_CHAIN_DEPTH
                || self.shutting_down.load(Ordering::Acquire)
            {
                let _ = self.post_cqe(IoUringCqe::new(sqe.user_data, -ECANCELED, 0), false);
                chain_failed = true;
                continue;
            }
            let skip_success = (sqe.flags & IOSQE_CQE_SKIP_SUCCESS) != 0;
            let is_hardlink = (sqe.flags & IOSQE_IO_HARDLINK) != 0;
            let is_link = (sqe.flags & IOSQE_IO_LINK) != 0;

            let (res, is_timeout) = match sqe.opcode {
                IORING_OP_NOP => (0, false),
                IORING_OP_POLL_ADD => (self.exec_poll_add_sync(&sqe), false),
                IORING_OP_TIMEOUT => (self.exec_timeout_sync(&sqe, mem), true),
                IORING_OP_TIMEOUT_REMOVE => (self.exec_timeout_remove(&sqe, mem), false),
                IORING_OP_POLL_REMOVE => (self.exec_poll_remove(&sqe), false),
                IORING_OP_ASYNC_CANCEL => (self.exec_async_cancel(&sqe), false),
                IORING_OP_MSG_RING => {
                    let (r, skip_src) = self.exec_msg_ring(&sqe);
                    if skip_src && r >= 0 {
                        continue;
                    }
                    (r, false)
                }
                _ => (self.execute_sync_op(&sqe, mem), false),
            };

            if !(skip_success && res >= 0) {
                let _ = self.post_cqe(IoUringCqe::new(sqe.user_data, res, 0), is_timeout);
            }

            if res < 0 && is_link && !is_hardlink {
                chain_failed = true;
            }
        }
    }

    fn dispatch_readiness_gated_op(
        self: &Arc<Self>,
        sqe: IoUringSqe,
        mem: Arc<dyn RingMemory>,
        skip_success: bool,
    ) {
        const MSG_DONTWAIT: u32 = 0x40;
        let fd = self.resolve_fd(&sqe);
        if fd < 0 {
            let _ = self.post_cqe(IoUringCqe::new(sqe.user_data, -EBADF, 0), false);
            return;
        }
        let nonblocking_call = sqe.opcode == IORING_OP_RECV && (sqe.op_flags & MSG_DONTWAIT) != 0;
        if !nonblocking_call {
            match self.backend.poll_source(fd, POLLIN) {
                Ok(PollSource::Virtual) => {
                    let already_ready = matches!(
                        self.backend.check_virtual_poll(fd, POLLIN),
                        Ok(r) if r != 0
                    );
                    if !already_ready {
                        if let Ok(reactor) = self.ensure_reactor() {
                            let core = Arc::clone(self);
                            let mem_c = Arc::clone(&mem);
                            let sqe_c = sqe.clone();
                            self.in_flight.inc();
                            if let Err(e) = reactor.add_virtual_waiter(
                                sqe.user_data,
                                fd,
                                POLLIN,
                                Box::new(move || {
                                    let core_w = Arc::clone(&core);
                                    let ud = sqe_c.user_data;
                                    if !core.workers.try_spawn(move || {
                                        let res = core_w.execute_sync_op(&sqe_c, &mem_c);
                                        if !(skip_success && res >= 0) {
                                            let _ = core_w.post_cqe(
                                                IoUringCqe::new(sqe_c.user_data, res, 0),
                                                false,
                                            );
                                        }
                                        core_w.in_flight.dec();
                                    }) {
                                        let _ = core.post_cqe(IoUringCqe::new(ud, -EAGAIN, 0), false);
                                        core.in_flight.dec();
                                    }
                                }),
                            ) {
                                self.in_flight.dec();
                                let _ = self.post_cqe(IoUringCqe::new(sqe.user_data, -e, 0), false);
                            }
                            return;
                        }
                    }
                }
                Ok(PollSource::OsFd(os_fd)) => {
                    if let Ok(reactor) = self.ensure_reactor() {
                        let core = Arc::clone(self);
                        let mem_c = Arc::clone(&mem);
                        let sqe_c = sqe.clone();
                        self.in_flight.inc();
                        if reactor
                            .add_os_waiter(
                                sqe.user_data,
                                fd,
                                os_fd,
                                POLLIN,
                                Box::new(move || {
                                    let core_w = Arc::clone(&core);
                                    core.workers.spawn(move || {
                                        let res = core_w.execute_sync_op(&sqe_c, &mem_c);
                                        if !(skip_success && res >= 0) {
                                            let _ = core_w.post_cqe(
                                                IoUringCqe::new(sqe_c.user_data, res, 0),
                                                false,
                                            );
                                        }
                                        core_w.in_flight.dec();
                                    });
                                }),
                            )
                            .is_ok()
                        {
                            return;
                        }
                        self.in_flight.dec();
                    }
                }
                Ok(PollSource::Immediate(_)) | Err(_) => {}
            }
        }
        let core = Arc::clone(self);
        self.in_flight.inc();
        self.workers.spawn(move || {
            let res = core.execute_sync_op(&sqe, &mem);
            if !(skip_success && res >= 0) {
                let _ = core.post_cqe(IoUringCqe::new(sqe.user_data, res, 0), false);
            }
            core.in_flight.dec();
        });
    }

    fn dispatch_poll_add(self: &Arc<Self>, sqe: IoUringSqe) {
        let skip_success = (sqe.flags & IOSQE_CQE_SKIP_SUCCESS) != 0;
        let fd = self.resolve_fd(&sqe);
        if fd < 0 {
            let _ = self.post_cqe(IoUringCqe::new(sqe.user_data, -EBADF, 0), false);
            return;
        }
        let poll_mask = sqe.op_flags;
        let multishot = (sqe.len & IORING_POLL_ADD_MULTI) != 0;
        let level_triggered = (sqe.len & IORING_POLL_ADD_LEVEL) != 0;

        match self.backend.poll_source(fd, poll_mask) {
            Ok(PollSource::Immediate(ready)) => {
                if !(skip_success && ready > 0) {
                    let _ = self.post_cqe(IoUringCqe::new(sqe.user_data, ready as i32, 0), false);
                }
            }
            Ok(PollSource::OsFd(os_fd)) => match self.ensure_reactor() {
                Ok(reactor) => {
                    self.in_flight.inc();
                    if let Err(e) = reactor.add_os_poll(
                        sqe.user_data,
                        fd,
                        os_fd,
                        poll_mask,
                        multishot,
                        level_triggered,
                        skip_success,
                    ) {
                        self.in_flight.dec();
                        let _ = self.post_cqe(IoUringCqe::new(sqe.user_data, -e, 0), false);
                    }
                }
                Err(e) => {
                    let _ = self.post_cqe(IoUringCqe::new(sqe.user_data, -e, 0), false);
                }
            },
            Ok(PollSource::Virtual) => {
                // Fast check if already ready (for one-shot polls).
                if !multishot {
                    if let Ok(ready) = self.backend.check_virtual_poll(fd, poll_mask) {
                        if ready != 0 {
                            if !skip_success {
                                let _ = self.post_cqe(
                                    IoUringCqe::new(sqe.user_data, ready as i32, 0),
                                    false,
                                );
                            }
                            return;
                        }
                    }
                }
                match self.ensure_reactor() {
                    Ok(reactor) => {
                        self.in_flight.inc();
                        if let Err(e) = reactor.add_virtual_poll(
                            sqe.user_data,
                            fd,
                            poll_mask,
                            multishot,
                            level_triggered,
                            skip_success,
                        ) {
                            self.in_flight.dec();
                            let _ = self.post_cqe(IoUringCqe::new(sqe.user_data, -e, 0), false);
                        }
                    }
                    Err(e) => {
                        let _ = self.post_cqe(IoUringCqe::new(sqe.user_data, -e, 0), false);
                    }
                }
            }
            Err(e) => {
                let _ = self.post_cqe(IoUringCqe::new(sqe.user_data, -e, 0), false);
            }
        }
    }

    fn exec_poll_add_sync(&self, sqe: &IoUringSqe) -> i32 {
        let fd = self.resolve_fd(sqe);
        if fd < 0 {
            return -EBADF;
        }
        let poll_mask = sqe.op_flags;
        match self.backend.poll_source(fd, poll_mask) {
            Ok(PollSource::Immediate(ready)) => ready as i32,
            Ok(PollSource::Virtual) => {
                while !self.shutting_down.load(Ordering::Acquire) {
                    match self.backend.check_virtual_poll(fd, poll_mask) {
                        Ok(ready) if ready != 0 => return ready as i32,
                        Ok(_) => thread::sleep(Duration::from_millis(1)),
                        Err(e) => return -e,
                    }
                }
                -ECANCELED
            }
            Ok(PollSource::OsFd(os_fd)) => {
                let Ok(os_reactor) = crate::sys::OsReactor::new() else {
                    return -EINVAL;
                };
                if let Err(e) = os_reactor.register_fd(os_fd, poll_mask, 1, false) {
                    return -e;
                }
                let mut evs = Vec::with_capacity(4);
                while !self.shutting_down.load(Ordering::Acquire) {
                    evs.clear();
                    if os_reactor.wait(&mut evs, 50).is_ok() {
                        if let Some(ev) = evs.first() {
                            return ev.events as i32;
                        }
                    }
                }
                -ECANCELED
            }
            Err(e) => -e,
        }
    }

    fn exec_poll_remove(&self, sqe: &IoUringSqe) -> i32 {
        let reactor = self.reactor.lock().unwrap().clone();
        let Some(r) = reactor else {
            return -ENOENT;
        };
        let update_events = (sqe.len & IORING_POLL_UPDATE_EVENTS) != 0;
        let update_ud = (sqe.len & IORING_POLL_UPDATE_USER_DATA) != 0;
        if update_events || update_ud {
            let new_ud = if update_ud { Some(sqe.off) } else { None };
            let new_mask = if update_events {
                Some(sqe.op_flags)
            } else {
                None
            };
            match r.update_poll(sqe.addr, new_ud, new_mask) {
                Ok(()) => 0,
                Err(e) => -e,
            }
        } else {
            match r.remove_poll(sqe.addr) {
                Ok(()) => 0,
                Err(e) => -e,
            }
        }
    }

    fn exec_async_cancel(&self, sqe: &IoUringSqe) -> i32 {
        let flags = sqe.op_flags;
        let known = IORING_ASYNC_CANCEL_ALL
            | IORING_ASYNC_CANCEL_FD
            | IORING_ASYNC_CANCEL_ANY
            | IORING_ASYNC_CANCEL_FD_FIXED;
        if (flags & !known) != 0 {
            return -EINVAL;
        }
        let cancel_all = (flags & IORING_ASYNC_CANCEL_ALL) != 0;
        let cancel_any = (flags & IORING_ASYNC_CANCEL_ANY) != 0;
        let by_fd = (flags & (IORING_ASYNC_CANCEL_FD | IORING_ASYNC_CANCEL_FD_FIXED)) != 0;
        let target_fd = if by_fd {
            let resolved = if (flags & IORING_ASYNC_CANCEL_FD_FIXED) != 0 {
                if sqe.fd < 0 {
                    return -EBADF;
                }
                let res = self.resources.read().unwrap();
                res.fixed_files.get(sqe.fd as usize).copied().unwrap_or(-1)
            } else {
                sqe.fd
            };
            if resolved < 0 {
                return -EBADF;
            }
            Some(resolved)
        } else {
            None
        };
        let target_ud = if cancel_any || by_fd {
            None
        } else {
            Some(sqe.addr)
        };
        let reactor = self.reactor.lock().unwrap().clone();
        match reactor {
            Some(r) => match r.async_cancel(target_ud, target_fd, cancel_all) {
                Ok(n) => {
                    if cancel_all {
                        n as i32
                    } else {
                        0
                    }
                }
                Err(e) => -e,
            },
            None => -ENOENT,
        }
    }

    fn decode_timeout_duration(
        &self,
        ts_addr: u64,
        flags: u32,
        mem: &dyn RingMemory,
    ) -> Result<Duration, i32> {
        if ts_addr == 0 {
            return Err(EFAULT);
        }
        let mut raw = [0u8; KernelTimespec::SIZE];
        mem.read_bytes(ts_addr, &mut raw)?;
        let ts = KernelTimespec::decode(&raw)?;
        if ts.tv_sec < 0 || !(0..1_000_000_000).contains(&ts.tv_nsec) {
            return Err(EINVAL);
        }
        let dur = Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32);
        if (flags & IORING_TIMEOUT_ABS) != 0 {
            if (flags & IORING_TIMEOUT_REALTIME) != 0 {
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default();
                Ok(dur.saturating_sub(now))
            } else {
                let now_mono = self.start_instant.elapsed();
                Ok(dur.saturating_sub(now_mono))
            }
        } else {
            Ok(dur)
        }
    }

    fn dispatch_timeout(self: &Arc<Self>, sqe: IoUringSqe, mem: &Arc<dyn RingMemory>) {
        let skip_success = (sqe.flags & IOSQE_CQE_SKIP_SUCCESS) != 0;
        let etime_success = (sqe.op_flags & IORING_TIMEOUT_ETIME_SUCCESS) != 0;
        let multishot = (sqe.op_flags & IORING_TIMEOUT_MULTISHOT) != 0;
        let dur = match self.decode_timeout_duration(sqe.addr, sqe.op_flags, mem.as_ref()) {
            Ok(d) => d,
            Err(e) => {
                let _ = self.post_cqe(IoUringCqe::new(sqe.user_data, -e, 0), true);
                return;
            }
        };
        let wait_count = sqe.off;
        if !multishot && dur.is_zero() && wait_count == 0 {
            let res = if etime_success { 0 } else { -ETIME };
            if !(skip_success && res >= 0) {
                let _ = self.post_cqe(IoUringCqe::new(sqe.user_data, res, 0), true);
            }
            return;
        }
        if multishot && dur.is_zero() {
            let _ = self.post_cqe(IoUringCqe::new(sqe.user_data, -EINVAL, 0), true);
            return;
        }
        match self.ensure_reactor() {
            Ok(reactor) => {
                self.in_flight.inc();
                if let Err(e) = reactor.add_timeout(
                    sqe.user_data,
                    dur,
                    wait_count,
                    multishot,
                    etime_success,
                    skip_success,
                ) {
                    self.in_flight.dec();
                    let _ = self.post_cqe(IoUringCqe::new(sqe.user_data, -e, 0), true);
                }
            }
            Err(e) => {
                let _ = self.post_cqe(IoUringCqe::new(sqe.user_data, -e, 0), true);
            }
        }
    }

    fn exec_timeout_sync(&self, sqe: &IoUringSqe, mem: &Arc<dyn RingMemory>) -> i32 {
        let etime_success = (sqe.op_flags & IORING_TIMEOUT_ETIME_SUCCESS) != 0;
        let dur = match self.decode_timeout_duration(sqe.addr, sqe.op_flags, mem.as_ref()) {
            Ok(d) => d,
            Err(e) => return -e,
        };
        if !dur.is_zero() {
            let deadline = Instant::now() + dur;
            let mut st = self.cq_state.lock().unwrap();
            loop {
                if self.shutting_down.load(Ordering::Acquire) {
                    return -ECANCELED;
                }
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    break;
                }
                let (ng, _) = self.cq_notify.wait_timeout(st, rem).unwrap();
                st = ng;
            }
        }
        if etime_success {
            0
        } else {
            -ETIME
        }
    }

    fn exec_timeout_remove(&self, sqe: &IoUringSqe, mem: &Arc<dyn RingMemory>) -> i32 {
        let reactor = self.reactor.lock().unwrap().clone();
        let Some(r) = reactor else {
            return -ENOENT;
        };
        if (sqe.op_flags & IORING_TIMEOUT_UPDATE) != 0 {
            let dur = match self.decode_timeout_duration(sqe.off, sqe.op_flags, mem.as_ref()) {
                Ok(d) => d,
                Err(e) => return -e,
            };
            match r.update_timeout(sqe.addr, dur) {
                Ok(()) => 0,
                Err(e) => -e,
            }
        } else {
            match r.remove_timeout(sqe.addr) {
                Ok(()) => 0,
                Err(e) => -e,
            }
        }
    }

    fn exec_msg_ring(&self, sqe: &IoUringSqe) -> (i32, bool) {
        let skip_src = (sqe.op_flags & IORING_MSG_RING_CQE_SKIP) != 0;
        let cqe_flags = if (sqe.op_flags & IORING_MSG_RING_FLAGS_PASS) != 0 {
            sqe.file_index as u32
        } else {
            0
        };
        let target_cqe = IoUringCqe::new(sqe.off, sqe.len as i32, cqe_flags);
        let fd = self.resolve_fd(sqe);
        let res = if fd < 0 {
            // Self-target convenience when `fd == -1`.
            self.post_cqe(target_cqe, false)
        } else {
            self.backend.post_msg_ring(fd, target_cqe)
        };
        match res {
            Ok(()) => (0, skip_src),
            Err(e) => (-e, false),
        }
    }

    fn resolve_fd(&self, sqe: &IoUringSqe) -> i32 {
        if (sqe.flags & IOSQE_FIXED_FILE) != 0 {
            if sqe.fd < 0 {
                return -1;
            }
            let res = self.resources.read().unwrap();
            res.fixed_files.get(sqe.fd as usize).copied().unwrap_or(-1)
        } else {
            sqe.fd
        }
    }

    fn install_fixed_file_if_requested(&self, file_index: i32, new_fd: i32) -> Result<i32, i32> {
        if file_index == 0 {
            return Ok(new_fd);
        }
        let raw_idx = file_index as u32;
        let mut res = self.resources.write().unwrap();
        if raw_idx == IORING_FILE_INDEX_ALLOC {
            if let Some(slot) = res.fixed_files.iter().position(|&fd| fd < 0) {
                res.fixed_files[slot] = new_fd;
                return Ok(slot as i32);
            }
            return Err(EINVAL);
        }
        let slot = (raw_idx - 1) as usize;
        if slot >= res.fixed_files.len() {
            return Err(EINVAL);
        }
        res.fixed_files[slot] = new_fd;
        Ok(0)
    }

    fn execute_sync_op(&self, sqe: &IoUringSqe, mem: &Arc<dyn RingMemory>) -> i32 {
        let fd = self.resolve_fd(sqe);
        match sqe.opcode {
            IORING_OP_READ => {
                if fd < 0 {
                    return -EBADF;
                }
                let len = (sqe.len as usize).min(MAX_IO_BYTES);
                let offset = if sqe.off == u64::MAX { None } else { Some(sqe.off) };
                let mut buf = vec![0u8; len];
                match self.backend.read(fd, offset, &mut buf) {
                    Ok(n) => {
                        if n > 0 && mem.write_bytes(sqe.addr, &buf[..n]).is_err() {
                            -EFAULT
                        } else {
                            n as i32
                        }
                    }
                    Err(e) => -e,
                }
            }
            IORING_OP_WRITE => {
                if fd < 0 {
                    return -EBADF;
                }
                let len = (sqe.len as usize).min(MAX_IO_BYTES);
                let offset = if sqe.off == u64::MAX { None } else { Some(sqe.off) };
                let mut buf = vec![0u8; len];
                if len > 0 && mem.read_bytes(sqe.addr, &mut buf).is_err() {
                    return -EFAULT;
                }
                match self.backend.write(fd, offset, &buf) {
                    Ok(n) => n as i32,
                    Err(e) => -e,
                }
            }
            IORING_OP_READ_FIXED => {
                if fd < 0 {
                    return -EBADF;
                }
                if let Err(e) = self.validate_fixed_buf(sqe.buf_index, sqe.addr, sqe.len as usize) {
                    return -e;
                }
                let len = (sqe.len as usize).min(MAX_IO_BYTES);
                let offset = if sqe.off == u64::MAX { None } else { Some(sqe.off) };
                let mut buf = vec![0u8; len];
                match self.backend.read(fd, offset, &mut buf) {
                    Ok(n) => {
                        if n > 0 && mem.write_bytes(sqe.addr, &buf[..n]).is_err() {
                            -EFAULT
                        } else {
                            n as i32
                        }
                    }
                    Err(e) => -e,
                }
            }
            IORING_OP_WRITE_FIXED => {
                if fd < 0 {
                    return -EBADF;
                }
                if let Err(e) = self.validate_fixed_buf(sqe.buf_index, sqe.addr, sqe.len as usize) {
                    return -e;
                }
                let len = (sqe.len as usize).min(MAX_IO_BYTES);
                let offset = if sqe.off == u64::MAX { None } else { Some(sqe.off) };
                let mut buf = vec![0u8; len];
                if len > 0 && mem.read_bytes(sqe.addr, &mut buf).is_err() {
                    return -EFAULT;
                }
                match self.backend.write(fd, offset, &buf) {
                    Ok(n) => n as i32,
                    Err(e) => -e,
                }
            }
            IORING_OP_READV => {
                if fd < 0 {
                    return -EBADF;
                }
                let iovcnt = sqe.len as usize;
                if iovcnt > MAX_IOVECS {
                    return -EINVAL;
                }
                let mut cur_off = if sqe.off == u64::MAX { None } else { Some(sqe.off) };
                let mut total = 0usize;
                for i in 0..iovcnt {
                    let Some(iov_addr) = sqe.addr.checked_add((i * IoVec::SIZE) as u64) else {
                        return if total > 0 { total as i32 } else { -EFAULT };
                    };
                    let mut raw = [0u8; IoVec::SIZE];
                    if mem.read_bytes(iov_addr, &mut raw).is_err() {
                        return if total > 0 { total as i32 } else { -EFAULT };
                    }
                    let Ok(iov) = IoVec::decode(&raw) else {
                        return -EINVAL;
                    };
                    if iov.iov_len == 0 {
                        continue;
                    }
                    let remain = MAX_IO_BYTES.saturating_sub(total);
                    if remain == 0 {
                        break;
                    }
                    let chunk = (iov.iov_len as usize).min(remain);
                    let mut buf = vec![0u8; chunk];
                    match self.backend.read(fd, cur_off, &mut buf) {
                        Ok(n) => {
                            if n > 0 && mem.write_bytes(iov.iov_base, &buf[..n]).is_err() {
                                return if total > 0 { total as i32 } else { -EFAULT };
                            }
                            total += n;
                            if let Some(ref mut o) = cur_off {
                                *o = o.saturating_add(n as u64);
                            }
                            if n < chunk {
                                break;
                            }
                        }
                        Err(e) => return if total > 0 { total as i32 } else { -e },
                    }
                }
                total as i32
            }
            IORING_OP_WRITEV => {
                if fd < 0 {
                    return -EBADF;
                }
                let iovcnt = sqe.len as usize;
                if iovcnt > MAX_IOVECS {
                    return -EINVAL;
                }
                let mut cur_off = if sqe.off == u64::MAX { None } else { Some(sqe.off) };
                let mut total = 0usize;
                for i in 0..iovcnt {
                    let Some(iov_addr) = sqe.addr.checked_add((i * IoVec::SIZE) as u64) else {
                        return if total > 0 { total as i32 } else { -EFAULT };
                    };
                    let mut raw = [0u8; IoVec::SIZE];
                    if mem.read_bytes(iov_addr, &mut raw).is_err() {
                        return if total > 0 { total as i32 } else { -EFAULT };
                    }
                    let Ok(iov) = IoVec::decode(&raw) else {
                        return -EINVAL;
                    };
                    if iov.iov_len == 0 {
                        continue;
                    }
                    let remain = MAX_IO_BYTES.saturating_sub(total);
                    if remain == 0 {
                        break;
                    }
                    let chunk = (iov.iov_len as usize).min(remain);
                    let mut buf = vec![0u8; chunk];
                    if mem.read_bytes(iov.iov_base, &mut buf).is_err() {
                        return if total > 0 { total as i32 } else { -EFAULT };
                    }
                    match self.backend.write(fd, cur_off, &buf) {
                        Ok(n) => {
                            total += n;
                            if let Some(ref mut o) = cur_off {
                                *o = o.saturating_add(n as u64);
                            }
                            if n < chunk {
                                break;
                            }
                        }
                        Err(e) => return if total > 0 { total as i32 } else { -e },
                    }
                }
                total as i32
            }
            IORING_OP_FSYNC => {
                if fd < 0 {
                    return -EBADF;
                }
                let datasync = (sqe.op_flags & IORING_FSYNC_DATASYNC) != 0;
                match self.backend.fsync(fd, datasync) {
                    Ok(()) => 0,
                    Err(e) => -e,
                }
            }
            IORING_OP_OPENAT => {
                let path = match mem.read_cstr(sqe.addr, MAX_PATH_LEN) {
                    Ok(p) => p,
                    Err(e) => return -e,
                };
                match self
                    .backend
                    .openat(fd, &path, sqe.op_flags as i32, sqe.len)
                {
                    Ok(new_fd) => match self.install_fixed_file_if_requested(sqe.file_index, new_fd)
                    {
                        Ok(ret) => ret,
                        Err(e) => {
                            let _ = self.backend.close(new_fd);
                            -e
                        }
                    },
                    Err(e) => -e,
                }
            }
            IORING_OP_CLOSE => {
                if sqe.file_index != 0 {
                    let slot = (sqe.file_index as u32).saturating_sub(1) as usize;
                    let old_fd = {
                        let mut res = self.resources.write().unwrap();
                        if slot >= res.fixed_files.len() {
                            return -EINVAL;
                        }
                        let prev = res.fixed_files[slot];
                        res.fixed_files[slot] = -1;
                        prev
                    };
                    if old_fd < 0 {
                        return -EBADF;
                    }
                    return match self.backend.close(old_fd) {
                        Ok(()) => 0,
                        Err(e) => -e,
                    };
                }
                if fd < 0 {
                    return -EBADF;
                }
                match self.backend.close(fd) {
                    Ok(()) => 0,
                    Err(e) => -e,
                }
            }
            IORING_OP_STATX => {
                let path = match mem.read_cstr(sqe.addr, MAX_PATH_LEN) {
                    Ok(p) => p,
                    Err(e) => return -e,
                };
                if sqe.off == 0 {
                    return -EFAULT;
                }
                match self
                    .backend
                    .statx(fd, &path, sqe.op_flags as i32, sqe.len)
                {
                    Ok(stx) => {
                        if mem.write_bytes(sqe.off, &stx).is_err() {
                            -EFAULT
                        } else {
                            0
                        }
                    }
                    Err(e) => -e,
                }
            }
            IORING_OP_SOCKET => {
                let domain = sqe.fd;
                let sock_type = sqe.off as i32;
                let protocol = sqe.len as i32;
                let flags = sqe.op_flags;
                match self.backend.socket(domain, sock_type, protocol, flags) {
                    Ok(new_fd) => match self.install_fixed_file_if_requested(sqe.file_index, new_fd)
                    {
                        Ok(ret) => ret,
                        Err(e) => {
                            let _ = self.backend.close(new_fd);
                            -e
                        }
                    },
                    Err(e) => -e,
                }
            }
            IORING_OP_CONNECT => {
                if fd < 0 {
                    return -EBADF;
                }
                let addrlen = (sqe.off as usize).min(128);
                if sqe.addr == 0 || addrlen < 2 {
                    return -EINVAL;
                }
                let mut raw = vec![0u8; addrlen];
                if mem.read_bytes(sqe.addr, &mut raw).is_err() {
                    return -EFAULT;
                }
                match self.backend.connect(fd, &raw) {
                    Ok(()) => 0,
                    Err(e) => -e,
                }
            }
            IORING_OP_ACCEPT => {
                if fd < 0 {
                    return -EBADF;
                }
                match self.backend.accept(fd, sqe.op_flags) {
                    Ok((child_fd, peer_bytes)) => {
                        if sqe.addr != 0 && sqe.off != 0 {
                            let Ok(avail) = mem.read_u32(sqe.off) else {
                                let _ = self.backend.close(child_fd);
                                return -EFAULT;
                            };
                            let copy_len = peer_bytes.len().min(avail as usize);
                            if copy_len > 0
                                && mem.write_bytes(sqe.addr, &peer_bytes[..copy_len]).is_err()
                            {
                                let _ = self.backend.close(child_fd);
                                return -EFAULT;
                            }
                            if mem.write_u32(sqe.off, peer_bytes.len() as u32).is_err() {
                                let _ = self.backend.close(child_fd);
                                return -EFAULT;
                            }
                        }
                        match self.install_fixed_file_if_requested(sqe.file_index, child_fd) {
                            Ok(ret) => ret,
                            Err(e) => {
                                let _ = self.backend.close(child_fd);
                                -e
                            }
                        }
                    }
                    Err(e) => -e,
                }
            }
            IORING_OP_SEND => {
                if fd < 0 {
                    return -EBADF;
                }
                let len = (sqe.len as usize).min(MAX_IO_BYTES);
                let mut buf = vec![0u8; len];
                if len > 0 && mem.read_bytes(sqe.addr, &mut buf).is_err() {
                    return -EFAULT;
                }
                match self.backend.send(fd, &buf, sqe.op_flags) {
                    Ok(n) => n as i32,
                    Err(e) => -e,
                }
            }
            IORING_OP_SENDMSG => {
                if fd < 0 {
                    return -EBADF;
                }
                let mut hdr = [0u8; 56];
                if sqe.addr == 0 || mem.read_bytes(sqe.addr, &mut hdr).is_err() {
                    return -EFAULT;
                }
                let msg_name = u64::from_le_bytes(hdr[0..8].try_into().unwrap());
                let msg_namelen = u32::from_le_bytes(hdr[8..12].try_into().unwrap()) as usize;
                let msg_iov = u64::from_le_bytes(hdr[16..24].try_into().unwrap());
                let msg_iovlen = u64::from_le_bytes(hdr[24..32].try_into().unwrap());
                if msg_iovlen > 1024 {
                    return -EINVAL;
                }
                let dest_buf = if msg_name != 0 && msg_namelen > 0 {
                    let take = msg_namelen.min(128);
                    let mut b = vec![0u8; take];
                    if mem.read_bytes(msg_name, &mut b).is_err() {
                        return -EFAULT;
                    }
                    Some(b)
                } else {
                    None
                };
                let mut payload = Vec::new();
                for i in 0..msg_iovlen {
                    let mut iov = [0u8; 16];
                    let Some(entry_addr) = msg_iov.checked_add(i * 16) else {
                        return -EFAULT;
                    };
                    if mem.read_bytes(entry_addr, &mut iov).is_err() {
                        return -EFAULT;
                    }
                    let base = u64::from_le_bytes(iov[0..8].try_into().unwrap());
                    let ilen = u64::from_le_bytes(iov[8..16].try_into().unwrap()) as usize;
                    if ilen == 0 {
                        continue;
                    }
                    let remain = MAX_IO_BYTES.saturating_sub(payload.len());
                    let take = ilen.min(remain);
                    if take == 0 {
                        break;
                    }
                    let start = payload.len();
                    payload.resize(start + take, 0);
                    if mem.read_bytes(base, &mut payload[start..]).is_err() {
                        return -EFAULT;
                    }
                }
                match self
                    .backend
                    .sendmsg(fd, &payload, dest_buf.as_deref(), sqe.op_flags)
                {
                    Ok(n) => n as i32,
                    Err(e) => -e,
                }
            }
            IORING_OP_RECV => {
                if fd < 0 {
                    return -EBADF;
                }
                let max_len = (sqe.len as usize).min(MAX_IO_BYTES);
                match self.backend.recv(fd, max_len, sqe.op_flags) {
                    Ok(data) => {
                        let n = data.len().min(max_len);
                        if n > 0 && mem.write_bytes(sqe.addr, &data[..n]).is_err() {
                            -EFAULT
                        } else {
                            n as i32
                        }
                    }
                    Err(e) => -e,
                }
            }
            IORING_OP_SPLICE => {
                if fd < 0 {
                    return -EBADF;
                }
                let fd_in = if (sqe.op_flags & SPLICE_F_FD_IN_FIXED) != 0 {
                    if sqe.file_index < 0 {
                        return -EBADF;
                    }
                    let res = self.resources.read().unwrap();
                    res.fixed_files
                        .get(sqe.file_index as usize)
                        .copied()
                        .unwrap_or(-1)
                } else {
                    sqe.file_index
                };
                if fd_in < 0 {
                    return -EBADF;
                }
                let off_in = if sqe.addr == u64::MAX {
                    None
                } else {
                    Some(sqe.addr)
                };
                let off_out = if sqe.off == u64::MAX {
                    None
                } else {
                    Some(sqe.off)
                };
                let len = (sqe.len as usize).min(MAX_IO_BYTES);
                let splice_flags = sqe.op_flags & !SPLICE_F_FD_IN_FIXED;
                match self
                    .backend
                    .splice(fd_in, off_in, fd, off_out, len, splice_flags)
                {
                    Ok(n) => n as i32,
                    Err(e) => -e,
                }
            }
            IORING_OP_URING_CMD => {
                if fd < 0 {
                    return -EBADF;
                }
                self.backend.uring_cmd(fd, sqe, mem)
            }
            _ => -EOPNOTSUPP,
        }
    }

    fn validate_fixed_buf(&self, buf_index: u16, addr: u64, len: usize) -> Result<(), i32> {
        let res = self.resources.read().unwrap();
        let desc = res
            .fixed_buffers
            .get(usize::from(buf_index))
            .ok_or(EINVAL)?;
        let end = addr.checked_add(len as u64).ok_or(EFAULT)?;
        let desc_end = desc.addr.checked_add(desc.len as u64).ok_or(EFAULT)?;
        if addr < desc.addr || end > desc_end {
            return Err(EFAULT);
        }
        Ok(())
    }

    fn post_cqe(&self, cqe: IoUringCqe, from_reactor: bool) -> Result<(), i32> {
        let (sq_ring, cq_ring, _sqes, mem) = {
            let m = self.mappings.read().unwrap();
            m.all_ready().ok_or(EINVAL)?
        };

        {
            let mut st = self.cq_state.lock().unwrap();
            let cq_head =
                mem.atomic_load_u32(cq_ring + u64::from(CQ_RING_HEAD_OFF), Ordering::Acquire)?;

            // Drain any previously overflowed CQEs first.
            self.drain_overflow_locked(&mut st, sq_ring, cq_ring, cq_head, mem.as_ref())?;

            let used = st.cq_tail.wrapping_sub(cq_head);
            if used < self.cq_entries && st.overflow.is_empty() {
                self.write_cqe_slot(cq_ring, st.cq_tail, &cqe, mem.as_ref())?;
                st.cq_tail = st.cq_tail.wrapping_add(1);
                mem.atomic_store_u32(
                    cq_ring + u64::from(CQ_RING_TAIL_OFF),
                    st.cq_tail,
                    Ordering::Release,
                )?;
            } else {
                if st.overflow.len() < MAX_CQ_OVERFLOW {
                    st.overflow.push_back(cqe);
                }
                st.overflow_count = st.overflow_count.saturating_add(1);
                let _ = mem.write_u32(cq_ring + u64::from(CQ_RING_OVERFLOW_OFF), st.overflow_count);
                let _ = mem.atomic_fetch_or_u32(
                    sq_ring + u64::from(SQ_RING_FLAGS_OFF),
                    IORING_SQ_CQ_OVERFLOW,
                    Ordering::Release,
                );
            }
            self.cqes_completed.fetch_add(1, Ordering::Relaxed);
            self.cq_notify.notify_all();
        }

        if !from_reactor {
            let reactor = self.reactor.lock().unwrap().clone();
            if let Some(r) = reactor {
                r.on_cqe_completed();
            }
        }
        Ok(())
    }

    fn write_cqe_slot(
        &self,
        cq_ring: u64,
        tail: u32,
        cqe: &IoUringCqe,
        mem: &dyn RingMemory,
    ) -> Result<(), i32> {
        let slot = tail & self.cq_mask;
        let addr =
            cq_ring + u64::from(CQ_RING_CQES_OFF) + u64::from(slot) * (self.cqe_size as u64);
        if self.cqe_size == IoUringCqe::SIZE_32 {
            mem.write_bytes(addr, &cqe.encode_32())
        } else {
            mem.write_bytes(addr, &cqe.encode_16())
        }
    }

    fn drain_overflow_locked(
        &self,
        st: &mut CqState,
        sq_ring: u64,
        cq_ring: u64,
        cq_head: u32,
        mem: &dyn RingMemory,
    ) -> Result<(), i32> {
        let mut pushed = false;
        while st.cq_tail.wrapping_sub(cq_head) < self.cq_entries {
            let Some(next) = st.overflow.pop_front() else {
                break;
            };
            self.write_cqe_slot(cq_ring, st.cq_tail, &next, mem)?;
            st.cq_tail = st.cq_tail.wrapping_add(1);
            pushed = true;
        }
        if pushed {
            mem.atomic_store_u32(
                cq_ring + u64::from(CQ_RING_TAIL_OFF),
                st.cq_tail,
                Ordering::Release,
            )?;
        }
        if st.overflow.is_empty() {
            let _ = mem.atomic_fetch_and_u32(
                sq_ring + u64::from(SQ_RING_FLAGS_OFF),
                !IORING_SQ_CQ_OVERFLOW,
                Ordering::Release,
            );
        }
        Ok(())
    }

    fn flush_cq_overflow(&self) {
        let ready = {
            let m = self.mappings.read().unwrap();
            m.all_ready()
        };
        let Some((sq_ring, cq_ring, _, mem)) = ready else {
            return;
        };
        let mut st = self.cq_state.lock().unwrap();
        if st.overflow.is_empty() {
            return;
        }
        if let Ok(cq_head) =
            mem.atomic_load_u32(cq_ring + u64::from(CQ_RING_HEAD_OFF), Ordering::Acquire)
        {
            let _ = self.drain_overflow_locked(&mut st, sq_ring, cq_ring, cq_head, mem.as_ref());
        }
    }

    fn wait_cqes(&self, min_complete: u32) -> Result<(), i32> {
        let (sq_ring, cq_ring, _, mem) = {
            let m = self.mappings.read().unwrap();
            m.all_ready().ok_or(EINVAL)?
        };
        let target = min_complete.min(self.cq_entries);
        let mut st = self.cq_state.lock().unwrap();
        loop {
            let cq_head =
                mem.atomic_load_u32(cq_ring + u64::from(CQ_RING_HEAD_OFF), Ordering::Acquire)?;
            if !st.overflow.is_empty() {
                let _ =
                    self.drain_overflow_locked(&mut st, sq_ring, cq_ring, cq_head, mem.as_ref());
            }
            let avail = st.cq_tail.wrapping_sub(cq_head);
            if avail >= target {
                return Ok(());
            }
            if self.shutting_down.load(Ordering::Acquire) {
                return Err(ECANCELED);
            }
            st = self.cq_notify.wait(st).unwrap();
        }
    }
}

fn partition_units(batch: Vec<IoUringSqe>) -> Vec<ExecutionUnit> {
    let mut units = Vec::new();
    let mut current_chain: Option<Vec<IoUringSqe>> = None;

    for sqe in batch {
        let links_next = (sqe.flags & (IOSQE_IO_LINK | IOSQE_IO_HARDLINK)) != 0;
        if let Some(mut chain) = current_chain.take() {
            chain.push(sqe);
            if links_next {
                current_chain = Some(chain);
            } else {
                units.push(ExecutionUnit::Chain(chain));
            }
        } else if links_next {
            current_chain = Some(vec![sqe]);
        } else {
            units.push(ExecutionUnit::Single(sqe));
        }
    }

    if let Some(chain) = current_chain {
        units.push(ExecutionUnit::Chain(chain));
    }
    units
}
