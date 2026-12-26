//! Dual FUSE transport layer:
//! - Classic `/dev/fuse` request/reply channel + daemon-initiated notifications.
//! - `FUSE_OVER_IO_URING` (7.45-7.48) per-core ring queues (`REGISTER`, `COMMIT_AND_FETCH`,
//!   `ADD_QUEUE`) with `FUSE_URING_ZERO_COPY` registered buffer pools (`FuseBufPool`).

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::{Duration, Instant};

use crate::abi::{
    FuseInHeader, FuseIoUringCmd, FuseNotifyCode, FuseNotifyDeleteOut, FuseNotifyInvalEntryOut,
    FuseNotifyInvalInodeOut, FuseNotifyPollWakeupOut, FuseNotifyPruneOut, FuseNotifyRetrieveOut,
    FuseNotifyStoreOut, FuseOpcode, FuseOutHeader, FuseUringCmdReq, FuseUringEntInOut,
    FuseUringReqHeader, FUSE_URING_ENT_FLAG_BUFPOOL_SLOT, FUSE_URING_ENT_FLAG_ZERO_COPY,
    FUSE_URING_OP_IN_OUT_SZ,
};
use crate::{errno, FuseError, FuseResult};

const MAX_FUSE_MSG_LEN: usize = 64 * 1024 * 1024;
const MAX_URING_QUEUES: usize = 256;

/// Snapshot of round-trip and transport counters for diagnostics and benchmarking.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RoundTripSnapshot {
    /// Total FUSE requests submitted to the daemon (classic + io_uring).
    pub total_daemon_requests: u64,
    /// Requests dispatched over classic `/dev/fuse`.
    pub classic_requests: u64,
    /// Requests dispatched over `FUSE_OVER_IO_URING`.
    pub uring_requests: u64,
    /// Number of `FUSE_IO_URING_CMD_REGISTER` calls executed by the daemon.
    pub uring_register_calls: u64,
    /// Number of single-step `FUSE_IO_URING_CMD_COMMIT_AND_FETCH` calls executed.
    pub uring_commit_and_fetch_calls: u64,
    /// Number of `FUSE_IO_URING_CMD_ADD_QUEUE` calls executed.
    pub uring_add_queue_calls: u64,
    /// Number of io_uring requests/replies transferred via zero-copy `FuseBufPool` slots.
    pub uring_zero_copy_ops: u64,
    /// Daemon-initiated notifications processed.
    pub notifications_received: u64,
    /// Zero-roundtrip passthrough I/O operations served directly from backing files.
    pub passthrough_ops: u64,
    /// Zero-roundtrip VFS cache hits (dentry, attr, symlink, writeback read).
    pub cache_hits: u64,
    /// Zero-roundtrip opens/opendirs skipped via `FUSE_NO_OPEN_SUPPORT` / `FUSE_PER_INODE_NO_OPEN`.
    pub no_open_skips: u64,
    /// Single-roundtrip `FUSE_OPEN_ATOMIC` calls (7.48).
    pub open_atomic_calls: u64,
    /// Buffered writes coalesced in `FUSE_WRITEBACK_CACHE` without immediate round-trips.
    pub writeback_buffered_writes: u64,
}

/// Thread-safe atomic metrics collector shared by transport, cache, and VFS.
#[derive(Debug, Default)]
pub struct RoundTripMetrics {
    pub total_daemon_requests: AtomicU64,
    pub classic_requests: AtomicU64,
    pub uring_requests: AtomicU64,
    pub uring_register_calls: AtomicU64,
    pub uring_commit_and_fetch_calls: AtomicU64,
    pub uring_add_queue_calls: AtomicU64,
    pub uring_zero_copy_ops: AtomicU64,
    pub notifications_received: AtomicU64,
    pub passthrough_ops: AtomicU64,
    pub cache_hits: AtomicU64,
    pub no_open_skips: AtomicU64,
    pub open_atomic_calls: AtomicU64,
    pub writeback_buffered_writes: AtomicU64,
}

impl RoundTripMetrics {
    pub fn snapshot(&self) -> RoundTripSnapshot {
        RoundTripSnapshot {
            total_daemon_requests: self.total_daemon_requests.load(Ordering::Relaxed),
            classic_requests: self.classic_requests.load(Ordering::Relaxed),
            uring_requests: self.uring_requests.load(Ordering::Relaxed),
            uring_register_calls: self.uring_register_calls.load(Ordering::Relaxed),
            uring_commit_and_fetch_calls: self.uring_commit_and_fetch_calls.load(Ordering::Relaxed),
            uring_add_queue_calls: self.uring_add_queue_calls.load(Ordering::Relaxed),
            uring_zero_copy_ops: self.uring_zero_copy_ops.load(Ordering::Relaxed),
            notifications_received: self.notifications_received.load(Ordering::Relaxed),
            passthrough_ops: self.passthrough_ops.load(Ordering::Relaxed),
            cache_hits: self.cache_hits.load(Ordering::Relaxed),
            no_open_skips: self.no_open_skips.load(Ordering::Relaxed),
            open_atomic_calls: self.open_atomic_calls.load(Ordering::Relaxed),
            writeback_buffered_writes: self.writeback_buffered_writes.load(Ordering::Relaxed),
        }
    }

    pub fn reset(&self) {
        self.total_daemon_requests.store(0, Ordering::Relaxed);
        self.classic_requests.store(0, Ordering::Relaxed);
        self.uring_requests.store(0, Ordering::Relaxed);
        self.uring_register_calls.store(0, Ordering::Relaxed);
        self.uring_commit_and_fetch_calls
            .store(0, Ordering::Relaxed);
        self.uring_add_queue_calls.store(0, Ordering::Relaxed);
        self.uring_zero_copy_ops.store(0, Ordering::Relaxed);
        self.notifications_received.store(0, Ordering::Relaxed);
        self.passthrough_ops.store(0, Ordering::Relaxed);
        self.cache_hits.store(0, Ordering::Relaxed);
        self.no_open_skips.store(0, Ordering::Relaxed);
        self.open_atomic_calls.store(0, Ordering::Relaxed);
        self.writeback_buffered_writes.store(0, Ordering::Relaxed);
    }
}

/// Decoded daemon-initiated FUSE notification (`unique == 0`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FuseNotification {
    PollWakeup {
        kh: u64,
    },
    InvalInode {
        ino: u64,
        off: i64,
        len: i64,
    },
    InvalEntry {
        parent: u64,
        name: String,
        expire_only: bool,
    },
    Delete {
        parent: u64,
        child: u64,
        name: String,
    },
    Store {
        nodeid: u64,
        offset: u64,
        data: Vec<u8>,
    },
    Retrieve {
        notify_unique: u64,
        nodeid: u64,
        offset: u64,
        size: u32,
    },
    Resend,
    IncEpoch,
    Prune {
        nodeids: Vec<u64>,
    },
}

type NotifyCallback = Arc<dyn Fn(FuseNotification) + Send + Sync>;

/// Registered zero-copy buffer pool for `FUSE_HAS_IO_URING_BUFPOOL` / `FUSE_URING_ZERO_COPY`
/// (ABI 7.46-7.48).
///
/// Pre-allocates fixed-capacity reusable slots so requests and replies can be exchanged in-place
/// without allocating per-op heap buffers.
pub struct FuseBufPool {
    slot_capacity: usize,
    slots: Vec<Mutex<BufPoolSlot>>,
    free_list: Mutex<VecDeque<u32>>,
}

struct BufPoolSlot {
    data: Vec<u8>,
    len: usize,
    in_use: bool,
}

impl FuseBufPool {
    /// Create a new buffer pool with `num_slots` pre-allocated slots of `slot_capacity` bytes.
    pub fn new(num_slots: usize, slot_capacity: usize) -> Self {
        let mut slots = Vec::with_capacity(num_slots);
        let mut free_list = VecDeque::with_capacity(num_slots);
        for i in 0..num_slots {
            slots.push(Mutex::new(BufPoolSlot {
                data: vec![0u8; slot_capacity],
                len: 0,
                in_use: false,
            }));
            free_list.push_back(i as u32);
        }
        Self {
            slot_capacity,
            slots,
            free_list: Mutex::new(free_list),
        }
    }

    pub fn num_slots(&self) -> usize {
        self.slots.len()
    }

    pub fn slot_capacity(&self) -> usize {
        self.slot_capacity
    }

    pub fn available_slots(&self) -> usize {
        self.free_list.lock().unwrap().len()
    }

    /// Acquire a free slot ID, or `None` if all slots are busy.
    pub fn acquire(&self) -> Option<u32> {
        let id = self.free_list.lock().unwrap().pop_front()?;
        let mut slot = self.slots[id as usize].lock().unwrap();
        slot.in_use = true;
        slot.len = 0;
        Some(id)
    }

    /// Write payload bytes into a registered slot at `offset`.
    pub fn write_slot(&self, slot_id: u32, offset: usize, src: &[u8]) -> FuseResult<()> {
        let slot_lock = self
            .slots
            .get(slot_id as usize)
            .ok_or(FuseError::Errno(errno::EINVAL))?;
        let mut slot = slot_lock.lock().unwrap();
        let end = offset
            .checked_add(src.len())
            .ok_or(FuseError::Errno(errno::EINVAL))?;
        if end > slot.data.len() {
            return Err(FuseError::Errno(errno::ENOSPC));
        }
        slot.data[offset..end].copy_from_slice(src);
        slot.len = end;
        Ok(())
    }

    /// Borrow a registered slot in-place for zero-copy daemon processing.
    pub fn with_slot<R>(&self, slot_id: u32, f: impl FnOnce(&mut [u8], &mut usize) -> R) -> FuseResult<R> {
        let slot_lock = self
            .slots
            .get(slot_id as usize)
            .ok_or(FuseError::Errno(errno::EINVAL))?;
        let mut slot = slot_lock.lock().unwrap();
        let BufPoolSlot { data, len, .. } = &mut *slot;
        Ok(f(data, len))
    }

    /// Read `len` bytes starting at `offset` from a registered slot.
    pub fn read_slot(&self, slot_id: u32, offset: usize, len: usize) -> FuseResult<Vec<u8>> {
        let slot_lock = self
            .slots
            .get(slot_id as usize)
            .ok_or(FuseError::Errno(errno::EINVAL))?;
        let slot = slot_lock.lock().unwrap();
        let end = offset
            .checked_add(len)
            .ok_or(FuseError::Errno(errno::EINVAL))?;
        if end > slot.data.len() {
            return Err(FuseError::Errno(errno::EINVAL));
        }
        Ok(slot.data[offset..end].to_vec())
    }

    /// Return a slot to the free pool.
    pub fn release(&self, slot_id: u32) {
        if let Some(slot_lock) = self.slots.get(slot_id as usize) {
            let mut slot = slot_lock.lock().unwrap();
            if slot.in_use {
                slot.in_use = false;
                slot.len = 0;
                drop(slot);
                self.free_list.lock().unwrap().push_back(slot_id);
            }
        }
    }
}

/// Internal pending request queued for either `/dev/fuse` or `FUSE_OVER_IO_URING`.
#[derive(Debug, Clone)]
struct QueuedRequest {
    header: FuseInHeader,
    payload: Vec<u8>,
}

/// Condvar-backed reply slot waited on by a VFS client thread.
struct ReplySlot {
    result: Mutex<Option<FuseResult<Vec<u8>>>>,
    ready: Condvar,
}

impl ReplySlot {
    fn new() -> Self {
        Self {
            result: Mutex::new(None),
            ready: Condvar::new(),
        }
    }

    fn complete(&self, res: FuseResult<Vec<u8>>) {
        let mut guard = self.result.lock().unwrap();
        if guard.is_none() {
            *guard = Some(res);
            self.ready.notify_all();
        }
    }

    fn wait(&self, timeout: Option<Duration>) -> FuseResult<Vec<u8>> {
        let mut guard = self.result.lock().unwrap();
        match timeout {
            None => {
                while guard.is_none() {
                    guard = self.ready.wait(guard).unwrap();
                }
                guard.take().unwrap()
            }
            Some(dur) => {
                let deadline = Instant::now() + dur;
                while guard.is_none() {
                    let now = Instant::now();
                    if now >= deadline {
                        return Err(FuseError::TimedOut);
                    }
                    let (g, wait_res) = self.ready.wait_timeout(guard, deadline - now).unwrap();
                    guard = g;
                    if wait_res.timed_out() && guard.is_none() {
                        return Err(FuseError::TimedOut);
                    }
                }
                guard.take().unwrap()
            }
        }
    }
}

/// Completion event returned by `FuseTransport::uring_cmd` / `FuseUringQueue`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FuseUringCqe {
    /// Queue index that handled this command.
    pub qid: u16,
    /// Newly assigned `commit_id` for the fetched request (`0` for `ADD_QUEUE` or commit-only).
    pub commit_id: u64,
    /// `unique` ID of the fetched FUSE request (`0` if none fetched).
    pub unique: u64,
    /// Opcode of the fetched FUSE request (`0` if none fetched).
    pub opcode: u32,
    /// Whether this request used a zero-copy `FuseBufPool` slot.
    pub zero_copy_slot: Option<u32>,
}

/// Per-core `FUSE_OVER_IO_URING` ring queue (`qid`).
pub struct FuseUringQueue {
    qid: u16,
    next_commit_id: AtomicU64,
    pending: Mutex<VecDeque<QueuedRequest>>,
    available: Condvar,
    /// Maps active `commit_id -> (fuse_unique, optional_bufpool_slot)`.
    active_commits: Mutex<HashMap<u64, (u64, Option<u32>)>>,
    registered_entries: AtomicUsize,
}

impl FuseUringQueue {
    fn new(qid: u16) -> Self {
        Self {
            qid,
            next_commit_id: AtomicU64::new(1),
            pending: Mutex::new(VecDeque::new()),
            available: Condvar::new(),
            active_commits: Mutex::new(HashMap::new()),
            registered_entries: AtomicUsize::new(0),
        }
    }

    pub fn qid(&self) -> u16 {
        self.qid
    }

    pub fn registered_entries(&self) -> usize {
        self.registered_entries.load(Ordering::Acquire)
    }

    pub fn pending_len(&self) -> usize {
        self.pending.lock().unwrap().len()
    }

    fn enqueue(&self, req: QueuedRequest) {
        let mut q = self.pending.lock().unwrap();
        q.push_back(req);
        self.available.notify_one();
    }

    fn wake_all(&self) {
        let _guard = self.pending.lock().unwrap();
        self.available.notify_all();
    }
}

/// Unified dual transport supporting both classic `/dev/fuse` and `FUSE_OVER_IO_URING`
/// (with `FUSE_URING_ZERO_COPY` buffer pools and daemon-initiated notifications).
pub struct FuseTransport {
    next_unique: AtomicU64,
    aborted: AtomicBool,
    abort_error_mode: AtomicBool,
    zero_copy_enabled: AtomicBool,
    request_timeout: Mutex<Option<Duration>>,
    metrics: Arc<RoundTripMetrics>,
    in_flight: Mutex<HashMap<u64, Arc<ReplySlot>>>,
    classic_pending: Mutex<VecDeque<QueuedRequest>>,
    classic_available: Condvar,
    uring_queues: RwLock<Vec<Arc<FuseUringQueue>>>,
    uring_rr: AtomicUsize,
    buf_pool: RwLock<Option<Arc<FuseBufPool>>>,
    notify_handler: RwLock<Option<NotifyCallback>>,
    notifications: Mutex<VecDeque<FuseNotification>>,
}

impl Default for FuseTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl FuseTransport {
    /// Create a new FUSE transport (starts in classic `/dev/fuse` mode until the daemon
    /// registers io_uring queues via `uring_cmd`).
    pub fn new() -> Self {
        Self {
            next_unique: AtomicU64::new(1),
            aborted: AtomicBool::new(false),
            abort_error_mode: AtomicBool::new(true),
            zero_copy_enabled: AtomicBool::new(false),
            request_timeout: Mutex::new(None),
            metrics: Arc::new(RoundTripMetrics::default()),
            in_flight: Mutex::new(HashMap::new()),
            classic_pending: Mutex::new(VecDeque::new()),
            classic_available: Condvar::new(),
            uring_queues: RwLock::new(Vec::new()),
            uring_rr: AtomicUsize::new(0),
            buf_pool: RwLock::new(None),
            notify_handler: RwLock::new(None),
            notifications: Mutex::new(VecDeque::new()),
        }
    }

    /// Access shared round-trip metrics.
    pub fn metrics(&self) -> &Arc<RoundTripMetrics> {
        &self.metrics
    }

    /// Snapshot current round-trip metrics.
    pub fn metrics_snapshot(&self) -> RoundTripSnapshot {
        self.metrics.snapshot()
    }

    /// Configure whether abort returns `ECONNABORTED` (for `FUSE_ABORT_ERROR`) to `/dev/fuse` readers.
    pub fn set_abort_error_mode(&self, enabled: bool) {
        self.abort_error_mode.store(enabled, Ordering::Release);
    }

    /// Configure request timeout (e.g. from negotiated `FUSE_REQUEST_TIMEOUT`).
    pub fn set_request_timeout(&self, timeout: Option<Duration>) {
        *self.request_timeout.lock().unwrap() = timeout;
    }

    /// Register a `FuseBufPool` and enable `FUSE_URING_ZERO_COPY` payload transfers.
    pub fn register_buf_pool(&self, pool: Arc<FuseBufPool>) {
        *self.buf_pool.write().unwrap() = Some(pool);
        self.zero_copy_enabled.store(true, Ordering::Release);
    }

    /// Access the registered `FuseBufPool`, if any.
    pub fn buf_pool(&self) -> Option<Arc<FuseBufPool>> {
        self.buf_pool.read().unwrap().clone()
    }

    /// Install a callback invoked immediately on every daemon-initiated notification.
    pub fn set_notify_handler(&self, handler: NotifyCallback) {
        *self.notify_handler.write().unwrap() = Some(handler);
    }

    /// Drain recorded daemon notifications (useful for inspection and tests).
    pub fn drain_notifications(&self) -> Vec<FuseNotification> {
        self.notifications.lock().unwrap().drain(..).collect()
    }

    /// Returns `true` if the connection has been aborted or destroyed.
    pub fn is_aborted(&self) -> bool {
        self.aborted.load(Ordering::Acquire)
    }

    /// Returns `true` if at least one `FUSE_OVER_IO_URING` queue is active.
    pub fn has_uring_queues(&self) -> bool {
        !self.uring_queues.read().unwrap().is_empty()
    }

    /// Return the number of active `FUSE_OVER_IO_URING` per-core queues.
    pub fn uring_queue_count(&self) -> usize {
        self.uring_queues.read().unwrap().len()
    }

    /// Abort the FUSE connection (daemon crash or forced unmount).
    ///
    /// Immediately wakes every in-flight VFS caller with [`FuseError::Aborted`] (`ENOTCONN`)
    /// and every blocked `/dev/fuse` reader or io_uring worker so nothing ever deadlocks.
    pub fn abort(&self) {
        self.aborted.store(true, Ordering::Release);

        // Wake all in-flight VFS request waiters.
        let waiters: Vec<Arc<ReplySlot>> = {
            let mut map = self.in_flight.lock().unwrap();
            map.drain().map(|(_, slot)| slot).collect()
        };
        for slot in waiters {
            slot.complete(Err(FuseError::Aborted));
        }

        // Wake classic `/dev/fuse` readers.
        {
            let _guard = self.classic_pending.lock().unwrap();
            self.classic_available.notify_all();
        }

        // Wake all `FUSE_OVER_IO_URING` queues and release any held buffer pool slots.
        let queues = self.uring_queues.read().unwrap().clone();
        let pool = self.buf_pool();
        for q in queues {
            if let Some(ref p) = pool {
                let mut commits = q.active_commits.lock().unwrap();
                for (_, (_, slot_opt)) in commits.drain() {
                    if let Some(slot_id) = slot_opt {
                        p.release(slot_id);
                    }
                }
            }
            q.wake_all();
        }
    }

    /// Submit a FUSE request and wait for the daemon's reply payload.
    ///
    /// Automatically dispatches to a per-core `FUSE_OVER_IO_URING` queue if registered
    /// (except `FUSE_INIT` and `FUSE_INTERRUPT`, which always traverse the classic control
    /// channel for bootstrap/cancellation safety), else uses classic `/dev/fuse`.
    pub fn submit(
        &self,
        opcode: FuseOpcode,
        nodeid: u64,
        uid: u32,
        gid: u32,
        pid: u32,
        payload: Vec<u8>,
    ) -> FuseResult<Vec<u8>> {
        self.submit_with_core_hint(opcode, nodeid, uid, gid, pid, payload, None)
    }

    /// Submit a FUSE request with an optional CPU core hint for per-core io_uring queue affinity.
    #[allow(clippy::too_many_arguments)]
    pub fn submit_with_core_hint(
        &self,
        opcode: FuseOpcode,
        nodeid: u64,
        uid: u32,
        gid: u32,
        pid: u32,
        payload: Vec<u8>,
        core_hint: Option<usize>,
    ) -> FuseResult<Vec<u8>> {
        if self.is_aborted() {
            return Err(FuseError::Aborted);
        }

        let unique = self.next_unique.fetch_add(1, Ordering::Relaxed);
        let total_len = (FuseInHeader::SIZE + payload.len()) as u32;
        let header = FuseInHeader {
            len: total_len,
            opcode: opcode.as_u32(),
            unique,
            nodeid,
            uid,
            gid,
            pid,
            total_extlen: 0,
            padding: 0,
        };

        let slot = Arc::new(ReplySlot::new());
        {
            let mut map = self.in_flight.lock().unwrap();
            if self.is_aborted() {
                return Err(FuseError::Aborted);
            }
            map.insert(unique, Arc::clone(&slot));
        }

        self.metrics
            .total_daemon_requests
            .fetch_add(1, Ordering::Relaxed);

        let req = QueuedRequest { header, payload };
        let use_uring = !matches!(opcode, FuseOpcode::Init | FuseOpcode::Interrupt);
        let dispatched_uring = if use_uring {
            let queues = self.uring_queues.read().unwrap();
            if !queues.is_empty() {
                let idx = match core_hint {
                    Some(c) => c % queues.len(),
                    None => self.uring_rr.fetch_add(1, Ordering::Relaxed) % queues.len(),
                };
                self.metrics.uring_requests.fetch_add(1, Ordering::Relaxed);
                queues[idx].enqueue(req.clone());
                true
            } else {
                false
            }
        } else {
            false
        };

        if !dispatched_uring {
            self.metrics
                .classic_requests
                .fetch_add(1, Ordering::Relaxed);
            let mut q = self.classic_pending.lock().unwrap();
            q.push_back(req);
            self.classic_available.notify_one();
        }

        let timeout = *self.request_timeout.lock().unwrap();
        let res = slot.wait(timeout);
        if matches!(res, Err(FuseError::TimedOut)) {
            self.in_flight.lock().unwrap().remove(&unique);
        }
        res
    }

    /// Submit a fire-and-forget FUSE request (`FUSE_FORGET`, `FUSE_BATCH_FORGET`, `FUSE_INTERRUPT`)
    /// that does not expect a reply.
    pub fn submit_noreply(
        &self,
        opcode: FuseOpcode,
        nodeid: u64,
        uid: u32,
        gid: u32,
        pid: u32,
        payload: Vec<u8>,
    ) -> FuseResult<()> {
        if self.is_aborted() {
            return Err(FuseError::Aborted);
        }
        let unique = self.next_unique.fetch_add(1, Ordering::Relaxed);
        let total_len = (FuseInHeader::SIZE + payload.len()) as u32;
        let header = FuseInHeader {
            len: total_len,
            opcode: opcode.as_u32(),
            unique,
            nodeid,
            uid,
            gid,
            pid,
            total_extlen: 0,
            padding: 0,
        };
        self.metrics
            .total_daemon_requests
            .fetch_add(1, Ordering::Relaxed);
        let req = QueuedRequest { header, payload };

        if !matches!(opcode, FuseOpcode::Interrupt) {
            let queues = self.uring_queues.read().unwrap();
            if !queues.is_empty() {
                let idx = self.uring_rr.fetch_add(1, Ordering::Relaxed) % queues.len();
                self.metrics.uring_requests.fetch_add(1, Ordering::Relaxed);
                queues[idx].enqueue(req);
                return Ok(());
            }
        }

        self.metrics
            .classic_requests
            .fetch_add(1, Ordering::Relaxed);
        let mut q = self.classic_pending.lock().unwrap();
        q.push_back(req);
        self.classic_available.notify_one();
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Classic `/dev/fuse` daemon interface
    // -----------------------------------------------------------------------

    /// Classic `/dev/fuse` `read()` semantics: blocks until a serialized `FuseInHeader + payload`
    /// is available, copies it into `buf`, and returns bytes written.
    pub fn dev_read(&self, buf: &mut [u8]) -> FuseResult<usize> {
        let req = self.pop_classic_request()?;
        let total = FuseInHeader::SIZE + req.payload.len();
        if buf.len() < total {
            // Re-queue at the front so the VFS caller is never hung when the
            // daemon supplies a buffer that is too small and retries.
            let mut q = self.classic_pending.lock().unwrap();
            q.push_front(req);
            self.classic_available.notify_one();
            return Err(FuseError::Errno(errno::EINVAL));
        }
        let hdr_bytes = req.header.to_bytes();
        buf[..FuseInHeader::SIZE].copy_from_slice(&hdr_bytes);
        buf[FuseInHeader::SIZE..total].copy_from_slice(&req.payload);
        Ok(total)
    }

    /// Convenience classic `/dev/fuse` reader returning an owned `Vec<u8>`.
    pub fn dev_read_vec(&self) -> FuseResult<Vec<u8>> {
        let req = self.pop_classic_request()?;
        let mut out = Vec::with_capacity(FuseInHeader::SIZE + req.payload.len());
        req.header.encode_into(&mut out);
        out.extend_from_slice(&req.payload);
        Ok(out)
    }

    fn pop_classic_request(&self) -> FuseResult<QueuedRequest> {
        let mut q = self.classic_pending.lock().unwrap();
        loop {
            if let Some(req) = q.pop_front() {
                return Ok(req);
            }
            if self.is_aborted() {
                return if self.abort_error_mode.load(Ordering::Acquire) {
                    Err(FuseError::Errno(errno::ECONNABORTED))
                } else {
                    Err(FuseError::Aborted)
                };
            }
            q = self.classic_available.wait(q).unwrap();
        }
    }

    /// Classic `/dev/fuse` `write()` semantics: parses `FuseOutHeader + payload`.
    /// - If `unique == 0`: decodes and dispatches a daemon-initiated notification.
    /// - Otherwise: wakes the waiting VFS request matching `unique`.
    pub fn dev_write(&self, data: &[u8]) -> FuseResult<usize> {
        if data.len() < FuseOutHeader::SIZE {
            return Err(FuseError::InvalidWire("dev_write shorter than FuseOutHeader"));
        }
        let out_hdr = FuseOutHeader::decode(&data[..FuseOutHeader::SIZE])?;
        let msg_len = out_hdr.len as usize;
        if msg_len < FuseOutHeader::SIZE || msg_len > data.len() || msg_len > MAX_FUSE_MSG_LEN {
            return Err(FuseError::InvalidWire("invalid FuseOutHeader.len"));
        }
        let body = &data[FuseOutHeader::SIZE..msg_len];

        if out_hdr.unique == 0 {
            self.handle_notification(out_hdr.error, body)?;
            return Ok(msg_len);
        }

        self.deliver_reply(out_hdr.unique, out_hdr.error, body.to_vec())?;
        Ok(msg_len)
    }

    fn deliver_reply(&self, unique: u64, error: i32, body: Vec<u8>) -> FuseResult<()> {
        let slot = self.in_flight.lock().unwrap().remove(&unique);
        let Some(slot) = slot else {
            // Request may have been timed out or no-reply; Linux returns ENOENT on unknown unique.
            return Err(FuseError::Errno(errno::ENOENT));
        };
        if error == 0 {
            slot.complete(Ok(body));
        } else {
            slot.complete(Err(FuseError::from_wire_error(error)));
        }
        Ok(())
    }

    fn handle_notification(&self, code_raw: i32, body: &[u8]) -> FuseResult<()> {
        let code = FuseNotifyCode::from_i32(code_raw)
            .ok_or(FuseError::Errno(errno::EINVAL))?;
        let notif = match code {
            FuseNotifyCode::Poll => {
                let p = FuseNotifyPollWakeupOut::decode(body)?;
                FuseNotification::PollWakeup { kh: p.kh }
            }
            FuseNotifyCode::InvalInode => {
                let inv = FuseNotifyInvalInodeOut::decode(body)?;
                FuseNotification::InvalInode {
                    ino: inv.ino,
                    off: inv.off,
                    len: inv.len,
                }
            }
            FuseNotifyCode::InvalEntry => {
                let inv = FuseNotifyInvalEntryOut::decode(body)?;
                let nlen = inv.namelen as usize;
                let end = FuseNotifyInvalEntryOut::SIZE
                    .checked_add(nlen)
                    .ok_or(FuseError::InvalidWire("notify_inval_entry namelen overflow"))?;
                if body.len() < end {
                    return Err(FuseError::InvalidWire("truncated notify_inval_entry name"));
                }
                let name = String::from_utf8_lossy(&body[FuseNotifyInvalEntryOut::SIZE..end])
                    .into_owned();
                FuseNotification::InvalEntry {
                    parent: inv.parent,
                    name,
                    expire_only: (inv.flags & crate::abi::FUSE_EXPIRE_ONLY) != 0,
                }
            }
            FuseNotifyCode::Delete => {
                let del = FuseNotifyDeleteOut::decode(body)?;
                let nlen = del.namelen as usize;
                let end = FuseNotifyDeleteOut::SIZE
                    .checked_add(nlen)
                    .ok_or(FuseError::InvalidWire("notify_delete namelen overflow"))?;
                if body.len() < end {
                    return Err(FuseError::InvalidWire("truncated notify_delete name"));
                }
                let name =
                    String::from_utf8_lossy(&body[FuseNotifyDeleteOut::SIZE..end]).into_owned();
                FuseNotification::Delete {
                    parent: del.parent,
                    child: del.child,
                    name,
                }
            }
            FuseNotifyCode::Store => {
                let st = FuseNotifyStoreOut::decode(body)?;
                let sz = st.size as usize;
                let end = FuseNotifyStoreOut::SIZE
                    .checked_add(sz)
                    .ok_or(FuseError::InvalidWire("notify_store size overflow"))?;
                if body.len() < end {
                    return Err(FuseError::InvalidWire("truncated notify_store data"));
                }
                let data = body[FuseNotifyStoreOut::SIZE..end].to_vec();
                FuseNotification::Store {
                    nodeid: st.nodeid,
                    offset: st.offset,
                    data,
                }
            }
            FuseNotifyCode::Retrieve => {
                let ret = FuseNotifyRetrieveOut::decode(body)?;
                FuseNotification::Retrieve {
                    notify_unique: ret.notify_unique,
                    nodeid: ret.nodeid,
                    offset: ret.offset,
                    size: ret.size,
                }
            }
            FuseNotifyCode::Resend => FuseNotification::Resend,
            FuseNotifyCode::IncEpoch => FuseNotification::IncEpoch,
            FuseNotifyCode::Prune => {
                let pr = FuseNotifyPruneOut::decode(body)?;
                let count = pr.count as usize;
                let needed = count
                    .checked_mul(8)
                    .and_then(|n| n.checked_add(FuseNotifyPruneOut::SIZE))
                    .ok_or(FuseError::InvalidWire("notify_prune count overflow"))?;
                if needed > body.len() {
                    return Err(FuseError::InvalidWire("truncated notify_prune nodeids"));
                }
                let mut nodeids = Vec::with_capacity(count);
                let mut pos = FuseNotifyPruneOut::SIZE;
                for _ in 0..count {
                    let id = u64::from_le_bytes([
                        body[pos],
                        body[pos + 1],
                        body[pos + 2],
                        body[pos + 3],
                        body[pos + 4],
                        body[pos + 5],
                        body[pos + 6],
                        body[pos + 7],
                    ]);
                    nodeids.push(id);
                    pos += 8;
                }
                FuseNotification::Prune { nodeids }
            }
        };

        self.metrics
            .notifications_received
            .fetch_add(1, Ordering::Relaxed);
        self.notifications.lock().unwrap().push_back(notif.clone());
        if let Some(cb) = self.notify_handler.read().unwrap().clone() {
            cb(notif);
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // FUSE_OVER_IO_URING (7.45-7.48) daemon interface
    // -----------------------------------------------------------------------

    /// Execute a `FUSE_OVER_IO_URING` SQE command (`ADD_QUEUE`, `REGISTER`, or `COMMIT_AND_FETCH`).
    ///
    /// - `FUSE_IO_URING_CMD_ADD_QUEUE` (7.46+): creates a new per-core queue and returns its `qid`.
    /// - `FUSE_IO_URING_CMD_REGISTER`: registers a ring entry on `req.qid` (creating queue `0`
    ///   automatically if `req.qid == 0` and no queues exist yet) and fetches the first pending
    ///   FUSE request into `header` + `payload` (or a zero-copy `FuseBufPool` slot).
    /// - `FUSE_IO_URING_CMD_COMMIT_AND_FETCH`: in ONE single step, commits the reply in `header`
    ///   (matched by `req.commit_id`) waking the VFS client, AND fetches the next pending FUSE
    ///   request into `header`!
    pub fn uring_cmd(
        &self,
        cmd: FuseIoUringCmd,
        req: FuseUringCmdReq,
        header: &mut FuseUringReqHeader,
        payload: Option<&mut Vec<u8>>,
    ) -> FuseResult<FuseUringCqe> {
        match cmd {
            FuseIoUringCmd::Invalid => Err(FuseError::Errno(errno::EINVAL)),
            FuseIoUringCmd::AddQueue => {
                self.metrics
                    .uring_add_queue_calls
                    .fetch_add(1, Ordering::Relaxed);
                let mut queues = self.uring_queues.write().unwrap();
                if queues.len() >= MAX_URING_QUEUES {
                    return Err(FuseError::Errno(errno::ENOSPC));
                }
                let qid = queues.len() as u16;
                queues.push(Arc::new(FuseUringQueue::new(qid)));
                Ok(FuseUringCqe {
                    qid,
                    commit_id: 0,
                    unique: 0,
                    opcode: 0,
                    zero_copy_slot: None,
                })
            }
            FuseIoUringCmd::Register => {
                self.metrics
                    .uring_register_calls
                    .fetch_add(1, Ordering::Relaxed);
                let queue = self.ensure_or_get_uring_queue(req.qid)?;
                queue.registered_entries.fetch_add(1, Ordering::AcqRel);
                self.uring_fetch_next(&queue, header, payload)
            }
            FuseIoUringCmd::CommitAndFetch => {
                self.metrics
                    .uring_commit_and_fetch_calls
                    .fetch_add(1, Ordering::Relaxed);
                let queue = self.get_uring_queue(req.qid)?;

                // Step 1: Commit previous reply (waking waiting VFS caller immediately).
                self.uring_commit_entry(
                    &queue,
                    req.commit_id,
                    header,
                    payload.as_deref().map(Vec::as_slice),
                )?;

                // Step 2: Fetch next pending request in the exact same call (zero extra round-trip!).
                self.uring_fetch_next(&queue, header, payload)
            }
        }
    }

    /// Commit a final io_uring reply without blocking to fetch another request (useful during
    /// clean daemon shutdown after replying to `FUSE_DESTROY`).
    pub fn uring_commit_only(
        &self,
        qid: u16,
        commit_id: u64,
        header: &FuseUringReqHeader,
        payload: Option<&[u8]>,
    ) -> FuseResult<()> {
        let queue = self.get_uring_queue(qid)?;
        self.uring_commit_entry(&queue, commit_id, header, payload)
    }

    fn ensure_or_get_uring_queue(&self, qid: u16) -> FuseResult<Arc<FuseUringQueue>> {
        if (qid as usize) >= MAX_URING_QUEUES {
            return Err(FuseError::Errno(errno::EINVAL));
        }
        {
            let queues = self.uring_queues.read().unwrap();
            if let Some(q) = queues.get(qid as usize) {
                return Ok(Arc::clone(q));
            }
        }
        let mut queues = self.uring_queues.write().unwrap();
        while queues.len() <= qid as usize {
            let next_id = queues.len() as u16;
            queues.push(Arc::new(FuseUringQueue::new(next_id)));
        }
        Ok(Arc::clone(&queues[qid as usize]))
    }

    fn get_uring_queue(&self, qid: u16) -> FuseResult<Arc<FuseUringQueue>> {
        self.uring_queues
            .read()
            .unwrap()
            .get(qid as usize)
            .cloned()
            .ok_or(FuseError::Errno(errno::ENOENT))
    }

    fn uring_commit_entry(
        &self,
        queue: &FuseUringQueue,
        commit_id: u64,
        header: &FuseUringReqHeader,
        payload: Option<&[u8]>,
    ) -> FuseResult<()> {
        let Some((unique, req_slot)) = queue.active_commits.lock().unwrap().remove(&commit_id) else {
            return Err(FuseError::Errno(errno::ENOENT));
        };

        // Helper ensuring any corrupted/malformed ring reply ALWAYS releases the
        // held bufpool slot and wakes the waiting VFS thread with `-EIO` instead
        // of leaking slots or deadlocking waiters.
        let fail_and_cleanup = |err: FuseError| -> FuseResult<()> {
            if let Some(prev_slot) = req_slot {
                if let Some(pool) = self.buf_pool() {
                    pool.release(prev_slot);
                }
            }
            let _ = self.deliver_reply(unique, -errno::EIO, Vec::new());
            Err(err)
        };

        let out_hdr = match header.out_header() {
            Ok(h) => h,
            Err(e) => return fail_and_cleanup(e),
        };
        let ent = header.ring_ent_in_out;

        let reply_body = if (ent.flags & FUSE_URING_ENT_FLAG_BUFPOOL_SLOT) != 0 {
            let Some(pool) = self.buf_pool() else {
                return fail_and_cleanup(FuseError::Errno(errno::EINVAL));
            };
            let (slot_id, offset) = ent.unpack_bufpool_slot();
            let bytes = match pool.read_slot(slot_id, offset as usize, ent.payload_sz as usize) {
                Ok(b) => b,
                Err(e) => {
                    pool.release(slot_id);
                    return fail_and_cleanup(e);
                }
            };
            pool.release(slot_id);
            if let Some(prev_slot) = req_slot {
                if prev_slot != slot_id {
                    pool.release(prev_slot);
                }
            }
            self.metrics
                .uring_zero_copy_ops
                .fetch_add(1, Ordering::Relaxed);
            bytes
        } else {
            if let Some(prev_slot) = req_slot {
                if let Some(pool) = self.buf_pool() {
                    pool.release(prev_slot);
                }
            }
            let payload_sz = ent.payload_sz as usize;
            let body_res = if let Some(p) = payload {
                if payload_sz > 0 {
                    if payload_sz > p.len() {
                        Err(FuseError::InvalidWire("uring reply payload_sz > buffer"))
                    } else {
                        Ok(p[..payload_sz].to_vec())
                    }
                } else {
                    Self::extract_inline_reply(out_hdr, header)
                }
            } else {
                Self::extract_inline_reply(out_hdr, header)
            };
            match body_res {
                Ok(b) => b,
                Err(e) => {
                    let _ = self.deliver_reply(unique, -errno::EIO, Vec::new());
                    return Err(e);
                }
            }
        };

        // Ignore ENOENT if the request was a fire-and-forget op (e.g. FORGET).
        match self.deliver_reply(unique, out_hdr.error, reply_body) {
            Ok(()) | Err(FuseError::Errno(errno::ENOENT)) => Ok(()),
            Err(e) => Err(e),
        }
    }

    fn extract_inline_reply(
        out_hdr: FuseOutHeader,
        header: &FuseUringReqHeader,
    ) -> FuseResult<Vec<u8>> {
        let total = out_hdr.len as usize;
        if total < FuseOutHeader::SIZE {
            return Err(FuseError::InvalidWire("inline uring reply len < FuseOutHeader::SIZE"));
        }
        if total == FuseOutHeader::SIZE {
            return Ok(Vec::new());
        }
        let body_len = total - FuseOutHeader::SIZE;
        if body_len > FUSE_URING_OP_IN_OUT_SZ {
            return Err(FuseError::InvalidWire("inline uring reply exceeds 128B op_in"));
        }
        Ok(header.op_in[..body_len].to_vec())
    }

    fn uring_fetch_next(
        &self,
        queue: &FuseUringQueue,
        header: &mut FuseUringReqHeader,
        payload_out: Option<&mut Vec<u8>>,
    ) -> FuseResult<FuseUringCqe> {
        let req = {
            let mut q = queue.pending.lock().unwrap();
            loop {
                if let Some(r) = q.pop_front() {
                    break r;
                }
                if self.is_aborted() {
                    return Err(FuseError::Aborted);
                }
                q = queue.available.wait(q).unwrap();
            }
        };

        let commit_id = queue.next_commit_id.fetch_add(1, Ordering::Relaxed);
        header.set_in_header(&req.header);
        header.set_op_in(&req.payload);

        let mut flags = 0u64;
        let mut reserved = 0u64;
        let mut zero_copy_slot = None;

        if self.zero_copy_enabled.load(Ordering::Acquire) {
            if let Some(pool) = self.buf_pool() {
                if req.payload.len() <= pool.slot_capacity() {
                    if let Some(slot_id) = pool.acquire() {
                        if pool.write_slot(slot_id, 0, &req.payload).is_ok() {
                            flags |= FUSE_URING_ENT_FLAG_ZERO_COPY | FUSE_URING_ENT_FLAG_BUFPOOL_SLOT;
                            reserved = FuseUringEntInOut::pack_bufpool_slot(slot_id, 0);
                            zero_copy_slot = Some(slot_id);
                            self.metrics
                                .uring_zero_copy_ops
                                .fetch_add(1, Ordering::Relaxed);
                        } else {
                            pool.release(slot_id);
                        }
                    }
                }
            }
        }

        if zero_copy_slot.is_none() {
            if let Some(p_out) = payload_out {
                p_out.clear();
                p_out.extend_from_slice(&req.payload);
            }
        }

        header.ring_ent_in_out = FuseUringEntInOut {
            flags,
            commit_id,
            payload_sz: req.payload.len() as u32,
            padding: 0,
            reserved,
        };

        queue
            .active_commits
            .lock()
            .unwrap()
            .insert(commit_id, (req.header.unique, zero_copy_slot));

        Ok(FuseUringCqe {
            qid: queue.qid,
            commit_id,
            unique: req.header.unique,
            opcode: req.header.opcode,
            zero_copy_slot,
        })
    }
}
