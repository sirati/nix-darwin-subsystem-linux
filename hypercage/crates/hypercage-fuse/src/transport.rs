//! Dual FUSE transport layer:
//! - Classic `/dev/fuse` request/reply channel + daemon-initiated notifications.
//! - `FUSE_OVER_IO_URING` (7.45-7.48) per-core ring queues (`REGISTER`, `COMMIT_AND_FETCH`,
//!   `ADD_QUEUE`) with `FUSE_URING_ZERO_COPY` registered buffer pools (`FuseBufPool`).

use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::{Duration, Instant};

use crate::abi::{
    FuseEntryOut, FuseInHeader, FuseIoUringCmd, FuseNotifyCode, FuseNotifyDeleteOut,
    FuseNotifyInvalEntryOut, FuseNotifyInvalInodeOut, FuseNotifyPollWakeupOut,
    FuseNotifyPruneOut, FuseNotifyRetrieveOut, FuseNotifyStoreOut, FuseOpcode, FuseOpenOut,
    FuseOutHeader, FuseUringCmdReq, FuseUringEntInOut, FuseUringReqHeader, FOPEN_PASSTHROUGH,
    FUSE_URING_ENT_FLAG_BUFPOOL_SLOT, FUSE_URING_ENT_FLAG_ZERO_COPY, FUSE_URING_OP_IN_OUT_SZ,
};
use crate::passthrough::BackingLookup;
use crate::{errno, FuseError, FuseResult};

const MAX_FUSE_MSG_LEN: usize = 64 * 1024 * 1024;
const MAX_URING_QUEUES: usize = 256;

/// Maximum unread notifications retained in `FuseTransport::notifications`.
pub const MAX_PENDING_NOTIFICATIONS: usize = 4096;

/// Maximum cumulative approximate payload bytes retained in `FuseTransport::notifications`.
pub const MAX_PENDING_NOTIFICATION_BYTES: usize = 4 * 1024 * 1024;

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

impl FuseNotification {
    fn approx_bytes(&self) -> usize {
        let base = std::mem::size_of::<Self>();
        let extra = match self {
            Self::InvalEntry { name, .. } | Self::Delete { name, .. } => name.len(),
            Self::Store { data, .. } => data.len(),
            Self::Prune { nodeids } => nodeids.len().saturating_mul(std::mem::size_of::<u64>()),
            Self::PollWakeup { .. }
            | Self::InvalInode { .. }
            | Self::Retrieve { .. }
            | Self::Resend
            | Self::IncEpoch => 0,
        };
        base.saturating_add(extra)
    }
}

#[derive(Default)]
struct NotificationQueue {
    entries: VecDeque<(FuseNotification, usize)>,
    total_bytes: usize,
}

impl NotificationQueue {
    fn push(&mut self, notif: FuseNotification) {
        let sz = notif.approx_bytes();
        if sz > MAX_PENDING_NOTIFICATION_BYTES {
            // Single notification exceeds the entire history budget: keep history bounded
            // while still allowing the live `notify_handler` callback to process it.
            return;
        }
        while self.entries.len() >= MAX_PENDING_NOTIFICATIONS
            || self.total_bytes.saturating_add(sz) > MAX_PENDING_NOTIFICATION_BYTES
        {
            if let Some((_, evicted_sz)) = self.entries.pop_front() {
                self.total_bytes = self.total_bytes.saturating_sub(evicted_sz);
            } else {
                self.total_bytes = 0;
                break;
            }
        }
        self.total_bytes = self.total_bytes.saturating_add(sz);
        self.entries.push_back((notif, sz));
    }

    fn drain(&mut self) -> Vec<FuseNotification> {
        self.total_bytes = 0;
        self.entries.drain(..).map(|(n, _)| n).collect()
    }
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

/// Completed FUSE reply payload plus an optional ephemeral host passthrough
/// backing [`std::fs::File`] attached by the FUSE daemon on `OPEN` / `CREATE`
/// / `OPEN_ATOMIC` replies.
#[derive(Debug)]
pub struct ReplyData {
    pub bytes: Vec<u8>,
    pub backing_file: Option<File>,
}

/// Internal pending request queued for either `/dev/fuse` or `FUSE_OVER_IO_URING`.
#[derive(Debug, Clone)]
struct QueuedRequest {
    header: FuseInHeader,
    payload: Vec<u8>,
}

/// Condvar-backed reply slot waited on by a VFS client thread.
struct ReplySlot {
    result: Mutex<Option<FuseResult<ReplyData>>>,
    ready: Condvar,
}

impl ReplySlot {
    fn new() -> Self {
        Self {
            result: Mutex::new(None),
            ready: Condvar::new(),
        }
    }

    fn complete(&self, res: FuseResult<ReplyData>) {
        let mut guard = self.result.lock().unwrap();
        if guard.is_none() {
            *guard = Some(res);
            self.ready.notify_all();
        }
    }

    fn wait(&self, timeout: Option<Duration>) -> FuseResult<ReplyData> {
        let mut guard = self.result.lock().unwrap();
        match timeout {
            None => {
                while guard.is_none() {
                    guard = self.ready.wait(guard).unwrap();
                }
                guard.take().unwrap()
            }
            Some(dur) => {
                let Some(deadline) = Instant::now().checked_add(dur) else {
                    while guard.is_none() {
                        guard = self.ready.wait(guard).unwrap();
                    }
                    return guard.take().unwrap();
                };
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
    notifications: Mutex<NotificationQueue>,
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
            notifications: Mutex::new(NotificationQueue::default()),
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
        self.notifications
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain()
    }

    /// Number of unread notifications currently buffered in the bounded history queue.
    pub fn pending_notification_count(&self) -> usize {
        self.notifications
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entries
            .len()
    }

    /// Approximate cumulative bytes currently held in the bounded notification queue.
    pub fn pending_notification_bytes(&self) -> usize {
        self.notifications
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .total_bytes
    }

    /// Select a `FUSE_OVER_IO_URING` queue that has at least one registered ring entry,
    /// skipping sparse/unregistered queues so VFS callers never hang waiting on an idle `qid`.
    fn select_registered_uring_queue(
        &self,
        queues: &[Arc<FuseUringQueue>],
        core_hint: Option<usize>,
    ) -> Option<Arc<FuseUringQueue>> {
        if queues.is_empty() {
            return None;
        }
        if let Some(c) = core_hint {
            let idx = c % queues.len();
            if queues[idx].registered_entries() > 0 {
                return Some(Arc::clone(&queues[idx]));
            }
        }
        let reg_count = queues
            .iter()
            .filter(|q| q.registered_entries() > 0)
            .count();
        if reg_count == 0 {
            return None;
        }
        let target = self.uring_rr.fetch_add(1, Ordering::Relaxed) % reg_count;
        queues
            .iter()
            .filter(|q| q.registered_entries() > 0)
            .nth(target)
            .cloned()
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

    /// Submit a FUSE request and wait for the daemon's reply payload plus an optional
    /// ephemeral host passthrough backing [`File`].
    pub fn submit_with_backing(
        &self,
        opcode: FuseOpcode,
        nodeid: u64,
        uid: u32,
        gid: u32,
        pid: u32,
        payload: Vec<u8>,
    ) -> FuseResult<ReplyData> {
        self.submit_with_core_hint_and_backing(opcode, nodeid, uid, gid, pid, payload, None)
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
        let reply =
            self.submit_with_core_hint_and_backing(opcode, nodeid, uid, gid, pid, payload, core_hint)?;
        Ok(reply.bytes)
    }

    /// Submit a FUSE request with an optional CPU core hint, preserving any ephemeral
    /// backing [`File`] attached to the daemon's reply.
    #[allow(clippy::too_many_arguments)]
    pub fn submit_with_core_hint_and_backing(
        &self,
        opcode: FuseOpcode,
        nodeid: u64,
        uid: u32,
        gid: u32,
        pid: u32,
        payload: Vec<u8>,
        core_hint: Option<usize>,
    ) -> FuseResult<ReplyData> {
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
            if let Some(queue) = self.select_registered_uring_queue(&queues, core_hint) {
                self.metrics.uring_requests.fetch_add(1, Ordering::Relaxed);
                queue.enqueue(req.clone());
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
            if let Some(queue) = self.select_registered_uring_queue(&queues, None) {
                self.metrics.uring_requests.fetch_add(1, Ordering::Relaxed);
                queue.enqueue(req);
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
        self.dev_write_with_backing(data, None)
    }

    /// Classic `/dev/fuse` `write()` with an optional ephemeral host passthrough
    /// backing [`File`] attached to an `OPEN` / `CREATE` / `OPEN_ATOMIC` reply.
    ///
    /// On any notification, error, or unknown `unique`, `backing_file` is dropped
    /// immediately and never retained.
    pub fn dev_write_with_backing(
        &self,
        data: &[u8],
        backing_file: Option<File>,
    ) -> FuseResult<usize> {
        if data.len() < FuseOutHeader::SIZE {
            drop(backing_file);
            return Err(FuseError::InvalidWire("dev_write shorter than FuseOutHeader"));
        }
        let out_hdr = match FuseOutHeader::decode(&data[..FuseOutHeader::SIZE]) {
            Ok(h) => h,
            Err(e) => {
                drop(backing_file);
                return Err(e);
            }
        };
        let msg_len = out_hdr.len as usize;
        if msg_len < FuseOutHeader::SIZE || msg_len > data.len() || msg_len > MAX_FUSE_MSG_LEN {
            drop(backing_file);
            return Err(FuseError::InvalidWire("invalid FuseOutHeader.len"));
        }
        let body = &data[FuseOutHeader::SIZE..msg_len];

        if out_hdr.unique == 0 {
            drop(backing_file);
            self.handle_notification(out_hdr.error, body)?;
            return Ok(msg_len);
        }

        self.deliver_reply(out_hdr.unique, out_hdr.error, body.to_vec(), backing_file)?;
        Ok(msg_len)
    }

    fn deliver_reply(
        &self,
        unique: u64,
        error: i32,
        body: Vec<u8>,
        backing_file: Option<File>,
    ) -> FuseResult<()> {
        let slot = self.in_flight.lock().unwrap().remove(&unique);
        let Some(slot) = slot else {
            // Request may have been timed out or no-reply; Linux returns ENOENT on unknown unique.
            drop(backing_file);
            return Err(FuseError::Errno(errno::ENOENT));
        };
        if error == 0 {
            slot.complete(Ok(ReplyData {
                bytes: body,
                backing_file,
            }));
        } else {
            drop(backing_file);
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
        self.notifications
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(notif.clone());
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
        self.uring_cmd_with_backing(cmd, req, header, payload, None)
    }

    /// Execute a `FUSE_OVER_IO_URING` SQE command with an optional ephemeral host
    /// passthrough backing [`File`] attached to the committed reply in `COMMIT_AND_FETCH`.
    ///
    /// `backing_file` is always consumed during Step 1 (commit) or dropped immediately
    /// on error / non-commit commands, and is NEVER retained across the blocking fetch step.
    pub fn uring_cmd_with_backing(
        &self,
        cmd: FuseIoUringCmd,
        req: FuseUringCmdReq,
        header: &mut FuseUringReqHeader,
        payload: Option<&mut Vec<u8>>,
        backing_file: Option<File>,
    ) -> FuseResult<FuseUringCqe> {
        match cmd {
            FuseIoUringCmd::Invalid => {
                drop(backing_file);
                Err(FuseError::Errno(errno::EINVAL))
            }
            FuseIoUringCmd::AddQueue => {
                drop(backing_file);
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
                drop(backing_file);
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
                let queue = match self.get_uring_queue(req.qid) {
                    Ok(q) => q,
                    Err(e) => {
                        drop(backing_file);
                        return Err(e);
                    }
                };

                // Step 1: Commit previous reply (consuming `backing_file` immediately and
                // waking the waiting VFS caller before blocking on Step 2!).
                self.uring_commit_entry(
                    &queue,
                    req.commit_id,
                    header,
                    payload.as_deref().map(Vec::as_slice),
                    backing_file,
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
        self.uring_commit_only_with_backing(qid, commit_id, header, payload, None)
    }

    /// Commit a final io_uring reply with an optional ephemeral host passthrough backing [`File`].
    pub fn uring_commit_only_with_backing(
        &self,
        qid: u16,
        commit_id: u64,
        header: &FuseUringReqHeader,
        payload: Option<&[u8]>,
        backing_file: Option<File>,
    ) -> FuseResult<()> {
        let queue = match self.get_uring_queue(qid) {
            Ok(q) => q,
            Err(e) => {
                drop(backing_file);
                return Err(e);
            }
        };
        self.uring_commit_entry(&queue, commit_id, header, payload, backing_file)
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
        backing_file: Option<File>,
    ) -> FuseResult<()> {
        let Some((unique, req_slot)) = queue.active_commits.lock().unwrap().remove(&commit_id) else {
            drop(backing_file);
            return Err(FuseError::Errno(errno::ENOENT));
        };

        // Helper ensuring any corrupted/malformed ring reply ALWAYS releases the
        // held bufpool slot and wakes the waiting VFS thread with `-EIO` instead
        // of leaking slots or deadlocking waiters.
        let fail_and_cleanup = |err: FuseError, bf: Option<File>| -> FuseResult<()> {
            drop(bf);
            if let Some(prev_slot) = req_slot {
                if let Some(pool) = self.buf_pool() {
                    pool.release(prev_slot);
                }
            }
            let _ = self.deliver_reply(unique, -errno::EIO, Vec::new(), None);
            Err(err)
        };

        let out_hdr = match header.out_header() {
            Ok(h) => h,
            Err(e) => return fail_and_cleanup(e, backing_file),
        };
        let ent = header.ring_ent_in_out;

        let reply_body = if (ent.flags & FUSE_URING_ENT_FLAG_BUFPOOL_SLOT) != 0 {
            let Some(pool) = self.buf_pool() else {
                return fail_and_cleanup(FuseError::Errno(errno::EINVAL), backing_file);
            };
            let (slot_id, offset) = ent.unpack_bufpool_slot();
            let bytes = match pool.read_slot(slot_id, offset as usize, ent.payload_sz as usize) {
                Ok(b) => b,
                Err(e) => {
                    pool.release(slot_id);
                    return fail_and_cleanup(e, backing_file);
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
                    drop(backing_file);
                    let _ = self.deliver_reply(unique, -errno::EIO, Vec::new(), None);
                    return Err(e);
                }
            }
        };

        // Ignore ENOENT if the request was a fire-and-forget op (e.g. FORGET).
        match self.deliver_reply(unique, out_hdr.error, reply_body, backing_file) {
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

// ---------------------------------------------------------------------------
// Decentralized Multi-Process `DaemonSocket` Transport (Wave D4 / P0-1)
// ---------------------------------------------------------------------------

/// Magic header for `RemoteFuseClient` -> `RemoteFuseServer` request frames.
pub const REMOTE_FUSE_REQ_MAGIC: [u8; 4] = *b"HFRQ";
/// Magic header for `RemoteFuseServer` -> `RemoteFuseClient` response frames.
pub const REMOTE_FUSE_RESP_MAGIC: [u8; 4] = *b"HFRP";
/// Request flag: fire-and-forget request (`FUSE_FORGET`, etc.) expecting no reply.
pub const REMOTE_FUSE_REQ_FLAG_NO_REPLY: u32 = 1 << 0;
/// Response flag: an `SCM_RIGHTS` passthrough backing [`File`] accompanies this reply.
pub const REMOTE_FUSE_RESP_FLAG_HAS_BACKING_FD: u32 = 1 << 0;

const REMOTE_FUSE_ENVELOPE_HDR_LEN: usize = 8;

/// Pure-safe abstraction over an `AF_UNIX` byte-stream connection capable of sending
/// and receiving framed payloads with an optional `SCM_RIGHTS` [`File`] descriptor.
///
/// Implemented in Tier 2/3 (`hypercage-kernel` / `hypercage`) on top of Tier 1
/// `hypercage-sys::{unix_sendmsg_fds, unix_recvmsg_ancillary}` so `hypercage-fuse`
/// stays `#![forbid(unsafe_code)]` with zero dependency on `hypercage-sys`.
pub trait UnixAncillaryTransport: Send + Sync {
    /// Send one framed `payload` with an optional `SCM_RIGHTS` host file descriptor.
    fn send_frame(&self, payload: &[u8], file: Option<&File>) -> FuseResult<()>;

    /// Receive one framed `payload` with an optional `SCM_RIGHTS` host file descriptor.
    /// Must return [`FuseError::Aborted`] on peer disconnect / EOF (`ENOTCONN`).
    fn recv_frame(&self) -> FuseResult<(Vec<u8>, Option<File>)>;

    /// Shut down the underlying transport to wake any blocked readers/writers.
    fn shutdown(&self) {}
}

/// Pure-safe connector that dials a per-mount FUSE daemon `AF_UNIX` socket and returns
/// a verified [`UnixAncillaryTransport`] connection.
pub trait UnixAncillaryConnector: Send + Sync {
    fn connect(&self, socket_path: &Path) -> FuseResult<Arc<dyn UnixAncillaryTransport>>;
}

/// Client-side RPC handle targeting a per-mount FUSE daemon `AF_UNIX` socket directly.
///
/// Holds **zero** central-broker backing FDs: on `FUSE_OPEN` / `FUSE_CREATE` /
/// `FUSE_OPEN_ATOMIC` replies carrying `FOPEN_PASSTHROUGH`, the daemon sends a host
/// backing [`File`] directly to this client via `SCM_RIGHTS`.
pub struct RemoteFuseClient {
    conn: Mutex<Arc<dyn UnixAncillaryTransport>>,
    socket_path: Option<PathBuf>,
    next_unique: AtomicU64,
    aborted: AtomicBool,
    metrics: Arc<RoundTripMetrics>,
}

impl std::fmt::Debug for RemoteFuseClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteFuseClient")
            .field("socket_path", &self.socket_path)
            .field("aborted", &self.aborted.load(Ordering::Acquire))
            .finish()
    }
}

impl RemoteFuseClient {
    /// Wrap an already-connected [`UnixAncillaryTransport`] (e.g. socketpair or accepted stream).
    pub fn new(conn: Arc<dyn UnixAncillaryTransport>) -> Self {
        Self {
            conn: Mutex::new(conn),
            socket_path: None,
            next_unique: AtomicU64::new(1),
            aborted: AtomicBool::new(false),
            metrics: Arc::new(RoundTripMetrics::default()),
        }
    }

    /// Dial `socket_path` via `connector` and construct a `RemoteFuseClient`.
    pub fn connect(
        socket_path: PathBuf,
        connector: &dyn UnixAncillaryConnector,
    ) -> FuseResult<Self> {
        let conn = connector.connect(&socket_path)?;
        Ok(Self {
            conn: Mutex::new(conn),
            socket_path: Some(socket_path),
            next_unique: AtomicU64::new(1),
            aborted: AtomicBool::new(false),
            metrics: Arc::new(RoundTripMetrics::default()),
        })
    }

    /// Construct a `RemoteFuseClient` with an explicit socket path label and pre-connected transport.
    pub fn with_socket_path(socket_path: PathBuf, conn: Arc<dyn UnixAncillaryTransport>) -> Self {
        Self {
            conn: Mutex::new(conn),
            socket_path: Some(socket_path),
            next_unique: AtomicU64::new(1),
            aborted: AtomicBool::new(false),
            metrics: Arc::new(RoundTripMetrics::default()),
        }
    }

    pub fn socket_path(&self) -> Option<&Path> {
        self.socket_path.as_deref()
    }

    pub fn is_aborted(&self) -> bool {
        self.aborted.load(Ordering::Acquire)
    }

    pub fn abort(&self) {
        self.aborted.store(true, Ordering::Release);
        if let Ok(conn) = self.conn.lock() {
            conn.shutdown();
        }
    }

    pub fn metrics(&self) -> &Arc<RoundTripMetrics> {
        &self.metrics
    }

    pub fn metrics_snapshot(&self) -> RoundTripSnapshot {
        self.metrics.snapshot()
    }

    fn map_disconnect_err(&self, err: FuseError) -> FuseError {
        let is_disconnect = match &err {
            FuseError::Aborted => true,
            FuseError::Errno(e) | FuseError::Io { errno: e, .. } => matches!(
                *e,
                errno::ENOTCONN
                    | errno::ECONNABORTED
                    | 32 /* EPIPE */
                    | 53 /* Darwin ECONNABORTED */
                    | 54 /* Darwin ECONNRESET */
                    | 57 /* Darwin ENOTCONN */
                    | 61 /* Darwin ECONNREFUSED */
                    | 104 /* Linux ECONNRESET */
                    | 111 /* Linux ECONNREFUSED */
            ),
            _ => false,
        };
        if is_disconnect {
            self.aborted.store(true, Ordering::Release);
            FuseError::Aborted
        } else {
            err
        }
    }

    fn encode_request(
        &self,
        opcode: FuseOpcode,
        nodeid: u64,
        uid: u32,
        gid: u32,
        pid: u32,
        payload: &[u8],
        flags: u32,
    ) -> (u64, Vec<u8>) {
        let unique = self.next_unique.fetch_add(1, Ordering::Relaxed);
        let hdr = FuseInHeader {
            len: (FuseInHeader::SIZE + payload.len()) as u32,
            opcode: opcode.as_u32(),
            unique,
            nodeid,
            uid,
            gid,
            pid,
            total_extlen: 0,
            padding: 0,
        };
        let mut frame =
            Vec::with_capacity(REMOTE_FUSE_ENVELOPE_HDR_LEN + FuseInHeader::SIZE + payload.len());
        frame.extend_from_slice(&REMOTE_FUSE_REQ_MAGIC);
        frame.extend_from_slice(&flags.to_le_bytes());
        hdr.encode_into(&mut frame);
        frame.extend_from_slice(payload);
        (unique, frame)
    }

    /// Submit a FUSE request directly to the daemon socket and receive its reply plus
    /// any `SCM_RIGHTS` passthrough backing [`File`].
    pub fn submit_with_backing(
        &self,
        opcode: FuseOpcode,
        nodeid: u64,
        uid: u32,
        gid: u32,
        pid: u32,
        payload: Vec<u8>,
    ) -> FuseResult<ReplyData> {
        if self.is_aborted() {
            return Err(FuseError::Aborted);
        }
        let (unique, frame) = self.encode_request(opcode, nodeid, uid, gid, pid, &payload, 0);
        self.metrics
            .total_daemon_requests
            .fetch_add(1, Ordering::Relaxed);
        self.metrics
            .classic_requests
            .fetch_add(1, Ordering::Relaxed);

        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        if self.is_aborted() {
            return Err(FuseError::Aborted);
        }
        if let Err(e) = conn.send_frame(&frame, None) {
            return Err(self.map_disconnect_err(e));
        }
        let (resp, backing_file) = match conn.recv_frame() {
            Ok(pair) => pair,
            Err(e) => return Err(self.map_disconnect_err(e)),
        };
        drop(conn);

        if resp.len() < REMOTE_FUSE_ENVELOPE_HDR_LEN + FuseOutHeader::SIZE {
            drop(backing_file);
            return Err(FuseError::InvalidWire("truncated remote FUSE reply"));
        }
        if resp[0..4] != REMOTE_FUSE_RESP_MAGIC {
            drop(backing_file);
            return Err(FuseError::InvalidWire("bad remote FUSE reply magic"));
        }
        let resp_flags = u32::from_le_bytes([resp[4], resp[5], resp[6], resp[7]]);
        let out_hdr =
            FuseOutHeader::decode(&resp[REMOTE_FUSE_ENVELOPE_HDR_LEN..REMOTE_FUSE_ENVELOPE_HDR_LEN + FuseOutHeader::SIZE])?;
        if out_hdr.unique != unique {
            drop(backing_file);
            return Err(FuseError::InvalidWire("remote FUSE reply unique mismatch"));
        }
        if out_hdr.error != 0 {
            drop(backing_file);
            return Err(FuseError::from_wire_error(out_hdr.error));
        }
        let body_start = REMOTE_FUSE_ENVELOPE_HDR_LEN + FuseOutHeader::SIZE;
        let expected_body = (out_hdr.len as usize).saturating_sub(FuseOutHeader::SIZE);
        if body_start + expected_body > resp.len() {
            drop(backing_file);
            return Err(FuseError::InvalidWire("remote FUSE reply len out of range"));
        }
        let bytes = resp[body_start..body_start + expected_body].to_vec();
        let attached_file = if (resp_flags & REMOTE_FUSE_RESP_FLAG_HAS_BACKING_FD) != 0 {
            backing_file
        } else {
            drop(backing_file);
            None
        };
        Ok(ReplyData {
            bytes,
            backing_file: attached_file,
        })
    }

    /// Submit a FUSE request directly to the daemon socket without expecting a backing FD.
    pub fn submit(
        &self,
        opcode: FuseOpcode,
        nodeid: u64,
        uid: u32,
        gid: u32,
        pid: u32,
        payload: Vec<u8>,
    ) -> FuseResult<Vec<u8>> {
        let reply = self.submit_with_backing(opcode, nodeid, uid, gid, pid, payload)?;
        Ok(reply.bytes)
    }

    /// Submit a fire-and-forget FUSE request (e.g. `FUSE_FORGET`).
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
        let (_unique, frame) = self.encode_request(
            opcode,
            nodeid,
            uid,
            gid,
            pid,
            &payload,
            REMOTE_FUSE_REQ_FLAG_NO_REPLY,
        );
        self.metrics
            .total_daemon_requests
            .fetch_add(1, Ordering::Relaxed);
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        if self.is_aborted() {
            return Err(FuseError::Aborted);
        }
        conn.send_frame(&frame, None)
            .map_err(|e| self.map_disconnect_err(e))
    }
}

/// Daemon-side RPC server serving FUSE operations and direct daemon-to-client
/// `SCM_RIGHTS` passthrough [`File`] handoff over per-mount `AF_UNIX` connections.
///
/// Runs inside the FUSE daemon's VMM process so backing files remain strictly local
/// to the daemon process (zero backing FDs stored in any central broker).
pub struct RemoteFuseServer {
    transport: Arc<FuseTransport>,
    backing_lookup: Arc<dyn BackingLookup>,
    cached_init_reply: RwLock<Option<Vec<u8>>>,
    shutdown: AtomicBool,
}

impl RemoteFuseServer {
    /// Create a daemon-side server backed by the daemon's local [`FuseTransport`] and
    /// local [`BackingLookup`] (`PassthroughTable`).
    pub fn new(transport: Arc<FuseTransport>, backing_lookup: Arc<dyn BackingLookup>) -> Self {
        Self {
            transport,
            backing_lookup,
            cached_init_reply: RwLock::new(None),
            shutdown: AtomicBool::new(false),
        }
    }

    /// Pre-seed the negotiated `FuseInitOut` wire reply when the daemon's in-process
    /// `FuseVfs::init()` has already completed, preventing duplicate `FUSE_INIT` packets.
    pub fn seed_init_reply(&self, init_out_bytes: Vec<u8>) {
        *self
            .cached_init_reply
            .write()
            .unwrap_or_else(|e| e.into_inner()) = Some(init_out_bytes);
    }

    pub fn transport(&self) -> &Arc<FuseTransport> {
        &self.transport
    }

    pub fn shutdown(&self) {
        self.shutdown.store(true, Ordering::Release);
    }

    pub fn is_shutdown(&self) -> bool {
        self.shutdown.load(Ordering::Acquire) || self.transport.is_aborted()
    }

    fn encode_response(
        unique: u64,
        error: i32,
        body: &[u8],
        has_backing_fd: bool,
    ) -> Vec<u8> {
        let resp_flags = if has_backing_fd {
            REMOTE_FUSE_RESP_FLAG_HAS_BACKING_FD
        } else {
            0
        };
        let out_hdr = FuseOutHeader {
            len: (FuseOutHeader::SIZE + body.len()) as u32,
            error,
            unique,
        };
        let mut frame =
            Vec::with_capacity(REMOTE_FUSE_ENVELOPE_HDR_LEN + FuseOutHeader::SIZE + body.len());
        frame.extend_from_slice(&REMOTE_FUSE_RESP_MAGIC);
        frame.extend_from_slice(&resp_flags.to_le_bytes());
        out_hdr.encode_into(&mut frame);
        frame.extend_from_slice(body);
        frame
    }

    fn extract_passthrough_open_out(opcode: FuseOpcode, body: &[u8]) -> Option<(usize, FuseOpenOut)> {
        let offset = match opcode {
            FuseOpcode::Open => 0usize,
            FuseOpcode::Create | FuseOpcode::OpenAtomic => FuseEntryOut::SIZE,
            _ => return None,
        };
        if body.len() < offset + FuseOpenOut::SIZE {
            return None;
        }
        let open_out = FuseOpenOut::decode(&body[offset..offset + FuseOpenOut::SIZE]).ok()?;
        Some((offset, open_out))
    }

    /// Handle a single framed request from a remote client, returning
    /// `Some((response_frame, optional_scm_rights_file))` or `None` for no-reply ops.
    pub fn handle_request_frame(&self, frame: &[u8]) -> Option<(Vec<u8>, Option<File>)> {
        if frame.len() < REMOTE_FUSE_ENVELOPE_HDR_LEN + FuseInHeader::SIZE
            || frame[0..4] != REMOTE_FUSE_REQ_MAGIC
        {
            return Some((Self::encode_response(0, -errno::EPROTO, &[], false), None));
        }
        let req_flags = u32::from_le_bytes([frame[4], frame[5], frame[6], frame[7]]);
        let in_hdr = match FuseInHeader::decode(
            &frame[REMOTE_FUSE_ENVELOPE_HDR_LEN..REMOTE_FUSE_ENVELOPE_HDR_LEN + FuseInHeader::SIZE],
        ) {
            Ok(h) => h,
            Err(_) => return Some((Self::encode_response(0, -errno::EPROTO, &[], false), None)),
        };
        let no_reply = (req_flags & REMOTE_FUSE_REQ_FLAG_NO_REPLY) != 0;
        let body_start = REMOTE_FUSE_ENVELOPE_HDR_LEN + FuseInHeader::SIZE;
        let body_len = (in_hdr.len as usize).saturating_sub(FuseInHeader::SIZE);
        if body_start + body_len > frame.len() {
            return if no_reply {
                None
            } else {
                Some((
                    Self::encode_response(in_hdr.unique, -errno::EPROTO, &[], false),
                    None,
                ))
            };
        }
        let payload = frame[body_start..body_start + body_len].to_vec();
        let Some(opcode) = FuseOpcode::from_u32(in_hdr.opcode) else {
            return if no_reply {
                None
            } else {
                Some((
                    Self::encode_response(in_hdr.unique, -errno::ENOSYS, &[], false),
                    None,
                ))
            };
        };

        if self.is_shutdown() {
            return if no_reply {
                None
            } else {
                Some((
                    Self::encode_response(in_hdr.unique, -errno::ENOTCONN, &[], false),
                    None,
                ))
            };
        }

        if no_reply {
            if matches!(opcode, FuseOpcode::Forget | FuseOpcode::BatchForget) {
                let _ = self.transport.submit_noreply(
                    opcode,
                    in_hdr.nodeid,
                    in_hdr.uid,
                    in_hdr.gid,
                    in_hdr.pid,
                    payload,
                );
                return None;
            }
            // Reject `NO_REPLY` on `FUSE_DESTROY`, `FUSE_INIT`, and any other
            // reply-expecting opcode so clients cannot bypass `Init` caching or
            // `Destroy` blocking guards via `submit_noreply`.
            let err = if opcode == FuseOpcode::Destroy {
                -errno::EPERM
            } else {
                -errno::EPROTO
            };
            return Some((Self::encode_response(in_hdr.unique, err, &[], false), None));
        }

        // Serve cached `FUSE_INIT` response to additional clients so the underlying
        // FUSE daemon only ever receives a single `FUSE_INIT` handshake.
        if opcode == FuseOpcode::Init {
            if let Some(cached) = self
                .cached_init_reply
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone()
            {
                return Some((Self::encode_response(in_hdr.unique, 0, &cached, false), None));
            }
            match self.transport.submit(
                opcode,
                in_hdr.nodeid,
                in_hdr.uid,
                in_hdr.gid,
                in_hdr.pid,
                payload,
            ) {
                Ok(init_reply) => {
                    *self
                        .cached_init_reply
                        .write()
                        .unwrap_or_else(|e| e.into_inner()) = Some(init_reply.clone());
                    return Some((
                        Self::encode_response(in_hdr.unique, 0, &init_reply, false),
                        None,
                    ));
                }
                Err(e) => {
                    return Some((
                        Self::encode_response(in_hdr.unique, e.to_wire_error(), &[], false),
                        None,
                    ));
                }
            }
        }

        // Client disconnect/destroy must not tear down the shared daemon mount for other clients.
        if opcode == FuseOpcode::Destroy {
            return Some((Self::encode_response(in_hdr.unique, 0, &[], false), None));
        }

        match self.transport.submit_with_backing(
            opcode,
            in_hdr.nodeid,
            in_hdr.uid,
            in_hdr.gid,
            in_hdr.pid,
            payload,
        ) {
            Ok(mut reply) => {
                let mut attached_file = reply.backing_file.take();
                if let Some((open_off, mut open_out)) =
                    Self::extract_passthrough_open_out(opcode, &reply.bytes)
                {
                    if (open_out.open_flags & FOPEN_PASSTHROUGH) != 0 && open_out.backing_id > 0 {
                        if attached_file.is_none() {
                            if !self.backing_lookup.is_backing_registered(open_out.backing_id) {
                                return Some((
                                    Self::encode_response(
                                        in_hdr.unique,
                                        -errno::ENOENT,
                                        &[],
                                        false,
                                    ),
                                    None,
                                ));
                            }
                            attached_file = self.backing_lookup.dup_backing_file(open_out.backing_id);
                        }
                        if attached_file.is_none() {
                            // Backing entry has no host OS FD (e.g. MemoryBackingFile): clear
                            // `FOPEN_PASSTHROUGH` so the remote client transparently falls back
                            // to standard FUSE_READ/FUSE_WRITE over the daemon socket.
                            open_out.open_flags &= !FOPEN_PASSTHROUGH;
                            open_out.backing_id = 0;
                            let mut patched = Vec::with_capacity(FuseOpenOut::SIZE);
                            open_out.encode_into(&mut patched);
                            reply.bytes[open_off..open_off + FuseOpenOut::SIZE]
                                .copy_from_slice(&patched);
                        }
                    } else {
                        attached_file = None;
                    }
                } else {
                    attached_file = None;
                }
                let has_fd = attached_file.is_some();
                Some((
                    Self::encode_response(in_hdr.unique, 0, &reply.bytes, has_fd),
                    attached_file,
                ))
            }
            Err(e) => Some((
                Self::encode_response(in_hdr.unique, e.to_wire_error(), &[], false),
                None,
            )),
        }
    }

    /// Serve framed RPC requests on a single accepted client connection until EOF or shutdown.
    pub fn serve_connection(&self, conn: Arc<dyn UnixAncillaryTransport>) {
        while !self.is_shutdown() {
            let (req_frame, _in_fd) = match conn.recv_frame() {
                Ok(pair) => pair,
                Err(_) => break,
            };
            if let Some((resp_frame, out_file)) = self.handle_request_frame(&req_frame) {
                if conn.send_frame(&resp_frame, out_file.as_ref()).is_err() {
                    break;
                }
            }
        }
        conn.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    fn build_notify_packet(code: FuseNotifyCode, body: &[u8]) -> Vec<u8> {
        let mut pkt = Vec::with_capacity(FuseOutHeader::SIZE + body.len());
        let hdr = FuseOutHeader {
            len: (FuseOutHeader::SIZE + body.len()) as u32,
            error: code as i32,
            unique: 0,
        };
        hdr.encode_into(&mut pkt);
        pkt.extend_from_slice(body);
        pkt
    }

    #[test]
    fn notifications_queue_is_bounded_by_count_and_bytes() {
        let transport = FuseTransport::new();
        let cb_count = Arc::new(AtomicUsize::new(0));
        let cb_clone = Arc::clone(&cb_count);
        transport.set_notify_handler(Arc::new(move |_| {
            cb_clone.fetch_add(1, Ordering::Relaxed);
        }));

        // Flood more than MAX_PENDING_NOTIFICATIONS small INVAL_ENTRY notifications.
        let mut body = Vec::new();
        let inv = FuseNotifyInvalEntryOut {
            parent: 1,
            namelen: 4,
            flags: 0,
        };
        inv.encode_into(&mut body);
        body.extend_from_slice(b"test");
        let pkt = build_notify_packet(FuseNotifyCode::InvalEntry, &body);
        for _ in 0..(MAX_PENDING_NOTIFICATIONS + 512) {
            transport.dev_write(&pkt).unwrap();
        }
        assert!(transport.pending_notification_count() <= MAX_PENDING_NOTIFICATIONS);
        assert!(transport.pending_notification_bytes() <= MAX_PENDING_NOTIFICATION_BYTES);
        assert_eq!(
            cb_count.load(Ordering::Relaxed),
            MAX_PENDING_NOTIFICATIONS + 512
        );
        let drained = transport.drain_notifications();
        assert_eq!(drained.len(), MAX_PENDING_NOTIFICATIONS);
        assert_eq!(transport.pending_notification_count(), 0);
        assert_eq!(transport.pending_notification_bytes(), 0);

        // Flood large STORE notifications (512 KiB each x 16 = 8 MiB > 4 MiB byte cap).
        let payload = vec![0xABu8; 512 * 1024];
        let mut store_body = Vec::with_capacity(FuseNotifyStoreOut::SIZE + payload.len());
        let st = FuseNotifyStoreOut {
            nodeid: 2,
            offset: 0,
            size: payload.len() as u32,
            padding: 0,
        };
        st.encode_into(&mut store_body);
        store_body.extend_from_slice(&payload);
        let store_pkt = build_notify_packet(FuseNotifyCode::Store, &store_body);
        for _ in 0..16 {
            transport.dev_write(&store_pkt).unwrap();
            assert!(transport.pending_notification_bytes() <= MAX_PENDING_NOTIFICATION_BYTES);
        }
        assert!(transport.pending_notification_count() <= 8);
    }

    #[test]
    fn sparse_uring_qid_registration_dispatches_without_hanging() {
        let transport = Arc::new(FuseTransport::new());
        transport.set_request_timeout(Some(Duration::from_secs(3)));

        // Daemon registers ONLY sparse qid = 3 (queues 0, 1, 2 remain unregistered).
        let t_daemon = Arc::clone(&transport);
        let daemon = thread::spawn(move || {
            let mut hdr = FuseUringReqHeader::default();
            let mut payload = Vec::new();
            let cqe = t_daemon
                .uring_cmd(
                    FuseIoUringCmd::Register,
                    FuseUringCmdReq {
                        flags: 0,
                        commit_id: 0,
                        qid: 3,
                        padding: [0; 6],
                    },
                    &mut hdr,
                    Some(&mut payload),
                )
                .unwrap();
            assert_eq!(cqe.qid, 3);
            let reply_hdr = FuseOutHeader {
                len: FuseOutHeader::SIZE as u32,
                error: 0,
                unique: cqe.unique,
            };
            hdr.set_out_header(&reply_hdr);
            hdr.ring_ent_in_out.payload_sz = 0;
            t_daemon
                .uring_commit_only(3, cqe.commit_id, &hdr, None)
                .unwrap();
        });

        // Wait briefly until qid = 3 has registered_entries > 0.
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(2) {
            let ready = {
                let qs = transport.uring_queues.read().unwrap();
                qs.get(3).is_some_and(|q| q.registered_entries() > 0)
            };
            if ready {
                break;
            }
            thread::sleep(Duration::from_millis(2));
        }

        // Submit with core_hint = Some(0) (which maps to unregistered qid 0):
        // must skip unregistered queues 0..3 and dispatch cleanly to registered qid 3!
        let res = transport
            .submit_with_core_hint(FuseOpcode::Getattr, 1, 0, 0, 1, Vec::new(), Some(0))
            .expect("sparse qid=3 request must complete without timing out");
        assert!(res.is_empty());
        daemon.join().unwrap();
    }

    #[test]
    fn unregistered_uring_queues_fall_back_to_classic_dev_fuse() {
        let transport = Arc::new(FuseTransport::new());
        transport.set_request_timeout(Some(Duration::from_secs(3)));

        // AddQueue creates qid = 0 with registered_entries == 0.
        let mut hdr = FuseUringReqHeader::default();
        let cqe = transport
            .uring_cmd(
                FuseIoUringCmd::AddQueue,
                FuseUringCmdReq {
                    flags: 0,
                    commit_id: 0,
                    qid: 0,
                    padding: [0; 6],
                },
                &mut hdr,
                None,
            )
            .unwrap();
        assert_eq!(cqe.qid, 0);

        let t_daemon = Arc::clone(&transport);
        let daemon = thread::spawn(move || {
            let pkt = t_daemon.dev_read_vec().unwrap();
            let in_hdr = FuseInHeader::decode(&pkt[..FuseInHeader::SIZE]).unwrap();
            let out_hdr = FuseOutHeader {
                len: FuseOutHeader::SIZE as u32,
                error: 0,
                unique: in_hdr.unique,
            };
            let mut reply = Vec::new();
            out_hdr.encode_into(&mut reply);
            t_daemon.dev_write(&reply).unwrap();
        });

        let res = transport
            .submit(FuseOpcode::Getattr, 1, 0, 0, 1, Vec::new())
            .expect("unregistered uring queue must fall back to classic /dev/fuse");
        assert!(res.is_empty());
        daemon.join().unwrap();
    }

    #[test]
    fn dev_write_and_uring_commit_deliver_and_drop_ephemeral_backing_file() {
        use std::io::Read;

        let path = std::env::temp_dir().join(format!(
            "hypercage-fuse-reply-backing-test-{}",
            std::process::id()
        ));
        std::fs::write(&path, b"ephemeral-handoff").unwrap();

        let transport = Arc::new(FuseTransport::new());
        transport.set_request_timeout(Some(Duration::from_secs(3)));

        // 1. Classic dev_write_with_backing delivers ReplyData.backing_file directly.
        let t_daemon = Arc::clone(&transport);
        let p_clone = path.clone();
        let daemon = thread::spawn(move || {
            let pkt = t_daemon.dev_read_vec().unwrap();
            let in_hdr = FuseInHeader::decode(&pkt[..FuseInHeader::SIZE]).unwrap();
            let out_hdr = FuseOutHeader {
                len: (FuseOutHeader::SIZE + 2) as u32,
                error: 0,
                unique: in_hdr.unique,
            };
            let mut reply = Vec::new();
            out_hdr.encode_into(&mut reply);
            reply.extend_from_slice(b"ok");
            let file = File::open(&p_clone).unwrap();
            t_daemon.dev_write_with_backing(&reply, Some(file)).unwrap();
        });

        let reply = transport
            .submit_with_backing(FuseOpcode::Open, 2, 0, 0, 1, Vec::new())
            .unwrap();
        assert_eq!(reply.bytes, b"ok");
        let mut got_file = reply.backing_file.expect("backing_file must be delivered");
        let mut text = String::new();
        got_file.read_to_string(&mut text).unwrap();
        assert_eq!(text, "ephemeral-handoff");
        daemon.join().unwrap();

        // 2. Error / unknown unique drops backing_file cleanly without leaking.
        let stray = File::open(&path).unwrap();
        let mut unknown = Vec::new();
        FuseOutHeader {
            len: FuseOutHeader::SIZE as u32,
            error: 0,
            unique: 999_999,
        }
        .encode_into(&mut unknown);
        assert_eq!(
            transport.dev_write_with_backing(&unknown, Some(stray)),
            Err(FuseError::Errno(errno::ENOENT))
        );

        // 3. FUSE_OVER_IO_URING COMMIT_AND_FETCH consumes backing_file in commit step.
        let t_uring = Arc::clone(&transport);
        let p_uring = path.clone();
        let uring_daemon = thread::spawn(move || {
            let mut hdr = FuseUringReqHeader::default();
            let mut payload = Vec::new();
            let cqe = t_uring
                .uring_cmd(
                    FuseIoUringCmd::Register,
                    FuseUringCmdReq {
                        flags: 0,
                        commit_id: 0,
                        qid: 0,
                        padding: [0; 6],
                    },
                    &mut hdr,
                    Some(&mut payload),
                )
                .unwrap();
            let reply_hdr = FuseOutHeader {
                len: (FuseOutHeader::SIZE + 2) as u32,
                error: 0,
                unique: cqe.unique,
            };
            hdr.set_out_header(&reply_hdr);
            hdr.op_in[..2].copy_from_slice(b"ur");
            hdr.ring_ent_in_out.payload_sz = 0;
            let file = File::open(&p_uring).unwrap();
            t_uring
                .uring_commit_only_with_backing(0, cqe.commit_id, &hdr, None, Some(file))
                .unwrap();
        });

        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(2) {
            let ready = transport
                .uring_queues
                .read()
                .unwrap()
                .first()
                .is_some_and(|q| q.registered_entries() > 0);
            if ready {
                break;
            }
            thread::sleep(Duration::from_millis(2));
        }

        let ureply = transport
            .submit_with_backing(FuseOpcode::Open, 3, 0, 0, 1, Vec::new())
            .unwrap();
        assert_eq!(ureply.bytes, b"ur");
        let mut ufile = ureply.backing_file.expect("uring backing_file must be delivered");
        let mut utext = String::new();
        ufile.read_to_string(&mut utext).unwrap();
        assert_eq!(utext, "ephemeral-handoff");
        uring_daemon.join().unwrap();

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn remote_fuse_server_rejects_noreply_on_destroy_init_and_reply_ops() {
        use crate::abi::FuseForgetIn;
        use crate::PassthroughTable;

        let transport = Arc::new(FuseTransport::new());
        let passthrough = Arc::new(PassthroughTable::new(2));
        let server = RemoteFuseServer::new(Arc::clone(&transport), passthrough);
        server.seed_init_reply(vec![1, 2, 3, 4]);

        let build_frame = |opcode: FuseOpcode, unique: u64, flags: u32, payload: &[u8]| -> Vec<u8> {
            let hdr = FuseInHeader {
                len: (FuseInHeader::SIZE + payload.len()) as u32,
                opcode: opcode.as_u32(),
                unique,
                nodeid: 1,
                uid: 0,
                gid: 0,
                pid: 1,
                total_extlen: 0,
                padding: 0,
            };
            let mut frame = Vec::new();
            frame.extend_from_slice(&REMOTE_FUSE_REQ_MAGIC);
            frame.extend_from_slice(&flags.to_le_bytes());
            hdr.encode_into(&mut frame);
            frame.extend_from_slice(payload);
            frame
        };

        // 1. NO_REPLY on FUSE_DESTROY must be rejected with -EPERM and NEVER forwarded.
        let destroy_frame =
            build_frame(FuseOpcode::Destroy, 10, REMOTE_FUSE_REQ_FLAG_NO_REPLY, &[]);
        let (resp, fd) = server
            .handle_request_frame(&destroy_frame)
            .expect("NO_REPLY on FUSE_DESTROY must return explicit wire error");
        assert!(fd.is_none());
        let out_hdr = FuseOutHeader::decode(
            &resp[REMOTE_FUSE_ENVELOPE_HDR_LEN..REMOTE_FUSE_ENVELOPE_HDR_LEN + FuseOutHeader::SIZE],
        )
        .unwrap();
        assert_eq!(out_hdr.unique, 10);
        assert_eq!(out_hdr.error, -errno::EPERM);

        // 2. NO_REPLY on FUSE_INIT must be rejected with -EPROTO and NEVER forwarded.
        let init_frame = build_frame(FuseOpcode::Init, 11, REMOTE_FUSE_REQ_FLAG_NO_REPLY, &[]);
        let (resp, _) = server
            .handle_request_frame(&init_frame)
            .expect("NO_REPLY on FUSE_INIT must return explicit wire error");
        let out_hdr = FuseOutHeader::decode(
            &resp[REMOTE_FUSE_ENVELOPE_HDR_LEN..REMOTE_FUSE_ENVELOPE_HDR_LEN + FuseOutHeader::SIZE],
        )
        .unwrap();
        assert_eq!(out_hdr.unique, 11);
        assert_eq!(out_hdr.error, -errno::EPROTO);

        // 3. NO_REPLY on any other reply-expecting opcode (e.g. Lookup) must be rejected with -EPROTO.
        let lookup_frame =
            build_frame(FuseOpcode::Lookup, 12, REMOTE_FUSE_REQ_FLAG_NO_REPLY, b"x\0");
        let (resp, _) = server
            .handle_request_frame(&lookup_frame)
            .expect("NO_REPLY on FUSE_LOOKUP must return explicit wire error");
        let out_hdr = FuseOutHeader::decode(
            &resp[REMOTE_FUSE_ENVELOPE_HDR_LEN..REMOTE_FUSE_ENVELOPE_HDR_LEN + FuseOutHeader::SIZE],
        )
        .unwrap();
        assert_eq!(out_hdr.unique, 12);
        assert_eq!(out_hdr.error, -errno::EPROTO);

        // Confirm zero requests reached the underlying daemon transport so far.
        assert_eq!(transport.metrics_snapshot().total_daemon_requests, 0);

        // 4. Legitimate NO_REPLY on FUSE_FORGET and FUSE_BATCH_FORGET succeeds and returns None.
        let forget_frame = build_frame(
            FuseOpcode::Forget,
            13,
            REMOTE_FUSE_REQ_FLAG_NO_REPLY,
            &FuseForgetIn { nlookup: 1 }.to_bytes(),
        );
        assert!(server.handle_request_frame(&forget_frame).is_none());
        let batch_forget_frame = build_frame(
            FuseOpcode::BatchForget,
            14,
            REMOTE_FUSE_REQ_FLAG_NO_REPLY,
            &[0u8; 8],
        );
        assert!(server.handle_request_frame(&batch_forget_frame).is_none());

        let pkt1 = transport.dev_read_vec().unwrap();
        let h1 = FuseInHeader::decode(&pkt1[..FuseInHeader::SIZE]).unwrap();
        assert_eq!(h1.opcode, FuseOpcode::Forget.as_u32());
        let pkt2 = transport.dev_read_vec().unwrap();
        let h2 = FuseInHeader::decode(&pkt2[..FuseInHeader::SIZE]).unwrap();
        assert_eq!(h2.opcode, FuseOpcode::BatchForget.as_u32());
    }
}
