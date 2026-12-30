//! Pure-safe (`#![forbid(unsafe_code)]`) Android Binder client/broker protocol.
//!
//! Implements Linux/Android `binder` ioctls (`BINDER_WRITE_READ`,
//! `BINDER_SET_CONTEXT_MGR`, `BINDER_VERSION`, `BINDER_SET_MAX_THREADS`,
//! `BINDER_THREAD_EXIT`), command/return codes (`BC_TRANSACTION`/`BR_TRANSACTION`,
//! `BC_REPLY`/`BR_REPLY`, `BC_ENTER_LOOPER`/`BC_REGISTER_LOOPER`, handle
//! refcounts), multi-waiter looper queues, and safe `detach_after_fork`.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use hypercage_abi::errno::{
    EBADF, EBUSY, EDEADLK, EINVAL, ENOENT, ENOMEM, ENOTTY, EPIPE, ETIMEDOUT,
};

/// Maximum single transaction payload size (1 MiB, matching Android Binder mmap limit).
pub const MAX_BINDER_PAYLOAD: usize = 1024 * 1024;
/// Maximum object offsets per transaction/reply (`1024`).
pub const MAX_BINDER_OFFSETS: usize = 1024;
/// Maximum concurrent attached clients per Binder domain.
pub const MAX_BINDER_CLIENTS: usize = 4096;
/// Maximum queued return items per Binder client before backpressure (`-ENOMEM`).
pub const MAX_BINDER_QUEUE_ITEMS: usize = 256;
/// Maximum total payload bytes queued for a single Binder client (`4 MiB`).
pub const MAX_BINDER_QUEUE_BYTES: usize = 4 * 1024 * 1024;
/// Maximum pending synchronous reply stack depth per client.
pub const MAX_BINDER_REPLY_STACK: usize = 256;
/// Maximum death notification subscriptions per client.
pub const MAX_BINDER_DEATH_SUBS: usize = 1024;

/// Linux/Android Binder protocol version (`BINDER_CURRENT_PROTOCOL_VERSION` for 64-bit ABI).
pub const BINDER_CURRENT_PROTOCOL_VERSION: i32 = 8;

// Standard Linux/Android `_IOWR('b', ...)` ioctl numbers (64-bit ABI).
pub const BINDER_WRITE_READ: u64 = 0xc030_6201;
pub const BINDER_SET_MAX_THREADS: u64 = 0x4004_6205;
pub const BINDER_SET_CONTEXT_MGR: u64 = 0x4004_6207;
pub const BINDER_THREAD_EXIT: u64 = 0x4004_6208;
pub const BINDER_VERSION: u64 = 0xc004_6209;
pub const BINDER_SET_CONTEXT_MGR_EXT: u64 = 0x4018_620d;

// Binder command protocol (`BC_*`, written by userspace).
pub const BC_TRANSACTION: u32 = 0x4040_6300;
pub const BC_REPLY: u32 = 0x4040_6301;
pub const BC_FREE_BUFFER: u32 = 0x4008_6303;
pub const BC_INCREFS: u32 = 0x4004_6304;
pub const BC_ACQUIRE: u32 = 0x4004_6305;
pub const BC_RELEASE: u32 = 0x4004_6306;
pub const BC_DECREFS: u32 = 0x4004_6307;
pub const BC_REGISTER_LOOPER: u32 = 0x0000_630b;
pub const BC_ENTER_LOOPER: u32 = 0x0000_630c;
pub const BC_EXIT_LOOPER: u32 = 0x0000_630d;
pub const BC_REQUEST_DEATH_NOTIFICATION: u32 = 0x400c_630e;
pub const BC_CLEAR_DEATH_NOTIFICATION: u32 = 0x400c_630f;
pub const BC_DEAD_BINDER_DONE: u32 = 0x4008_6310;

// Binder return protocol (`BR_*`, read by userspace).
pub const BR_TRANSACTION: u32 = 0x8040_7202;
pub const BR_REPLY: u32 = 0x8040_7203;
pub const BR_DEAD_REPLY: u32 = 0x0000_7205;
pub const BR_TRANSACTION_COMPLETE: u32 = 0x0000_7206;
pub const BR_INCREFS: u32 = 0x8010_7207;
pub const BR_ACQUIRE: u32 = 0x8010_7208;
pub const BR_RELEASE: u32 = 0x8010_7209;
pub const BR_DECREFS: u32 = 0x8010_720a;
pub const BR_NOOP: u32 = 0x0000_720c;
pub const BR_SPAWN_LOOPER: u32 = 0x0000_720d;
pub const BR_DEAD_BINDER: u32 = 0x8008_720f;
pub const BR_FAILED_REPLY: u32 = 0x0000_7211;

/// One-way asynchronous transaction flag (`TF_ONE_WAY`).
pub const TF_ONE_WAY: u32 = 0x01;

/// Unique broker-assigned client/process handle ID.
pub type BinderNodeId = u32;

/// `struct binder_version` (4 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BinderVersion {
    pub protocol_version: i32,
}

impl BinderVersion {
    pub const fn current() -> Self {
        Self {
            protocol_version: BINDER_CURRENT_PROTOCOL_VERSION,
        }
    }

    pub fn to_bytes(self) -> [u8; 4] {
        self.protocol_version.to_le_bytes()
    }
}

/// `struct binder_write_read` (48 bytes on 64-bit Linux/Android).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BinderWriteRead {
    pub write_size: u64,
    pub write_consumed: u64,
    pub write_buffer: u64,
    pub read_size: u64,
    pub read_consumed: u64,
    pub read_buffer: u64,
}

impl BinderWriteRead {
    pub const SIZE: usize = 48;

    pub fn from_bytes(b: &[u8]) -> Result<Self, i32> {
        if b.len() < Self::SIZE {
            return Err(EINVAL);
        }
        Ok(Self {
            write_size: u64::from_le_bytes(b[0..8].try_into().unwrap()),
            write_consumed: u64::from_le_bytes(b[8..16].try_into().unwrap()),
            write_buffer: u64::from_le_bytes(b[16..24].try_into().unwrap()),
            read_size: u64::from_le_bytes(b[24..32].try_into().unwrap()),
            read_consumed: u64::from_le_bytes(b[32..40].try_into().unwrap()),
            read_buffer: u64::from_le_bytes(b[40..48].try_into().unwrap()),
        })
    }

    pub fn to_bytes(self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..8].copy_from_slice(&self.write_size.to_le_bytes());
        out[8..16].copy_from_slice(&self.write_consumed.to_le_bytes());
        out[16..24].copy_from_slice(&self.write_buffer.to_le_bytes());
        out[24..32].copy_from_slice(&self.read_size.to_le_bytes());
        out[32..40].copy_from_slice(&self.read_consumed.to_le_bytes());
        out[40..48].copy_from_slice(&self.read_buffer.to_le_bytes());
        out
    }
}

/// Safe owned transaction payload matching `struct binder_transaction_data`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BinderTransactionData {
    pub target_handle: u32,
    pub cookie: u64,
    pub code: u32,
    pub flags: u32,
    pub sender_pid: u32,
    pub sender_euid: u32,
    pub data: Vec<u8>,
    pub offsets: Vec<u64>,
}

/// Strong and weak reference counts for a Binder handle held by a client.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BinderRefCount {
    pub strong: u32,
    pub weak: u32,
}

/// Return item queued into a client's Binder read ring (`BR_*`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BinderReturnItem {
    Noop,
    TransactionComplete,
    Transaction(BinderTransactionData),
    Reply(BinderTransactionData),
    DeadReply,
    FailedReply,
    DeadBinder(u64),
    Increfs { ptr: u64, cookie: u64 },
    Acquire { ptr: u64, cookie: u64 },
    Release { ptr: u64, cookie: u64 },
    Decrefs { ptr: u64, cookie: u64 },
    SpawnLooper,
}

impl BinderReturnItem {
    pub fn code(&self) -> u32 {
        match self {
            Self::Noop => BR_NOOP,
            Self::TransactionComplete => BR_TRANSACTION_COMPLETE,
            Self::Transaction(_) => BR_TRANSACTION,
            Self::Reply(_) => BR_REPLY,
            Self::DeadReply => BR_DEAD_REPLY,
            Self::FailedReply => BR_FAILED_REPLY,
            Self::DeadBinder(_) => BR_DEAD_BINDER,
            Self::Increfs { .. } => BR_INCREFS,
            Self::Acquire { .. } => BR_ACQUIRE,
            Self::Release { .. } => BR_RELEASE,
            Self::Decrefs { .. } => BR_DECREFS,
            Self::SpawnLooper => BR_SPAWN_LOOPER,
        }
    }
}

#[derive(Debug)]
struct ClientSlot {
    pid: u32,
    euid: u32,
    max_threads: u32,
    looper_threads: u32,
    alive: bool,
    refs: BTreeMap<u32, BinderRefCount>,
    /// Pending synchronous reply targets (caller client IDs awaiting `BC_REPLY`).
    reply_stack: Vec<BinderNodeId>,
    /// Death notification subscriptions: `(target_handle, cookie)`.
    death_subs: Vec<(u32, u64)>,
    queue: VecDeque<BinderReturnItem>,
}

#[derive(Debug, Default)]
struct BrokerState {
    next_id: BinderNodeId,
    context_mgr: Option<BinderNodeId>,
    /// Mapping from numeric handle (`0` = context manager, `>= 1` = registered nodes) to client ID.
    handles: BTreeMap<u32, BinderNodeId>,
    clients: BTreeMap<BinderNodeId, ClientSlot>,
}

/// Thread-safe Android Binder domain broker shared by all clients opening a
/// Binder node (`/dev/binder`, `/dev/hwbinder`, `/dev/vndbinder`).
#[derive(Debug)]
pub struct BinderBroker {
    domain: String,
    state: Mutex<BrokerState>,
    cvar: Condvar,
}

impl BinderBroker {
    pub fn new(domain: impl Into<String>) -> Self {
        Self {
            domain: domain.into(),
            state: Mutex::new(BrokerState {
                next_id: 1,
                context_mgr: None,
                handles: BTreeMap::new(),
                clients: BTreeMap::new(),
            }),
            cvar: Condvar::new(),
        }
    }

    pub fn domain(&self) -> &str {
        &self.domain
    }

    /// Return the node ID currently registered as context manager (`handle == 0`).
    pub fn context_manager(&self) -> Option<BinderNodeId> {
        self.state.lock().unwrap().context_mgr
    }

    fn attach_client(&self, pid: u32, euid: u32) -> Result<BinderNodeId, i32> {
        let mut st = self.state.lock().unwrap();
        if st.clients.len() >= MAX_BINDER_CLIENTS {
            return Err(ENOMEM);
        }
        let mut id = st.next_id.max(1);
        while st.clients.contains_key(&id) || st.handles.contains_key(&id) {
            id = id.wrapping_add(1).max(1);
        }
        st.next_id = id.wrapping_add(1).max(1);
        st.handles.insert(id, id);
        st.clients.insert(
            id,
            ClientSlot {
                pid,
                euid,
                max_threads: 15,
                looper_threads: 0,
                alive: true,
                refs: BTreeMap::new(),
                reply_stack: Vec::new(),
                death_subs: Vec::new(),
                queue: VecDeque::new(),
            },
        );
        Ok(id)
    }

    fn detach_client(&self, client_id: BinderNodeId) {
        let mut st = self.state.lock().unwrap();
        if st.context_mgr == Some(client_id) {
            st.context_mgr = None;
            st.handles.remove(&0);
        }
        let dead_handles: Vec<u32> = st
            .handles
            .iter()
            .filter_map(|(&h, &owner)| if owner == client_id { Some(h) } else { None })
            .collect();
        for h in &dead_handles {
            st.handles.remove(h);
        }

        // Fail any callers waiting on synchronous replies from the dying client.
        let pending_callers = if let Some(slot) = st.clients.remove(&client_id) {
            slot.reply_stack
        } else {
            Vec::new()
        };
        for caller_id in pending_callers {
            if let Some(caller) = st.clients.get_mut(&caller_id) {
                caller.queue.push_back(BinderReturnItem::DeadReply);
            }
        }

        // Deliver `BR_DEAD_BINDER` to any subscribers watching the dying client's handles.
        if !dead_handles.is_empty() {
            for slot in st.clients.values_mut() {
                let mut delivered = Vec::new();
                slot.death_subs.retain(|&(h, cookie)| {
                    if dead_handles.contains(&h) {
                        delivered.push(cookie);
                        false
                    } else {
                        true
                    }
                });
                for cookie in delivered {
                    slot.queue.push_back(BinderReturnItem::DeadBinder(cookie));
                }
            }
        }
        self.cvar.notify_all();
    }
}

/// Per-FD client handle attached to a [`BinderBroker`].
///
/// Supports safe [`BinderClient::detach_after_fork`] so a forked child never
/// corrupts the parent's Binder refcounts, context manager role, or looper queue.
#[derive(Debug)]
pub struct BinderClient {
    broker: Arc<BinderBroker>,
    client_id: BinderNodeId,
    owner_pid: u32,
    detached: bool,
}

impl BinderClient {
    pub fn attach(broker: Arc<BinderBroker>, pid: u32, euid: u32) -> Self {
        Self::try_attach(broker, pid, euid).expect("binder client table limit exceeded")
    }

    pub fn try_attach(broker: Arc<BinderBroker>, pid: u32, euid: u32) -> Result<Self, i32> {
        let client_id = broker.attach_client(pid, euid)?;
        Ok(Self {
            broker,
            client_id,
            owner_pid: pid,
            detached: false,
        })
    }

    pub fn client_id(&self) -> BinderNodeId {
        self.client_id
    }

    pub fn owner_pid(&self) -> u32 {
        self.owner_pid
    }

    pub fn is_detached(&self) -> bool {
        self.detached
    }

    /// Safely detach this client handle in a forked child process WITHOUT
    /// tearing down or mutating the parent's broker registration or refcounts.
    pub fn detach_after_fork(&mut self) {
        self.detached = true;
    }

    fn check_attached(&self) -> Result<(), i32> {
        if self.detached {
            Err(EBADF)
        } else {
            Ok(())
        }
    }

    /// Handle scalar Binder ioctls (`BINDER_VERSION`, `BINDER_SET_CONTEXT_MGR`,
    /// `BINDER_SET_MAX_THREADS`, `BINDER_THREAD_EXIT`).
    pub fn ioctl_scalar(&mut self, cmd: u64, arg: u64) -> Result<i64, i32> {
        self.check_attached()?;
        match cmd {
            BINDER_VERSION => Ok(i64::from(BINDER_CURRENT_PROTOCOL_VERSION)),
            BINDER_SET_CONTEXT_MGR | BINDER_SET_CONTEXT_MGR_EXT => {
                self.set_context_mgr()?;
                Ok(0)
            }
            BINDER_SET_MAX_THREADS => {
                self.set_max_threads(arg as u32)?;
                Ok(0)
            }
            BINDER_THREAD_EXIT => {
                self.exit_looper()?;
                Ok(0)
            }
            _ => Err(ENOTTY),
        }
    }

    /// Register this client as the Binder context manager (`handle == 0`, e.g. `servicemanager`).
    pub fn set_context_mgr(&mut self) -> Result<(), i32> {
        self.check_attached()?;
        let mut st = self.broker.state.lock().unwrap();
        if let Some(existing) = st.context_mgr {
            if existing != self.client_id {
                return Err(EBUSY);
            }
            return Ok(());
        }
        st.context_mgr = Some(self.client_id);
        st.handles.insert(0, self.client_id);
        Ok(())
    }

    pub fn set_max_threads(&mut self, max_threads: u32) -> Result<(), i32> {
        self.check_attached()?;
        let mut st = self.broker.state.lock().unwrap();
        let slot = st.clients.get_mut(&self.client_id).ok_or(EBADF)?;
        slot.max_threads = max_threads.min(256);
        Ok(())
    }

    /// `BC_ENTER_LOOPER` / `BC_REGISTER_LOOPER`.
    pub fn enter_looper(&mut self, registered: bool) -> Result<u32, i32> {
        self.check_attached()?;
        let mut st = self.broker.state.lock().unwrap();
        let slot = st.clients.get_mut(&self.client_id).ok_or(EBADF)?;
        if registered && slot.looper_threads >= slot.max_threads.saturating_add(1) {
            return Err(EBUSY);
        }
        slot.looper_threads = slot.looper_threads.saturating_add(1);
        Ok(slot.looper_threads)
    }

    /// `BC_EXIT_LOOPER` / `BINDER_THREAD_EXIT`.
    pub fn exit_looper(&mut self) -> Result<u32, i32> {
        self.check_attached()?;
        let mut st = self.broker.state.lock().unwrap();
        let slot = st.clients.get_mut(&self.client_id).ok_or(EBADF)?;
        slot.looper_threads = slot.looper_threads.saturating_sub(1);
        Ok(slot.looper_threads)
    }

    /// Update strong/weak refcounts (`BC_INCREFS`, `BC_ACQUIRE`, `BC_RELEASE`, `BC_DECREFS`).
    pub fn update_ref(&mut self, cmd: u32, handle: u32) -> Result<BinderRefCount, i32> {
        self.check_attached()?;
        let mut st = self.broker.state.lock().unwrap();
        if !st.handles.contains_key(&handle) {
            return Err(ENOENT);
        }
        let slot = st.clients.get_mut(&self.client_id).ok_or(EBADF)?;
        let rc = slot.refs.entry(handle).or_default();
        match cmd {
            BC_INCREFS => rc.weak = rc.weak.saturating_add(1),
            BC_ACQUIRE => rc.strong = rc.strong.saturating_add(1),
            BC_RELEASE => {
                if rc.strong == 0 {
                    return Err(EINVAL);
                }
                rc.strong -= 1;
            }
            BC_DECREFS => {
                if rc.weak == 0 {
                    return Err(EINVAL);
                }
                rc.weak -= 1;
            }
            _ => return Err(EINVAL),
        }
        let res = *rc;
        if res.strong == 0 && res.weak == 0 {
            slot.refs.remove(&handle);
        }
        Ok(res)
    }

    pub fn refcount(&self, handle: u32) -> Result<BinderRefCount, i32> {
        self.check_attached()?;
        let st = self.broker.state.lock().unwrap();
        let slot = st.clients.get(&self.client_id).ok_or(EBADF)?;
        Ok(slot.refs.get(&handle).copied().unwrap_or_default())
    }

    /// `BC_REQUEST_DEATH_NOTIFICATION`.
    pub fn request_death_notification(&mut self, handle: u32, cookie: u64) -> Result<(), i32> {
        self.check_attached()?;
        let mut st = self.broker.state.lock().unwrap();
        let is_live = st.handles.contains_key(&handle);
        let slot = st.clients.get_mut(&self.client_id).ok_or(EBADF)?;
        if is_live {
            if slot.death_subs.len() >= MAX_BINDER_DEATH_SUBS {
                return Err(ENOMEM);
            }
            slot.death_subs.push((handle, cookie));
        } else {
            if slot.queue.len() >= MAX_BINDER_QUEUE_ITEMS {
                return Err(ENOMEM);
            }
            slot.queue.push_back(BinderReturnItem::DeadBinder(cookie));
            self.broker.cvar.notify_all();
        }
        Ok(())
    }

    fn validate_tx_buffers(data: &[u8], offsets: &[u64]) -> Result<(), i32> {
        if data.len() > MAX_BINDER_PAYLOAD || offsets.len() > MAX_BINDER_OFFSETS {
            return Err(EINVAL);
        }
        for &off in offsets {
            if (off & 7) != 0 || off as usize >= data.len() {
                return Err(EINVAL);
            }
        }
        Ok(())
    }

    fn queue_bytes(queue: &VecDeque<BinderReturnItem>) -> usize {
        queue
            .iter()
            .map(|item| match item {
                BinderReturnItem::Transaction(t) | BinderReturnItem::Reply(t) => {
                    t.data.len().saturating_add(t.offsets.len().saturating_mul(8))
                }
                _ => 16,
            })
            .sum()
    }

    /// `BC_TRANSACTION`: route a synchronous or `TF_ONE_WAY` transaction to `target_handle`.
    pub fn send_transaction(
        &mut self,
        target_handle: u32,
        code: u32,
        flags: u32,
        data: Vec<u8>,
        offsets: Vec<u64>,
    ) -> Result<(), i32> {
        self.check_attached()?;
        Self::validate_tx_buffers(&data, &offsets)?;
        let add_bytes = data.len().saturating_add(offsets.len().saturating_mul(8));
        let mut st = self.broker.state.lock().unwrap();
        let (sender_pid, sender_euid) = {
            let me = st.clients.get(&self.client_id).ok_or(EBADF)?;
            if me.queue.len() >= MAX_BINDER_QUEUE_ITEMS {
                return Err(ENOMEM);
            }
            (me.pid, me.euid)
        };
        let Some(&target_id) = st.handles.get(&target_handle) else {
            if let Some(me) = st.clients.get_mut(&self.client_id) {
                me.queue.push_back(BinderReturnItem::DeadReply);
            }
            self.broker.cvar.notify_all();
            return Err(EPIPE);
        };
        if target_id == self.client_id && (flags & TF_ONE_WAY) == 0 {
            return Err(EDEADLK);
        }
        let is_one_way = (flags & TF_ONE_WAY) != 0;
        if let Some(target) = st.clients.get_mut(&target_id) {
            if !target.alive {
                return Err(EPIPE);
            }
            if target.queue.len() >= MAX_BINDER_QUEUE_ITEMS
                || Self::queue_bytes(&target.queue).saturating_add(add_bytes)
                    > MAX_BINDER_QUEUE_BYTES
            {
                return Err(ENOMEM);
            }
            if !is_one_way {
                if target.reply_stack.len() >= MAX_BINDER_REPLY_STACK {
                    return Err(ENOMEM);
                }
                target.reply_stack.push(self.client_id);
            }
            let tx = BinderTransactionData {
                target_handle,
                cookie: 0,
                code,
                flags,
                sender_pid,
                sender_euid,
                data,
                offsets,
            };
            target.queue.push_back(BinderReturnItem::Transaction(tx));
        } else {
            return Err(EPIPE);
        }
        if let Some(me) = st.clients.get_mut(&self.client_id) {
            me.queue.push_back(BinderReturnItem::TransactionComplete);
        }
        self.broker.cvar.notify_all();
        Ok(())
    }

    /// `BC_REPLY`: deliver reply payload to the most recent synchronous caller.
    pub fn send_reply(
        &mut self,
        code: u32,
        flags: u32,
        data: Vec<u8>,
        offsets: Vec<u64>,
    ) -> Result<(), i32> {
        self.check_attached()?;
        Self::validate_tx_buffers(&data, &offsets)?;
        let add_bytes = data.len().saturating_add(offsets.len().saturating_mul(8));
        let mut st = self.broker.state.lock().unwrap();
        let (caller_id, sender_pid, sender_euid) = {
            let me = st.clients.get(&self.client_id).ok_or(EBADF)?;
            let caller = *me.reply_stack.last().ok_or(EINVAL)?;
            (caller, me.pid, me.euid)
        };
        if let Some(caller) = st.clients.get(&caller_id) {
            if caller.queue.len() >= MAX_BINDER_QUEUE_ITEMS
                || Self::queue_bytes(&caller.queue).saturating_add(add_bytes)
                    > MAX_BINDER_QUEUE_BYTES
            {
                return Err(ENOMEM);
            }
        }
        if let Some(me) = st.clients.get_mut(&self.client_id) {
            me.reply_stack.pop();
        }
        let reply = BinderTransactionData {
            target_handle: 0,
            cookie: 0,
            code,
            flags,
            sender_pid,
            sender_euid,
            data,
            offsets,
        };
        if let Some(caller) = st.clients.get_mut(&caller_id) {
            caller.queue.push_back(BinderReturnItem::Reply(reply));
        }
        if let Some(me) = st.clients.get_mut(&self.client_id) {
            if me.queue.len() < MAX_BINDER_QUEUE_ITEMS {
                me.queue.push_back(BinderReturnItem::TransactionComplete);
            }
        }
        self.broker.cvar.notify_all();
        Ok(())
    }

    /// Pop the next queued `BR_*` item, blocking up to `timeout` when empty.
    pub fn read_next(&mut self, timeout: Option<Duration>) -> Result<BinderReturnItem, i32> {
        self.check_attached()?;
        let mut st = self.broker.state.lock().unwrap();
        loop {
            if let Some(slot) = st.clients.get_mut(&self.client_id) {
                if let Some(item) = slot.queue.pop_front() {
                    return Ok(item);
                }
            } else {
                return Err(EBADF);
            }
            match timeout {
                Some(Duration::ZERO) => return Err(ETIMEDOUT),
                Some(dur) => {
                    let (guard, wait_res) = self.broker.cvar.wait_timeout(st, dur).unwrap();
                    st = guard;
                    if wait_res.timed_out() {
                        if let Some(slot) = st.clients.get_mut(&self.client_id) {
                            if let Some(item) = slot.queue.pop_front() {
                                return Ok(item);
                            }
                        }
                        return Err(ETIMEDOUT);
                    }
                }
                None => {
                    st = self.broker.cvar.wait(st).unwrap();
                }
            }
        }
    }
}

impl Drop for BinderClient {
    fn drop(&mut self) {
        if !self.detached {
            self.broker.detach_client(self.client_id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binder_context_mgr_tx_reply_refcounts_and_fork_detach() {
        let broker = Arc::new(BinderBroker::new("binder"));
        let mut mgr = BinderClient::attach(Arc::clone(&broker), 100, 0);
        let mut caller = BinderClient::attach(Arc::clone(&broker), 200, 1000);

        assert_eq!(
            mgr.ioctl_scalar(BINDER_VERSION, 0).unwrap(),
            i64::from(BINDER_CURRENT_PROTOCOL_VERSION)
        );
        mgr.ioctl_scalar(BINDER_SET_CONTEXT_MGR, 0).unwrap();
        assert_eq!(
            caller.ioctl_scalar(BINDER_SET_CONTEXT_MGR, 0),
            Err(EBUSY)
        );
        assert_eq!(mgr.enter_looper(false).unwrap(), 1);
        assert_eq!(mgr.enter_looper(true).unwrap(), 2);

        // Handle refcounts.
        let rc = caller.update_ref(BC_ACQUIRE, 0).unwrap();
        assert_eq!(rc, BinderRefCount { strong: 1, weak: 0 });
        let rc = caller.update_ref(BC_INCREFS, 0).unwrap();
        assert_eq!(rc, BinderRefCount { strong: 1, weak: 1 });
        let rc = caller.update_ref(BC_RELEASE, 0).unwrap();
        assert_eq!(rc, BinderRefCount { strong: 0, weak: 1 });

        // Synchronous transaction -> reply roundtrip.
        caller
            .send_transaction(0, 7, 0, b"get_service".to_vec(), vec![])
            .unwrap();
        assert_eq!(
            caller.read_next(Some(Duration::ZERO)).unwrap(),
            BinderReturnItem::TransactionComplete
        );
        let BinderReturnItem::Transaction(tx) = mgr.read_next(Some(Duration::ZERO)).unwrap() else {
            panic!("expected BR_TRANSACTION");
        };
        assert_eq!(tx.code, 7);
        assert_eq!(tx.sender_pid, 200);
        assert_eq!(tx.data, b"get_service");

        mgr.send_reply(0, 0, b"svc-ok".to_vec(), vec![]).unwrap();
        assert_eq!(
            mgr.read_next(Some(Duration::ZERO)).unwrap(),
            BinderReturnItem::TransactionComplete
        );
        let BinderReturnItem::Reply(rep) = caller.read_next(Some(Duration::ZERO)).unwrap() else {
            panic!("expected BR_REPLY");
        };
        assert_eq!(rep.data, b"svc-ok");

        // Safe fork-detach: child handle returns EBADF and dropping it must NOT drop parent state!
        let mut forked_clone = BinderClient {
            broker: Arc::clone(&broker),
            client_id: mgr.client_id(),
            owner_pid: mgr.owner_pid(),
            detached: false,
        };
        forked_clone.detach_after_fork();
        assert!(forked_clone.is_detached());
        assert_eq!(forked_clone.ioctl_scalar(BINDER_VERSION, 0), Err(EBADF));
        drop(forked_clone);
        assert_eq!(broker.context_manager(), Some(mgr.client_id()));
    }
}
