//! Full Android 13 64-bit Binder & HIDL IPC broker (`/dev/binder`,
//! `/dev/hwbinder`, `/dev/vndbinder`, `/dev/binderfs/*`) inside `wc-hl-manager`.
//!
//! Designed for Android 13 / LineageOS 20.0 ARM64 (`servicemanager`,
//! `hwservicemanager`, `vndservicemanager`, `surfaceflinger`, `hwcomposer`,
//! `zygote64`, `system_server`, `GmsCore`) on Hyper Linux:
//! - Per-open-file `client_id` isolation (duplicate opens of `/dev/*binder` in
//!   the same process never clobber each other).
//! - Per-thread `(client_id, vtid)` synchronous reply queues and call stacks
//!   with nested re-entrant callback affinity (A -> B -> A never deadlocks),
//!   plus a process-wide incoming transaction queue consumed by looper threads.
//! - Looper thread pool tracking (`BC_ENTER_LOOPER`, `BC_REGISTER_LOOPER`,
//!   `BC_EXIT_LOOPER`, `BINDER_THREAD_EXIT`) with `BR_SPAWN_LOOPER` hints and
//!   `has_more` / wake-pipe re-arming so `epoll`/`Looper` never misses work.
//! - Full scatter-gather HIDL Binder (`BC_TRANSACTION_SG` / `BC_REPLY_SG`)
//!   preserving `BINDER_TYPE_PTR` and `BINDER_TYPE_FDA` objects and translating
//!   up to 64 real host file descriptors (`OwnedFd`) via `SCM_RIGHTS`.
//! - Object refcount tracking delivering `BR_INCREFS` / `BR_ACQUIRE` to node
//!   owners when handles are newly minted.
//! - Death notifications (`BC_REQUEST_DEATH_NOTIFICATION`,
//!   `BC_CLEAR_DEATH_NOTIFICATION`, `BR_DEAD_BINDER`) fired on client close or
//!   process exit/crash.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write as _;
#[cfg(test)]
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::{Arc, Mutex};
#[cfg(not(test))]
use std::sync::Once;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

static DUMP_INFLIGHT_REQUESTED: AtomicBool = AtomicBool::new(false);

#[cfg(not(test))]
static SIGUSR1_INSTALLED: Once = Once::new();

#[cfg(not(test))]
extern "C" fn on_sigusr1(_sig: libc::c_int) {
    DUMP_INFLIGHT_REQUESTED.store(true, Ordering::Release);
}

#[cfg(not(test))]
fn install_sigusr1_dump_handler() {
    // SAFETY: The signal action is initialized before installation and uses a C handler.
    SIGUSR1_INSTALLED.call_once(|| unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = on_sigusr1 as *const () as libc::sighandler_t;
        sa.sa_flags = libc::SA_RESTART;
        libc::sigemptyset(&mut sa.sa_mask);
        libc::sigaction(libc::SIGUSR1, &sa, std::ptr::null_mut());
    });
}

pub const BINDER_CURRENT_PROTOCOL_VERSION: i32 = 8;

pub const BINDER_TYPE_BINDER: u32 = 0x7362_2a85;
pub const BINDER_TYPE_WEAK_BINDER: u32 = 0x7762_2a85;
pub const BINDER_TYPE_HANDLE: u32 = 0x7368_2a85;
pub const BINDER_TYPE_WEAK_HANDLE: u32 = 0x7768_2a85;
pub const BINDER_TYPE_FD: u32 = 0x6664_2a85;
pub const BINDER_TYPE_FDA: u32 = 0x6664_6185;
pub const BINDER_TYPE_PTR: u32 = 0x7074_2a85;

pub const BINDER_BUFFER_FLAG_HAS_PARENT: u32 = 0x01;

pub const TF_ONE_WAY: u32 = 0x01;
pub const TF_STATUS_CODE: u32 = 0x08;
pub const TF_ACCEPT_FDS: u32 = 0x10;

/// Android `IServiceManager` / `IMediaPlayerService` virtual responder constants.
/// Used when 32-bit `/system/bin/mediaserver` is masked on arm64-only Hyper Linux so
/// `IMediaDeathNotifier::getMediaPlayerService()` never hangs waiting for `media.player`.
pub const ISERVICE_MANAGER_DESCRIPTOR: &str = "android.os.IServiceManager";
pub const ISERVICE_MANAGER_ADD_SERVICE_TXN: u32 = 3;
pub const MEDIA_PLAYER_SERVICE_NAME: &str = "media.player";
pub const MEDIA_PLAYER_DESCRIPTOR: &str = "android.media.IMediaPlayerService";
pub const PING_TRANSACTION: u32 = 0x5f50_4e47; // '_PNG'
pub const DUMP_TRANSACTION: u32 = 0x5f44_4d50; // '_DMP'
pub const SHELL_COMMAND_TRANSACTION: u32 = 0x5f43_4d44; // '_CMD'
pub const INTERFACE_TRANSACTION: u32 = 0x5f4e_5446; // '_NTF'
pub const SYSPROPS_TRANSACTION: u32 = 0x5f53_5052; // '_SPR'

const BINDER_SYSTEM_HEADER: u32 = 0x5359_5354; // 'SYST'
const STRICT_MODE_PENALTY_GATHER: u32 = 0x8000_0000;
const UNSET_WORK_SOURCE_UID: i32 = -1;
const STABILITY_LEVEL_SYSTEM: i32 = 0x0c; // Stability::Level::SYSTEM (0b001100)
const DUMP_FLAG_PRIORITY_DEFAULT: i32 = 8;
const FLAT_BINDER_FLAG_ACCEPTS_FDS: u32 = 0x100;
const VIRTUAL_MEDIA_PLAYER_UID: u32 = 1013; // AID_MEDIA
const VIRTUAL_MEDIA_PLAYER_PTR: u64 = 0x4d45_4449_0000_0001;
const VIRTUAL_MEDIA_PLAYER_COOKIE: u64 = 0x4d45_4449_0000_0002;
const ANDROID_UNKNOWN_TRANSACTION: i32 = -74; // -EBADMSG in utils/Errors.h

/// Write an Android `Parcel::writeString16` / `writeUtf8AsUtf16` value (length in UTF-16 code
/// units, UTF-16LE data + NUL terminator, padded to 4-byte alignment).
pub fn parcel_write_string16(buf: &mut Vec<u8>, s: &str) {
    let units: Vec<u16> = s.encode_utf16().collect();
    buf.extend_from_slice(&(units.len() as i32).to_le_bytes());
    for u in units {
        buf.extend_from_slice(&u.to_le_bytes());
    }
    buf.extend_from_slice(&0u16.to_le_bytes());
    while !buf.len().is_multiple_of(4) {
        buf.push(0);
    }
}

/// Write an Android 13 `Parcel::writeInterfaceToken` header.
pub fn parcel_write_interface_token(buf: &mut Vec<u8>, descriptor: &str) {
    buf.extend_from_slice(&STRICT_MODE_PENALTY_GATHER.to_le_bytes());
    buf.extend_from_slice(&UNSET_WORK_SOURCE_UID.to_le_bytes());
    buf.extend_from_slice(&BINDER_SYSTEM_HEADER.to_le_bytes());
    parcel_write_string16(buf, descriptor);
}

/// Write a NULL `sp<IBinder>` matching Android 13 `Parcel::flattenBinder(nullptr)`:
/// 24-byte `flat_binder_object` (`BINDER_TYPE_BINDER`, `binder = 0`, `cookie = 0`, no entry
/// in `offsets`) followed by a 4-byte `Stability::Level::UNDECLARED (0)` word.
pub fn parcel_write_null_binder(buf: &mut Vec<u8>) {
    buf.extend_from_slice(&BINDER_TYPE_BINDER.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&0u64.to_le_bytes());
    buf.extend_from_slice(&0u64.to_le_bytes());
    buf.extend_from_slice(&0i32.to_le_bytes());
}

/// Build an Android 13 `IServiceManager::addService(name, binder, allowIsolated=false,
/// dumpPriority=DUMP_FLAG_PRIORITY_DEFAULT)` transaction parcel targeting `servicemanager`,
/// carrying `BINDER_TYPE_HANDLE(service_handle)` already translated into `servicemanager`'s
/// handle table.
pub fn build_add_service_parcel(service_name: &str, service_handle: u32) -> (Vec<u8>, Vec<u64>) {
    let mut payload = Vec::with_capacity(160);
    parcel_write_interface_token(&mut payload, ISERVICE_MANAGER_DESCRIPTOR);
    parcel_write_string16(&mut payload, service_name);
    let obj_offset = payload.len() as u64;
    payload.extend_from_slice(&BINDER_TYPE_HANDLE.to_le_bytes());
    payload.extend_from_slice(&(FLAT_BINDER_FLAG_ACCEPTS_FDS | 0x13u32).to_le_bytes());
    payload.extend_from_slice(&(service_handle as u64).to_le_bytes());
    payload.extend_from_slice(&0u64.to_le_bytes());
    payload.extend_from_slice(&STABILITY_LEVEL_SYSTEM.to_le_bytes());
    payload.extend_from_slice(&0i32.to_le_bytes()); // allowIsolated = false
    payload.extend_from_slice(&DUMP_FLAG_PRIORITY_DEFAULT.to_le_bytes());
    (payload, vec![obj_offset])
}

/// Compute the synchronous `(flags, payload)` reply for a transaction directed at the
/// virtual `media.player` (`android.media.IMediaPlayerService`) binder stub.
///
/// Android 13 `BnMediaPlayerService::onTransact` handles codes `1..=8`:
/// - `1` (`CREATE`), `3` (`CREATE_MEDIA_RECORDER`), `4` (`CREATE_METADATA_RETRIEVER`),
///   `5` (`MAKE_HDCP`), `6` (`LISTEN_FOR_REMOTE_DISPLAY`),
///   `8` (`LISTEN_FOR_REMOTE_DISPLAY_WITH_OP_PACKAGE`): return a NULL strong binder so
///   callers (`MediaPlayer`, `MediaMetadataRetriever`, `MediaProvider`, libGDX) fail
///   gracefully with `NO_INIT` instead of blocking indefinitely.
/// - `2` (`ADD_BATTERY_DATA`): empty `NO_ERROR` reply.
/// - `7` (`PULL_BATTERY_DATA`): `int32(0)` (empty battery stats).
/// - Standard `IBinder` meta-transactions (`PING`, `INTERFACE`, `DUMP`, `SHELL_COMMAND`,
///   `SYSPROPS`): standard `BBinder` responses.
pub fn build_virtual_media_player_reply(code: u32) -> (u32, Vec<u8>) {
    match code {
        PING_TRANSACTION
        | DUMP_TRANSACTION
        | SHELL_COMMAND_TRANSACTION
        | SYSPROPS_TRANSACTION
        | 2 => (0, Vec::new()),
        INTERFACE_TRANSACTION => {
            let mut buf = Vec::with_capacity(80);
            parcel_write_string16(&mut buf, MEDIA_PLAYER_DESCRIPTOR);
            (0, buf)
        }
        1 | 3 | 4 | 5 | 6 | 8 => {
            let mut buf = Vec::with_capacity(28);
            parcel_write_null_binder(&mut buf);
            (0, buf)
        }
        7 => (0, 0i32.to_le_bytes().to_vec()),
        _ => (TF_STATUS_CODE, ANDROID_UNKNOWN_TRANSACTION.to_le_bytes().to_vec()),
    }
}

pub const FLAT_BINDER_OBJ_SIZE: usize = 24;
pub const BINDER_FD_ARRAY_OBJ_SIZE: usize = 32;
pub const BINDER_BUFFER_OBJ_SIZE: usize = 40;
pub const MAX_BINDER_OFFSETS: usize = 4096;
/// Per-destination incoming queue caps preventing a stalled target from being
/// used to OOM `wc-hl-manager` or exhaust `RLIMIT_NOFILE` with queued `SCM_RIGHTS` FDs.
pub const MAX_INCOMING_MSGS: usize = 1024;
pub const MAX_INCOMING_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_INCOMING_FDS: usize = 128;
/// Bounded per-node `TF_ONE_WAY` backlog caps so async bursts return `-EAGAIN`
/// backpressure to senders instead of growing unboundedly.
pub const MAX_NODE_ASYNC_TODO_MSGS: usize = MAX_INCOMING_MSGS;
pub const MAX_NODE_ASYNC_TODO_BYTES: usize = MAX_INCOMING_BYTES;
/// Global cap on queued `SCM_RIGHTS` FDs across all three Binder domains
/// (`/dev/binder`, `/dev/hwbinder`, `/dev/vndbinder`) inside `wc-hl-manager`.
pub const MAX_TOTAL_BINDER_QUEUED_FDS: usize = 1024;
/// Maximum global queued Binder FDs available to `transact_v2` (75% of budget),
/// reserving the top 25% exclusively for synchronous `reply_v2` responses.
pub const MAX_TRANSACT_BINDER_QUEUED_FDS: usize = (MAX_TOTAL_BINDER_QUEUED_FDS * 3) / 4;
/// Maximum queued FDs one sender client may hold in flight across all targets.
pub const MAX_SENDER_QUEUED_FDS: usize = 128;
pub const MAX_BINDER_CLIENTS_PER_CONN: usize = 64;
pub const MAX_BINDER_CLIENTS_TOTAL: usize = 1024;
pub const ROOT_RESERVED_BINDER_CLIENTS: usize = 64;
pub const MAX_UNPRIV_BINDER_CLIENTS_PER_OWNER: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum BinderQuotaOwner {
    Privileged,
    Uid(u32),
}

#[derive(Default, Debug)]
pub struct BinderClientBudget {
    total: usize,
    per_owner: BTreeMap<BinderQuotaOwner, usize>,
}

impl BinderClientBudget {
    fn try_reserve(&mut self, owner: BinderQuotaOwner) -> Result<(), i32> {
        if self.total >= MAX_BINDER_CLIENTS_TOTAL {
            return Err(-libc::EMFILE);
        }
        if owner != BinderQuotaOwner::Privileged {
            let unpriv_cap = MAX_BINDER_CLIENTS_TOTAL.saturating_sub(ROOT_RESERVED_BINDER_CLIENTS);
            if self.total >= unpriv_cap {
                return Err(-libc::EMFILE);
            }
            let count = self.per_owner.get(&owner).copied().unwrap_or(0);
            if count >= MAX_UNPRIV_BINDER_CLIENTS_PER_OWNER {
                return Err(-libc::EMFILE);
            }
        }
        self.total += 1;
        *self.per_owner.entry(owner).or_insert(0) += 1;
        Ok(())
    }

    fn release(&mut self, owner: BinderQuotaOwner) {
        self.total = self.total.saturating_sub(1);
        if let Some(count) = self.per_owner.get_mut(&owner) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.per_owner.remove(&owner);
            }
        }
    }
}
pub const MAX_DEATH_SUBS_PER_CLIENT: usize = 4096;
pub const MAX_THREADS_PER_CLIENT: usize = 256;
pub const MAX_NODES_PER_CLIENT: usize = 16384;
pub const MAX_NODES_PER_DOMAIN: usize = 65536;
pub const MAX_HANDLES_PER_CLIENT: usize = 16384;
pub const MAX_PENDING_REF_EVENTS: usize = 1024;
/// Maximum number of `BinderRefEvent`s returned per `recv_v2` call.
/// Matches `BINDER_MAX_REF_EVENTS` in `hl_container.c` so FFI truncation
/// never drops `BR_INCREFS` / `BR_ACQUIRE` notifications.
pub const MAX_REF_EVENTS_PER_RECV: usize = 128;
/// Maximum number of `BinderRefEvent`s piggybacked onto a `Transaction` /
/// `Reply` / `DeadBinder` / `DeadReply` message (4 * 20 = 80 bytes, leaving
/// ample room alongside `BR_TRANSACTION_COMPLETE` + `BR_REPLY` in libbinder's
/// 256-byte read buffer). Larger bursts are delivered first as standalone
/// `RefNotify` messages before any reply or transaction is popped.
const MAX_PIGGYBACK_REF_EVENTS: usize = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum BinderDomain {
    Binder = 0,
    HwBinder = 1,
    VndBinder = 2,
}

impl BinderDomain {
    pub fn from_u8(v: u8) -> Result<Self, i32> {
        match v {
            0 => Ok(Self::Binder),
            1 => Ok(Self::HwBinder),
            2 => Ok(Self::VndBinder),
            _ => Err(-libc::EINVAL),
        }
    }

    pub fn from_path(path: &str) -> Option<Self> {
        match path {
            "/dev/binder" | "/dev/binderfs/binder" => Some(Self::Binder),
            "/dev/hwbinder" | "/dev/binderfs/hwbinder" => Some(Self::HwBinder),
            "/dev/vndbinder" | "/dev/binderfs/vndbinder" => Some(Self::VndBinder),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum BinderMsgKind {
    Transaction = 0,
    Reply = 1,
    DeadReply = 2,
    DeadBinder = 3,
    RefNotify = 4,
}

impl BinderMsgKind {
    pub fn from_u8(v: u8) -> Result<Self, i32> {
        match v {
            0 => Ok(Self::Transaction),
            1 => Ok(Self::Reply),
            2 => Ok(Self::DeadReply),
            3 => Ok(Self::DeadBinder),
            4 => Ok(Self::RefNotify),
            _ => Err(-libc::EINVAL),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum BinderLooperOp {
    Enter = 0,
    Register = 1,
    Exit = 2,
    ThreadExit = 3,
}

impl BinderLooperOp {
    pub fn from_u8(v: u8) -> Result<Self, i32> {
        match v {
            0 => Ok(Self::Enter),
            1 => Ok(Self::Register),
            2 => Ok(Self::Exit),
            3 => Ok(Self::ThreadExit),
            _ => Err(-libc::EINVAL),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BinderRefEvent {
    pub binder_ptr: u64,
    pub cookie: u64,
    pub strong: bool,
}

#[derive(Debug)]
pub struct BinderMsg {
    pub kind: BinderMsgKind,
    pub is_reply: bool,
    pub sender_vpid: i32,
    pub sender_uid: u32,
    pub target_ptr: u64,
    pub cookie: u64,
    pub code: u32,
    pub flags: u32,
    pub payload: Vec<u8>,
    pub offsets: Vec<u64>,
    pub sg_buf: Vec<u8>,
    pub fds: Vec<OwnedFd>,
    pub has_more: bool,
    pub spawn_looper: bool,
    pub death_cookie: u64,
    /// Non-zero token for active `TF_ONE_WAY` transactions serialized per node.
    /// The receiving process returns this token via `OP_BINDER_ASYNC_DONE` on
    /// `BC_FREE_BUFFER` (or delivery abort) to release the next queued oneway.
    pub async_token: u64,
    pub ref_events: Vec<BinderRefEvent>,
}

impl BinderMsg {
    fn dead_reply(dead_vpid: i32) -> Self {
        Self {
            kind: BinderMsgKind::DeadReply,
            is_reply: true,
            sender_vpid: dead_vpid,
            sender_uid: 0,
            target_ptr: 0,
            cookie: 0,
            code: u32::MAX,
            flags: 0,
            payload: Vec::new(),
            offsets: Vec::new(),
            sg_buf: Vec::new(),
            fds: Vec::new(),
            has_more: false,
            spawn_looper: false,
            death_cookie: 0,
            async_token: 0,
            ref_events: Vec::new(),
        }
    }

    fn failed_reply(sender_vpid: i32) -> Self {
        Self {
            kind: BinderMsgKind::DeadReply,
            is_reply: true,
            sender_vpid,
            sender_uid: 0,
            target_ptr: 0,
            cookie: 0,
            code: 1,
            flags: 0,
            payload: Vec::new(),
            offsets: Vec::new(),
            sg_buf: Vec::new(),
            fds: Vec::new(),
            has_more: false,
            spawn_looper: false,
            death_cookie: 0,
            async_token: 0,
            ref_events: Vec::new(),
        }
    }

    fn dead_binder(death_cookie: u64) -> Self {
        Self {
            kind: BinderMsgKind::DeadBinder,
            is_reply: false,
            sender_vpid: 0,
            sender_uid: 0,
            target_ptr: 0,
            cookie: death_cookie,
            code: 0,
            flags: 0,
            payload: Vec::new(),
            offsets: Vec::new(),
            sg_buf: Vec::new(),
            fds: Vec::new(),
            has_more: false,
            spawn_looper: false,
            death_cookie,
            async_token: 0,
            ref_events: Vec::new(),
        }
    }

    fn ref_notify(ref_events: Vec<BinderRefEvent>) -> Self {
        Self {
            kind: BinderMsgKind::RefNotify,
            is_reply: false,
            sender_vpid: 0,
            sender_uid: 0,
            target_ptr: 0,
            cookie: 0,
            code: 0,
            flags: 0,
            payload: Vec::new(),
            offsets: Vec::new(),
            sg_buf: Vec::new(),
            fds: Vec::new(),
            has_more: false,
            spawn_looper: false,
            death_cookie: 0,
            async_token: 0,
            ref_events,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ReplyTarget {
    client_id: u64,
    vtid: i32,
}

#[derive(Debug, Default)]
struct TrackedBinderFds {
    fds: Vec<OwnedFd>,
    global_counter: Option<Arc<AtomicUsize>>,
    sender_counter: Option<Arc<AtomicUsize>>,
}

impl TrackedBinderFds {
    fn empty() -> Self {
        Self::default()
    }

    fn try_reserve(
        fds: Vec<OwnedFd>,
        global_counter: &Arc<AtomicUsize>,
        global_limit: usize,
        sender_counter: Option<&Arc<AtomicUsize>>,
        sender_limit: usize,
    ) -> Result<Self, i32> {
        let count = fds.len();
        if count == 0 {
            return Ok(Self::empty());
        }
        if global_counter
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                let next = cur.checked_add(count)?;
                (next <= global_limit).then_some(next)
            })
            .is_err()
        {
            return Err(-libc::EAGAIN);
        }
        if let Some(sc) = sender_counter
            && sc
                .fetch_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                    let next = cur.checked_add(count)?;
                    (next <= sender_limit).then_some(next)
                })
                .is_err()
        {
            global_counter.fetch_sub(count, Ordering::AcqRel);
            return Err(-libc::EAGAIN);
        }
        Ok(Self {
            fds,
            global_counter: Some(Arc::clone(global_counter)),
            sender_counter: sender_counter.map(Arc::clone),
        })
    }

    fn len(&self) -> usize {
        self.fds.len()
    }

    fn take_fds(&mut self) -> Vec<OwnedFd> {
        let count = self.fds.len();
        let out = std::mem::take(&mut self.fds);
        if count > 0 {
            if let Some(ref g) = self.global_counter {
                g.fetch_sub(count, Ordering::AcqRel);
            }
            if let Some(ref s) = self.sender_counter {
                s.fetch_sub(count, Ordering::AcqRel);
            }
        }
        self.global_counter = None;
        self.sender_counter = None;
        out
    }
}

impl Drop for TrackedBinderFds {
    fn drop(&mut self) {
        let count = self.fds.len();
        if count > 0 {
            if let Some(ref g) = self.global_counter {
                g.fetch_sub(count, Ordering::AcqRel);
            }
            if let Some(ref s) = self.sender_counter {
                s.fetch_sub(count, Ordering::AcqRel);
            }
        }
    }
}

#[derive(Debug)]
struct QueuedMsg {
    msg: BinderMsg,
    fds: TrackedBinderFds,
    sync_caller: Option<ReplyTarget>,
}

impl QueuedMsg {
    fn into_msg(mut self) -> BinderMsg {
        let fds = self.fds.take_fds();
        let mut msg = self.msg;
        msg.fds = fds;
        msg
    }
}

#[derive(Debug)]
struct BinderNode {
    #[allow(dead_code)]
    id: u64,
    owner_client_id: u64,
    owner_vpid: i32,
    binder_ptr: u64,
    cookie: u64,
    strong_refs: u32,
    weak_refs: u32,
    has_strong_ref: bool,
    has_weak_ref: bool,
    /// True once `owner_client_id` has closed/crashed (Linux `node->proc == NULL`).
    /// Dead nodes stay in `dom.nodes` while any living client still holds a
    /// handle to them so passing a dead `BINDER_TYPE_HANDLE` inside a parcel to
    /// a living server succeeds instead of failing with `-ENOENT`/`BR_DEAD_REPLY`.
    dead: bool,
    /// Per-node `TF_ONE_WAY` FIFO serialization state matching Linux
    /// `binder_node.has_async_transaction` / `binder_node.async_todo`.
    has_async_transaction: bool,
    active_async_token: u64,
    async_todo: VecDeque<QueuedMsg>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct DeathSubscription {
    subscriber_client_id: u64,
    handle: u32,
    cookie: u64,
}

#[derive(Default)]
struct BinderThread {
    is_looper: bool,
    is_registered_looper: bool,
    busy: bool,
    /// Set by `transact_v2` on `TF_ONE_WAY` sends so the immediate post-write
    /// `recv_v2` (while `BR_TRANSACTION_COMPLETE` is pending in `hl_container.c`)
    /// only delivers `direct_queue` / `RefNotify` and never steals unrelated
    /// `client.incoming` / `death_notifications` into the caller's `mIn` buffer.
    skip_proc_work_once: bool,
    pending_sync_replies: u32,
    reply_stack: Vec<ReplyTarget>,
    direct_queue: VecDeque<QueuedMsg>,
    /// Self-exported `BR_INCREFS` / `BR_ACQUIRE` refcount events generated by
    /// this thread's own `BC_TRANSACTION` / `BC_REPLY`. Kept per-thread so
    /// sibling looper threads cannot steal them before this thread drains them
    /// ahead of `BR_TRANSACTION_COMPLETE`.
    pending_ref_events: VecDeque<BinderRefEvent>,
}

struct BinderClient {
    vpid: i32,
    quota_owner: BinderQuotaOwner,
    max_threads: u32,
    requested_threads: u32,
    requested_threads_started: u32,
    wake: wc_unix_ipc::WakePipe,
    incoming: VecDeque<QueuedMsg>,
    death_notifications: VecDeque<u64>,
    /// Process-wide `BR_INCREFS` / `BR_ACQUIRE` events generated by remote
    /// clients referencing nodes owned by this client (deliverable to any thread).
    pending_ref_events: VecDeque<BinderRefEvent>,
    threads: BTreeMap<i32, BinderThread>,
    /// Maps handle (> 0) -> global node_id.
    handle_to_node: BTreeMap<u32, u64>,
    /// Reverse map node_id -> handle for deduplicating handle assignment.
    node_to_handle: BTreeMap<u64, u32>,
    /// Per-handle `(strong, weak)` reference counts tracked across parcel
    /// translations and `BC_INCREFS`/`BC_ACQUIRE`/`BC_RELEASE`/`BC_DECREFS`.
    handle_refs: BTreeMap<u32, (u32, u32)>,
    next_handle: u32,
    death_sub_count: usize,
    sent_queued_fds: Arc<AtomicUsize>,
}

impl BinderClient {
    /// Ensure `wake_read` is readable (`POLLIN`) for level-triggered `poll`/`epoll`
    /// without writing a redundant byte when already armed. Used by `sync_wake()`
    /// so an unconsumed message on another thread's `direct_queue` does not
    /// re-trigger edge-triggered `kqueue` (`EVFILT_READ | EV_CLEAR`) waiters.
    fn ensure_wake_armed(&self) {
        let mut entry = [wc_unix_ipc::PollEntry::new(
            self.wake.read_fd(),
            libc::POLLIN,
        )];
        if wc_unix_ipc::poll_fds(&mut entry, 0).is_err() || entry[0].revents & libc::POLLIN == 0 {
            let _ = self.wake.wake();
        }
    }

    /// Emit a fresh wakeup edge whenever new work is enqueued for this client.
    ///
    /// Always writes 1 byte to `wake_write` so edge-triggered `kqueue`
    /// (`EVFILT_READ | EV_CLEAR`) waiters wake immediately even when `wake_read`
    /// was already armed for another thread's `direct_queue`. If `FIONREAD`
    /// reports more than 1 byte queued after the write, drains `avail - 1` bytes
    /// so the pipe stays at exactly 1 byte (never drops to 0 for level-triggered
    /// `poll`/`epoll` and never fills the pipe buffer).
    fn signal_wake(&self) {
        if self.wake.wake().is_ok() {
            let mut avail: libc::c_int = 0;
            // SAFETY: FIONREAD writes one c_int to the supplied local slot.
            if unsafe { libc::ioctl(self.wake.read_fd().as_raw_fd(), libc::FIONREAD, &mut avail) }
                == 0
                && avail > 1
            {
                let to_drain = ((avail - 1) as usize).min(64);
                let mut drain = [0u8; 64];
                // SAFETY: The destination buffer is writable for the requested byte count.
                let _ = unsafe {
                    libc::read(
                        self.wake.read_fd().as_raw_fd(),
                        drain.as_mut_ptr().cast(),
                        to_drain,
                    )
                };
            }
        }
    }

    fn sync_wake(&self) {
        if self.has_any_pending_work() {
            self.ensure_wake_armed();
        } else {
            let _ = self.wake.drain();
        }
    }

    fn ensure_thread_mut(&mut self, vtid: i32) -> Result<&mut BinderThread, i32> {
        if !self.threads.contains_key(&vtid) && self.threads.len() >= MAX_THREADS_PER_CLIENT {
            return Err(-libc::ENOMEM);
        }
        Ok(self.threads.entry(vtid).or_default())
    }

    fn push_ref_event_bounded(queue: &mut VecDeque<BinderRefEvent>, ev: BinderRefEvent) {
        if queue.contains(&ev) {
            return;
        }
        if queue.len() < MAX_PENDING_REF_EVENTS {
            queue.push_back(ev);
        }
    }

    fn alloc_handle_for_node(&mut self, node_id: u64) -> Result<(u32, bool), i32> {
        if let Some(&h) = self.node_to_handle.get(&node_id) {
            return Ok((h, false));
        }
        if self.handle_to_node.len() >= MAX_HANDLES_PER_CLIENT {
            return Err(-libc::ENOMEM);
        }
        let h = self.next_handle;
        self.next_handle = self.next_handle.saturating_add(1);
        self.handle_to_node.insert(h, node_id);
        self.node_to_handle.insert(node_id, h);
        self.handle_refs.entry(h).or_insert((0, 0));
        Ok((h, true))
    }

    fn inc_handle_ref(&mut self, handle: u32, strong: bool) {
        let entry = self.handle_refs.entry(handle).or_insert((0, 0));
        if strong {
            entry.0 = entry.0.saturating_add(1);
        } else {
            entry.1 = entry.1.saturating_add(1);
        }
    }

    fn has_any_looper(&self) -> bool {
        self.threads.values().any(|t| t.is_looper)
    }

    fn idle_looper_count(&self) -> usize {
        self.threads
            .values()
            .filter(|t| t.is_looper && !t.busy)
            .count()
    }

    fn has_any_pending_work(&self) -> bool {
        !self.incoming.is_empty()
            || !self.death_notifications.is_empty()
            || !self.pending_ref_events.is_empty()
            || self
                .threads
                .values()
                .any(|t| !t.direct_queue.is_empty() || !t.pending_ref_events.is_empty())
    }

    fn queued_usage(&self) -> (usize, usize, usize) {
        let mut msgs = self.incoming.len();
        let mut bytes: usize = 0;
        let mut fds: usize = 0;
        for qm in &self.incoming {
            bytes = bytes
                .saturating_add(qm.msg.payload.len())
                .saturating_add(qm.msg.offsets.len().saturating_mul(8))
                .saturating_add(qm.msg.sg_buf.len());
            fds = fds.saturating_add(qm.fds.len());
        }
        for t in self.threads.values() {
            msgs = msgs.saturating_add(t.direct_queue.len());
            for qm in &t.direct_queue {
                bytes = bytes
                    .saturating_add(qm.msg.payload.len())
                    .saturating_add(qm.msg.offsets.len().saturating_mul(8))
                    .saturating_add(qm.msg.sg_buf.len());
                fds = fds.saturating_add(qm.fds.len());
            }
        }
        (msgs, bytes, fds)
    }
}

#[derive(Default)]
struct BinderDomainState {
    context_mgr_client: Option<u64>,
    ctx_mgr_has_async_transaction: bool,
    ctx_mgr_active_async_token: u64,
    ctx_mgr_async_todo: VecDeque<QueuedMsg>,
    virtual_media_client_id: Option<u64>,
    clients: BTreeMap<u64, BinderClient>,
    vpid_to_clients: BTreeMap<i32, Vec<u64>>,
    nodes: BTreeMap<u64, BinderNode>,
    owner_ptr_to_node: BTreeMap<(u64, u64), u64>,
    /// Keyed by target node owner's `client_id`.
    death_subs: BTreeMap<u64, BTreeSet<DeathSubscription>>,
    /// Maps active `async_token` -> `(owner_client_id, Option<node_id>)`, where
    /// `None` denotes the domain context manager (handle 0).
    active_async_tokens: BTreeMap<u64, (u64, Option<u64>)>,
    next_client_id: u64,
    next_node_id: u64,
    next_async_token: u64,
}

fn queue_usage(q: &VecDeque<QueuedMsg>) -> (usize, usize, usize) {
    let msgs = q.len();
    let mut bytes: usize = 0;
    let mut fds: usize = 0;
    for qm in q {
        bytes = bytes
            .saturating_add(qm.msg.payload.len())
            .saturating_add(qm.msg.offsets.len().saturating_mul(8))
            .saturating_add(qm.msg.sg_buf.len());
        fds = fds.saturating_add(qm.fds.len());
    }
    (msgs, bytes, fds)
}

impl BinderDomainState {
    fn alloc_async_token(&mut self) -> u64 {
        self.next_async_token = self.next_async_token.wrapping_add(1);
        if self.next_async_token == 0 {
            self.next_async_token = 1;
        }
        self.next_async_token
    }

    fn client_queued_usage(&self, cid: u64) -> (usize, usize, usize) {
        let Some(client) = self.clients.get(&cid) else {
            return (0, 0, 0);
        };
        let (mut msgs, mut bytes, mut fds) = client.queued_usage();
        if self.context_mgr_client == Some(cid) {
            let (cm, cb, cf) = queue_usage(&self.ctx_mgr_async_todo);
            msgs = msgs.saturating_add(cm);
            bytes = bytes.saturating_add(cb);
            fds = fds.saturating_add(cf);
        }
        for node in self.nodes.values() {
            if node.owner_client_id == cid && !node.async_todo.is_empty() {
                let (nm, nb, nf) = queue_usage(&node.async_todo);
                msgs = msgs.saturating_add(nm);
                bytes = bytes.saturating_add(nb);
                fds = fds.saturating_add(nf);
            }
        }
        (msgs, bytes, fds)
    }

    fn is_virtual_client(&self, cid: u64) -> bool {
        self.virtual_media_client_id == Some(cid)
    }

    fn is_client_alive(&self, cid: u64) -> bool {
        self.clients.contains_key(&cid) || self.is_virtual_client(cid)
    }

    fn register_virtual_media_player_service(&mut self, mgr_cid: u64, mgr_vpid: i32) {
        let virt_cid = match self.virtual_media_client_id {
            Some(cid) => cid,
            None => {
                self.next_client_id = self.next_client_id.saturating_add(1);
                let cid = self.next_client_id;
                self.virtual_media_client_id = Some(cid);
                cid
            }
        };
        let Ok(node_id) = self.get_or_create_node(
            virt_cid,
            0,
            VIRTUAL_MEDIA_PLAYER_PTR,
            VIRTUAL_MEDIA_PLAYER_COOKIE,
        ) else {
            return;
        };
        let Some(mgr) = self.clients.get_mut(&mgr_cid) else {
            return;
        };
        let Ok((handle, _)) = mgr.alloc_handle_for_node(node_id) else {
            return;
        };
        mgr.inc_handle_ref(handle, true);
        let (payload, offsets) = build_add_service_parcel(MEDIA_PLAYER_SERVICE_NAME, handle);
        mgr.incoming.push_back(QueuedMsg {
            msg: BinderMsg {
                kind: BinderMsgKind::Transaction,
                is_reply: false,
                sender_vpid: mgr_vpid.max(1),
                sender_uid: VIRTUAL_MEDIA_PLAYER_UID,
                target_ptr: 0,
                cookie: 0,
                code: ISERVICE_MANAGER_ADD_SERVICE_TXN,
                flags: 0,
                payload,
                offsets,
                sg_buf: Vec::new(),
                fds: Vec::new(),
                has_more: false,
                spawn_looper: false,
                death_cookie: 0,
                async_token: 0,
                ref_events: Vec::new(),
            },
            fds: TrackedBinderFds::empty(),
            sync_caller: Some(ReplyTarget {
                client_id: virt_cid,
                vtid: 1,
            }),
        });
        mgr.signal_wake();
    }
    fn resolve_client(&self, client_id: u64, vpid: i32) -> Result<u64, i32> {
        if client_id != 0 {
            if self.clients.contains_key(&client_id) {
                return Ok(client_id);
            }
            return Err(-libc::EBADF);
        }
        let cid = self
            .vpid_to_clients
            .get(&vpid)
            .and_then(|list| list.last().copied())
            .ok_or(-libc::EBADF)?;
        if self.clients.contains_key(&cid) {
            Ok(cid)
        } else {
            Err(-libc::EBADF)
        }
    }

    fn get_or_create_node(
        &mut self,
        owner_client_id: u64,
        owner_vpid: i32,
        binder_ptr: u64,
        cookie: u64,
    ) -> Result<u64, i32> {
        let mut replacing_same_ptr = false;
        if let Some(&id) = self.owner_ptr_to_node.get(&(owner_client_id, binder_ptr)) {
            if let Some(existing) = self.nodes.get(&id)
                && !existing.dead
                && existing.cookie == cookie
            {
                return Ok(id);
            }
            if let Some(old) = self.nodes.get_mut(&id) {
                old.dead = true;
                old.has_async_transaction = false;
                if old.active_async_token != 0 {
                    self.active_async_tokens.remove(&old.active_async_token);
                    old.active_async_token = 0;
                }
                old.async_todo.clear();
            }
            replacing_same_ptr = true;
        }
        if !replacing_same_ptr {
            let owner_nodes = self
                .owner_ptr_to_node
                .range((owner_client_id, 0)..=(owner_client_id, u64::MAX))
                .count();
            if owner_nodes >= MAX_NODES_PER_CLIENT {
                return Err(-libc::ENOMEM);
            }
        }
        if self.nodes.len() >= MAX_NODES_PER_DOMAIN {
            self.nodes.retain(|node_id, node| {
                !node.dead
                    || self
                        .clients
                        .values()
                        .any(|c| c.node_to_handle.contains_key(node_id))
            });
            if self.nodes.len() >= MAX_NODES_PER_DOMAIN {
                return Err(-libc::ENOMEM);
            }
        }
        self.next_node_id += 1;
        let id = self.next_node_id;
        self.nodes.insert(
            id,
            BinderNode {
                id,
                owner_client_id,
                owner_vpid,
                binder_ptr,
                cookie,
                strong_refs: 0,
                weak_refs: 0,
                has_strong_ref: false,
                has_weak_ref: false,
                dead: false,
                has_async_transaction: false,
                active_async_token: 0,
                async_todo: VecDeque::new(),
            },
        );
        self.owner_ptr_to_node
            .insert((owner_client_id, binder_ptr), id);
        Ok(id)
    }

    fn note_node_ref(
        &mut self,
        node_id: u64,
        strong: bool,
        is_new_handle: bool,
        ref_notifs: &mut Vec<(u64, BinderRefEvent)>,
    ) {
        let Some(node) = self.nodes.get_mut(&node_id) else {
            return;
        };
        if strong {
            if is_new_handle {
                node.strong_refs = node.strong_refs.saturating_add(1);
            }
            if !node.has_weak_ref {
                node.has_weak_ref = true;
                ref_notifs.push((
                    node.owner_client_id,
                    BinderRefEvent {
                        binder_ptr: node.binder_ptr,
                        cookie: node.cookie,
                        strong: false,
                    },
                ));
            }
            if !node.has_strong_ref {
                node.has_strong_ref = true;
                ref_notifs.push((
                    node.owner_client_id,
                    BinderRefEvent {
                        binder_ptr: node.binder_ptr,
                        cookie: node.cookie,
                        strong: true,
                    },
                ));
            }
        } else {
            if is_new_handle {
                node.weak_refs = node.weak_refs.saturating_add(1);
            }
            if !node.has_weak_ref {
                node.has_weak_ref = true;
                ref_notifs.push((
                    node.owner_client_id,
                    BinderRefEvent {
                        binder_ptr: node.binder_ptr,
                        cookie: node.cookie,
                        strong: false,
                    },
                ));
            }
        }
    }

    /// Walk the synchronous transaction call stack starting from
    /// `(sender_cid, sender_vtid)` to see if `dst_cid` is an ancestor waiting
    /// for a reply. Routing the nested callback directly to that thread matches
    /// Linux Binder affinity and avoids deadlocks on A -> B -> A callbacks.
    fn find_nested_target_thread(
        &self,
        sender_cid: u64,
        sender_vtid: i32,
        dst_cid: u64,
    ) -> Option<i32> {
        if sender_cid == dst_cid {
            return Some(sender_vtid);
        }
        let mut cur_cid = sender_cid;
        let mut cur_vtid = sender_vtid;
        for _ in 0..32 {
            let client = self.clients.get(&cur_cid)?;
            let thread = client.threads.get(&cur_vtid)?;
            let caller = *thread.reply_stack.last()?;
            if caller.client_id == dst_cid {
                let waiting = self
                    .clients
                    .get(&dst_cid)
                    .and_then(|c| c.threads.get(&caller.vtid))
                    .is_some_and(|t| t.pending_sync_replies > 0);
                if waiting {
                    return Some(caller.vtid);
                }
                return None;
            }
            cur_cid = caller.client_id;
            cur_vtid = caller.vtid;
        }
        None
    }
}

#[inline]
fn align8(n: usize) -> Option<usize> {
    n.checked_add(7).map(|v| v & !7)
}

#[cfg(test)]
fn make_nonblock_pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    crate::drm::create_nonblock_pipe()
}

pub struct BinderBroker {
    domains: BTreeMap<BinderDomain, BinderDomainState>,
    enable_android_media_stub: bool,
    total_queued_fds: Arc<AtomicUsize>,
    client_budget: Arc<Mutex<BinderClientBudget>>,
}

impl Default for BinderBroker {
    fn default() -> Self {
        Self::with_fd_budget(Arc::new(AtomicUsize::new(0)))
    }
}

impl BinderBroker {
    /// Construct a Binder broker sharing a global queued-FD budget across
    /// all three Binder domains (`/dev/binder`, `/dev/hwbinder`, `/dev/vndbinder`).
    pub fn with_fd_budget(total_queued_fds: Arc<AtomicUsize>) -> Self {
        Self::with_budgets(total_queued_fds, Arc::new(Mutex::new(BinderClientBudget::default())))
    }

    /// Construct a Binder broker sharing both global queued-FD and client-slot
    /// budgets across all three Binder domains.
    pub fn with_budgets(
        total_queued_fds: Arc<AtomicUsize>,
        client_budget: Arc<Mutex<BinderClientBudget>>,
    ) -> Self {
        Self {
            domains: BTreeMap::new(),
            enable_android_media_stub: false,
            total_queued_fds,
            client_budget,
        }
    }

    /// Return the current global queued FD count tracked by this broker's budget.
    pub fn total_queued_fds(&self) -> usize {
        self.total_queued_fds.load(Ordering::Acquire)
    }
    /// Enable the built-in pure-Rust virtual `media.player` (`IMediaPlayerService`)
    /// responder on `BinderDomain::Binder`. When `servicemanager` becomes context
    /// manager (or immediately if it already has), the broker registers `media.player`
    /// via `IServiceManager::addService` and serves all transactions to it inline.
    pub fn enable_android_media_stub(&mut self) {
        self.enable_android_media_stub = true;
        if let Some(dom) = self.domains.get_mut(&BinderDomain::Binder)
            && let Some(mgr_cid) = dom.context_mgr_client
            && let Some(mgr_vpid) = dom.clients.get(&mgr_cid).map(|c| c.vpid)
        {
            dom.register_virtual_media_player_service(mgr_cid, mgr_vpid);
        }
    }
    /// Open a binder domain for `vpid`, allocating a unique `client_id` so
    /// duplicate opens of `/dev/*binder` in the same process never clobber
    /// each other. Returns `(client_id, wake_read_fd)`.
    pub fn open_client(&mut self, domain: BinderDomain, vpid: i32) -> Result<(u64, OwnedFd), i32> {
        self.open_client_with_owner(domain, vpid, BinderQuotaOwner::Privileged)
    }

    /// Open a binder domain for `vpid` under `quota_owner`, reserving
    /// `ROOT_RESERVED_BINDER_CLIENTS` slots for privileged callers and
    /// enforcing `MAX_UNPRIV_BINDER_CLIENTS_PER_OWNER` per unprivileged UID.
    pub fn open_client_with_owner(
        &mut self,
        domain: BinderDomain,
        vpid: i32,
        quota_owner: BinderQuotaOwner,
    ) -> Result<(u64, OwnedFd), i32> {
        #[cfg(not(test))]
        install_sigusr1_dump_handler();
        self.client_budget
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .try_reserve(quota_owner)?;
        let wake = match wc_unix_ipc::WakePipe::new() {
            Ok(w) => w,
            Err(e) => {
                self.client_budget
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .release(quota_owner);
                return Err(-e.raw_os_error().unwrap_or(libc::EMFILE));
            }
        };
        let rfd = match wc_unix_ipc::dup_cloexec(wake.read_fd()) {
            Ok(fd) => fd,
            Err(e) => {
                self.client_budget
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .release(quota_owner);
                return Err(-e.raw_os_error().unwrap_or(libc::EMFILE));
            }
        };
        let dom = self.domains.entry(domain).or_default();
        dom.next_client_id = dom.next_client_id.saturating_add(1);
        let client_id = dom.next_client_id;
        dom.clients.insert(
            client_id,
            BinderClient {
                vpid,
                quota_owner,
                max_threads: 15,
                requested_threads: 0,
                requested_threads_started: 0,
                wake,
                incoming: VecDeque::new(),
                death_notifications: VecDeque::new(),
                pending_ref_events: VecDeque::new(),
                threads: BTreeMap::new(),
                handle_to_node: BTreeMap::new(),
                node_to_handle: BTreeMap::new(),
                handle_refs: BTreeMap::new(),
                next_handle: 1,
                death_sub_count: 0,
                sent_queued_fds: Arc::new(AtomicUsize::new(0)),
            },
        );
        dom.vpid_to_clients.entry(vpid).or_default().push(client_id);
        Ok((client_id, rfd))
    }

    /// Legacy v1 open keyed by `vpid`. Returns the readable wake pipe fd.
    pub fn open(&mut self, domain: BinderDomain, vpid: i32) -> Result<OwnedFd, i32> {
        self.open_client(domain, vpid).map(|(_, rfd)| rfd)
    }

    /// Returns `true` if `client_id` currently exists in `domain`.
    pub fn has_client(&self, domain: BinderDomain, client_id: u64) -> bool {
        self.domains
            .get(&domain)
            .is_some_and(|dom| dom.clients.contains_key(&client_id))
    }

    /// Returns `true` if any live client is registered for `vpid` in `domain`.
    pub fn has_any_client_for_vpid(&self, domain: BinderDomain, vpid: i32) -> bool {
        self.domains.get(&domain).is_some_and(|dom| {
            dom.vpid_to_clients
                .get(&vpid)
                .is_some_and(|list| list.iter().any(|cid| dom.clients.contains_key(cid)))
        })
    }

    /// Close a specific open binder client by `client_id`, delivering
    /// `BR_DEAD_REPLY` to pending synchronous callers and `BR_DEAD_BINDER` to
    /// all death-notification subscribers.
    pub fn close_client(&mut self, domain: BinderDomain, client_id: u64) {
        let Some(dom) = self.domains.get_mut(&domain) else {
            return;
        };
        let Some(removed) = dom.clients.remove(&client_id) else {
            return;
        };
        self.client_budget
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .release(removed.quota_owner);

        if let Some(list) = dom.vpid_to_clients.get_mut(&removed.vpid) {
            list.retain(|&id| id != client_id);
            if list.is_empty() {
                dom.vpid_to_clients.remove(&removed.vpid);
            }
        }
        if dom.context_mgr_client == Some(client_id) {
            dom.context_mgr_client = None;
            dom.ctx_mgr_has_async_transaction = false;
            if dom.ctx_mgr_active_async_token != 0 {
                dom.active_async_tokens
                    .remove(&dom.ctx_mgr_active_async_token);
                dom.ctx_mgr_active_async_token = 0;
            }
            dom.ctx_mgr_async_todo.clear();
        }

        // Collect all synchronous callers awaiting replies from this dead client
        // (both in-flight on threads and still queued in incoming/direct queues).
        let mut waiters: Vec<ReplyTarget> = Vec::new();
        for thread in removed.threads.values() {
            waiters.extend_from_slice(&thread.reply_stack);
            for qm in &thread.direct_queue {
                if let Some(caller) = qm.sync_caller {
                    waiters.push(caller);
                }
            }
        }
        for qm in &removed.incoming {
            if let Some(caller) = qm.sync_caller {
                waiters.push(caller);
            }
        }
        for waiter in waiters {
            if let Some(w) = dom.clients.get_mut(&waiter.client_id)
                && let Some(wt) = w.threads.get_mut(&waiter.vtid)
                && wt.pending_sync_replies > 0
            {
                wt.direct_queue.push_back(QueuedMsg {
                    msg: BinderMsg::dead_reply(removed.vpid),
                    fds: TrackedBinderFds::empty(),
                    sync_caller: None,
                });
                w.signal_wake();
            }
        }

        // Release refcounts held by this client on remote nodes.
        for &node_id in removed.handle_to_node.values() {
            if let Some(node) = dom.nodes.get_mut(&node_id) {
                node.strong_refs = node.strong_refs.saturating_sub(1);
                node.weak_refs = node.weak_refs.saturating_sub(1);
            }
        }

        // Mark nodes owned by this client as dead (matching Linux `binder_dead_nodes`
        // where `node->proc = NULL`), detach them from `owner_ptr_to_node`, drain any
        // queued `async_todo` transactions (reclaiming their inflight FDs via RAII),
        // and only garbage-collect dead nodes once no living client holds a handle to them.
        dom.owner_ptr_to_node
            .retain(|&(owner, _), _| owner != client_id);
        for node in dom.nodes.values_mut() {
            if node.owner_client_id == client_id {
                node.dead = true;
                node.has_async_transaction = false;
                node.active_async_token = 0;
                node.async_todo.clear();
            }
        }
        dom.active_async_tokens
            .retain(|_, (owner_cid, _)| *owner_cid != client_id);
        dom.nodes.retain(|node_id, node| {
            !node.dead
                || dom
                    .clients
                    .values()
                    .any(|c| c.node_to_handle.contains_key(node_id))
        });

        // Remove subscriptions registered BY this client.
        for subs in dom.death_subs.values_mut() {
            subs.retain(|s| s.subscriber_client_id != client_id);
        }
        dom.death_subs.retain(|_, subs| !subs.is_empty());

        // Deliver BR_DEAD_BINDER to all subscribers watching this client's nodes.
        if let Some(subs) = dom.death_subs.remove(&client_id) {
            for sub in subs {
                if let Some(subscriber) = dom.clients.get_mut(&sub.subscriber_client_id) {
                    subscriber.death_sub_count = subscriber.death_sub_count.saturating_sub(1);
                    if subscriber.death_notifications.len() < MAX_DEATH_SUBS_PER_CLIENT {
                        subscriber.death_notifications.push_back(sub.cookie);
                    }
                    subscriber.signal_wake();
                }
            }
        }
    }

    /// Legacy v1 close: closes the most recently opened client for `vpid` in `domain`.
    pub fn close(&mut self, domain: BinderDomain, vpid: i32) {
        let cid = self
            .domains
            .get(&domain)
            .and_then(|dom| dom.vpid_to_clients.get(&vpid))
            .and_then(|list| list.last().copied());
        if let Some(client_id) = cid {
            self.close_client(domain, client_id);
        }
    }

    pub fn close_all_for_vpid(&mut self, vpid: i32) {
        for domain in [
            BinderDomain::Binder,
            BinderDomain::HwBinder,
            BinderDomain::VndBinder,
        ] {
            let cids: Vec<u64> = self
                .domains
                .get(&domain)
                .and_then(|dom| dom.vpid_to_clients.get(&vpid))
                .cloned()
                .unwrap_or_default();
            for cid in cids {
                self.close_client(domain, cid);
            }
        }
    }

    pub fn set_max_threads_client(
        &mut self,
        domain: BinderDomain,
        client_id: u64,
        vpid: i32,
        max_threads: u32,
    ) -> Result<(), i32> {
        let dom = self.domains.get_mut(&domain).ok_or(-libc::EBADF)?;
        let cid = dom.resolve_client(client_id, vpid)?;
        let c = dom.clients.get_mut(&cid).ok_or(-libc::EBADF)?;
        c.max_threads = max_threads;
        Ok(())
    }

    pub fn set_max_threads(
        &mut self,
        domain: BinderDomain,
        vpid: i32,
        max_threads: u32,
    ) -> Result<(), i32> {
        self.set_max_threads_client(domain, 0, vpid, max_threads)
    }

    pub fn set_context_mgr_client(
        &mut self,
        domain: BinderDomain,
        client_id: u64,
        vpid: i32,
    ) -> Result<(), i32> {
        let dom = self.domains.get_mut(&domain).ok_or(-libc::EBADF)?;
        let cid = dom.resolve_client(client_id, vpid)?;
        if dom.context_mgr_client.is_some() && dom.context_mgr_client != Some(cid) {
            return Err(-libc::EBUSY);
        }
        let is_new_mgr = dom.context_mgr_client != Some(cid);
        dom.context_mgr_client = Some(cid);
        if is_new_mgr && domain == BinderDomain::Binder && self.enable_android_media_stub {
            let mgr_vpid = dom.clients.get(&cid).map(|c| c.vpid).unwrap_or(vpid);
            dom.register_virtual_media_player_service(cid, mgr_vpid);
        }
        Ok(())
    }

    pub fn set_context_mgr(&mut self, domain: BinderDomain, vpid: i32) -> Result<(), i32> {
        self.set_context_mgr_client(domain, 0, vpid)
    }

    /// Track looper lifecycle (`BC_ENTER_LOOPER`, `BC_REGISTER_LOOPER`,
    /// `BC_EXIT_LOOPER`, `BINDER_THREAD_EXIT`) for `(client_id, vtid)`.
    pub fn looper_ctl(
        &mut self,
        domain: BinderDomain,
        client_id: u64,
        vpid: i32,
        vtid: i32,
        op: BinderLooperOp,
    ) -> Result<(), i32> {
        let dom = self.domains.get_mut(&domain).ok_or(-libc::EBADF)?;
        let cid = dom.resolve_client(client_id, vpid)?;
        match op {
            BinderLooperOp::Enter => {
                let c = dom.clients.get_mut(&cid).ok_or(-libc::EBADF)?;
                let t = c.ensure_thread_mut(vtid)?;
                t.is_looper = true;
                t.busy = !t.reply_stack.is_empty();
            }
            BinderLooperOp::Register => {
                let c = dom.clients.get_mut(&cid).ok_or(-libc::EBADF)?;
                if !c.threads.contains_key(&vtid) && c.threads.len() >= MAX_THREADS_PER_CLIENT {
                    return Err(-libc::ENOMEM);
                }
                let was_reg = c
                    .threads
                    .get(&vtid)
                    .is_some_and(|t| t.is_registered_looper);
                if !was_reg {
                    c.requested_threads = c.requested_threads.saturating_sub(1);
                    c.requested_threads_started = c.requested_threads_started.saturating_add(1);
                }
                let t = c.threads.entry(vtid).or_default();
                t.is_looper = true;
                t.is_registered_looper = true;
                t.busy = !t.reply_stack.is_empty();
            }
            BinderLooperOp::Exit => {
                let c = dom.clients.get_mut(&cid).ok_or(-libc::EBADF)?;
                let mut dec_started = false;
                if let Some(t) = c.threads.get_mut(&vtid) {
                    if t.is_registered_looper {
                        t.is_registered_looper = false;
                        dec_started = true;
                    }
                    t.is_looper = false;
                    t.busy = !t.reply_stack.is_empty();
                }
                if dec_started {
                    c.requested_threads_started = c.requested_threads_started.saturating_sub(1);
                }
            }
            BinderLooperOp::ThreadExit => {
                let (dead_vpid, waiters) = {
                    let c = dom.clients.get_mut(&cid).ok_or(-libc::EBADF)?;
                    let mut waiters = Vec::new();
                    let mut moved_refs = false;
                    if let Some(t) = c.threads.remove(&vtid) {
                        if t.is_registered_looper {
                            c.requested_threads_started =
                                c.requested_threads_started.saturating_sub(1);
                        }
                        waiters.extend_from_slice(&t.reply_stack);
                        for qm in &t.direct_queue {
                            if let Some(caller) = qm.sync_caller {
                                waiters.push(caller);
                            }
                        }
                        if !t.pending_ref_events.is_empty() {
                            for ev in t.pending_ref_events {
                                BinderClient::push_ref_event_bounded(&mut c.pending_ref_events, ev);
                            }
                            moved_refs = true;
                        }
                    }
                    if moved_refs {
                        c.signal_wake();
                    } else {
                        c.sync_wake();
                    }
                    (c.vpid, waiters)
                };
                for waiter in waiters {
                    if let Some(w) = dom.clients.get_mut(&waiter.client_id)
                        && let Some(wt) = w.threads.get_mut(&waiter.vtid)
                        && wt.pending_sync_replies > 0
                    {
                        wt.direct_queue.push_back(QueuedMsg {
                            msg: BinderMsg::dead_reply(dead_vpid),
                            fds: TrackedBinderFds::empty(),
                            sync_caller: None,
                        });
                        w.signal_wake();
                    }
                }
            }
        }
        Ok(())
    }

    /// Subscribe to `BR_DEAD_BINDER { cookie }` when the owner of `handle`
    /// closes or crashes. If the target is already dead, enqueues
    /// `BR_DEAD_BINDER` immediately.
    pub fn request_death_notification(
        &mut self,
        domain: BinderDomain,
        client_id: u64,
        vpid: i32,
        handle: u32,
        cookie: u64,
    ) -> Result<(), i32> {
        let dom = self.domains.get_mut(&domain).ok_or(-libc::EBADF)?;
        let sub_cid = dom.resolve_client(client_id, vpid)?;

        let owner_cid_opt = if handle == 0 {
            dom.context_mgr_client
                .filter(|cid| dom.clients.contains_key(cid))
        } else {
            let node_id = dom
                .clients
                .get(&sub_cid)
                .and_then(|c| c.handle_to_node.get(&handle).copied())
                .ok_or(-libc::EINVAL)?;
            dom.nodes
                .get(&node_id)
                .filter(|n| !n.dead)
                .map(|n| n.owner_client_id)
                .filter(|cid| dom.is_client_alive(*cid))
        };

        if let Some(owner_cid) = owner_cid_opt {
            let sub = DeathSubscription {
                subscriber_client_id: sub_cid,
                handle,
                cookie,
            };
            let already_present = dom
                .death_subs
                .get(&owner_cid)
                .is_some_and(|subs| subs.contains(&sub));
            if !already_present {
                let current_count = dom
                    .clients
                    .get(&sub_cid)
                    .map_or(MAX_DEATH_SUBS_PER_CLIENT, |c| c.death_sub_count);
                if current_count >= MAX_DEATH_SUBS_PER_CLIENT {
                    return Err(-libc::ENOMEM);
                }
                dom.death_subs.entry(owner_cid).or_default().insert(sub);
                if let Some(sub_client) = dom.clients.get_mut(&sub_cid) {
                    sub_client.death_sub_count = sub_client.death_sub_count.saturating_add(1);
                }
            }
        } else if let Some(sub_client) = dom.clients.get_mut(&sub_cid) {
            // Target node/process is already dead -> deliver BR_DEAD_BINDER immediately.
            if sub_client.death_notifications.len() >= MAX_DEATH_SUBS_PER_CLIENT {
                return Err(-libc::ENOMEM);
            }
            sub_client.death_notifications.push_back(cookie);
            sub_client.signal_wake();
        }
        Ok(())
    }

    /// Remove a previously registered death notification subscription.
    pub fn clear_death_notification(
        &mut self,
        domain: BinderDomain,
        client_id: u64,
        vpid: i32,
        handle: u32,
        cookie: u64,
    ) -> Result<(), i32> {
        let dom = self.domains.get_mut(&domain).ok_or(-libc::EBADF)?;
        let sub_cid = dom.resolve_client(client_id, vpid)?;
        let target = DeathSubscription {
            subscriber_client_id: sub_cid,
            handle,
            cookie,
        };
        let mut removed_count = 0usize;
        for subs in dom.death_subs.values_mut() {
            if subs.remove(&target) {
                removed_count += 1;
            }
        }
        dom.death_subs.retain(|_, subs| !subs.is_empty());
        if let Some(sub_client) = dom.clients.get_mut(&sub_cid) {
            sub_client.death_sub_count = sub_client.death_sub_count.saturating_sub(removed_count);
            sub_client.death_notifications.retain(|&c| c != cookie);
            sub_client.sync_wake();
        }
        Ok(())
    }

    /// Translate binder objects in `payload` at `offsets` (plus embedded
    /// `BINDER_TYPE_FDA` slots inside `sg_buf`) from `sender_cid` into
    /// `dst_cid`'s handle/node space.
    #[allow(clippy::too_many_arguments)]
    fn translate_objects(
        dom: &mut BinderDomainState,
        sender_cid: u64,
        sender_vtid: i32,
        dst_cid: u64,
        payload: &mut [u8],
        offsets: &[u64],
        sg_buf: &mut [u8],
        fds_count: usize,
    ) -> Result<(), i32> {
        if offsets.len() > MAX_BINDER_OFFSETS {
            return Err(-libc::EINVAL);
        }
        // Pass 1: validate alignment, bounds, and non-overlap of every object
        // span BEFORE performing any in-place translation or handle allocation.
        let mut spans: Vec<(usize, usize)> = Vec::with_capacity(offsets.len());
        for &off_u64 in offsets {
            let off = usize::try_from(off_u64).map_err(|_| -libc::EINVAL)?;
            if !off.is_multiple_of(std::mem::align_of::<u32>()) {
                return Err(-libc::EINVAL);
            }
            if off.checked_add(4).is_none_or(|end| end > payload.len()) {
                return Err(-libc::EINVAL);
            }
            let obj_type = u32::from_le_bytes(
                payload[off..off + 4]
                    .try_into()
                    .map_err(|_| -libc::EINVAL)?,
            );
            let obj_size = match obj_type {
                BINDER_TYPE_BINDER
                | BINDER_TYPE_WEAK_BINDER
                | BINDER_TYPE_HANDLE
                | BINDER_TYPE_WEAK_HANDLE
                | BINDER_TYPE_FD => FLAT_BINDER_OBJ_SIZE,
                BINDER_TYPE_PTR => BINDER_BUFFER_OBJ_SIZE,
                BINDER_TYPE_FDA => BINDER_FD_ARRAY_OBJ_SIZE,
                _ => 4,
            };
            let end = off.checked_add(obj_size).ok_or(-libc::EINVAL)?;
            if end > payload.len() {
                return Err(-libc::EINVAL);
            }
            spans.push((off, end));
        }
        spans.sort_unstable_by_key(|&(start, _)| start);
        for pair in spans.windows(2) {
            if pair[0].1 > pair[1].0 {
                return Err(-libc::EINVAL);
            }
        }

        // Pass 1b: full read-only validation of ALL objects (handles, FD counts,
        // scatter-gather buffer spans, parent references) BEFORE mutating any
        // node, handle table, payload, or sg_buf so partial failures never leak
        // nodes or handles.
        if !dom.clients.contains_key(&sender_cid) {
            return Err(-libc::EBADF);
        }
        if !dom.clients.contains_key(&dst_cid) {
            return Err(-libc::ENOENT);
        }
        {
            let mut sim_fd_index: usize = 0;
            let mut sim_sg_cursor: usize = 0;
            let mut sim_ptr_spans: BTreeMap<usize, (usize, usize)> = BTreeMap::new();
            for (idx, &off_u64) in offsets.iter().enumerate() {
                let off = usize::try_from(off_u64).map_err(|_| -libc::EINVAL)?;
                let obj_type = u32::from_le_bytes(
                    payload[off..off + 4]
                        .try_into()
                        .map_err(|_| -libc::EINVAL)?,
                );
                match obj_type {
                    BINDER_TYPE_HANDLE | BINDER_TYPE_WEAK_HANDLE => {
                        let val_u64 = u64::from_le_bytes(
                            payload[off + 8..off + 16]
                                .try_into()
                                .map_err(|_| -libc::EINVAL)?,
                        );
                        let handle = val_u64 as u32;
                        if handle != 0 {
                            let node_id = dom
                                .clients
                                .get(&sender_cid)
                                .and_then(|c| c.handle_to_node.get(&handle).copied())
                                .ok_or(-libc::EINVAL)?;
                            if !dom.nodes.contains_key(&node_id) {
                                return Err(-libc::EINVAL);
                            }
                        }
                    }
                    BINDER_TYPE_FD => {
                        if sim_fd_index >= fds_count {
                            return Err(-libc::EINVAL);
                        }
                        sim_fd_index = sim_fd_index.checked_add(1).ok_or(-libc::EINVAL)?;
                    }
                    BINDER_TYPE_PTR => {
                        let buf_flags = u32::from_le_bytes(
                            payload[off + 4..off + 8]
                                .try_into()
                                .map_err(|_| -libc::EINVAL)?,
                        );
                        let length = usize::try_from(u64::from_le_bytes(
                            payload[off + 16..off + 24]
                                .try_into()
                                .map_err(|_| -libc::EINVAL)?,
                        ))
                        .map_err(|_| -libc::EINVAL)?;
                        let parent = usize::try_from(u64::from_le_bytes(
                            payload[off + 24..off + 32]
                                .try_into()
                                .map_err(|_| -libc::EINVAL)?,
                        ))
                        .map_err(|_| -libc::EINVAL)?;
                        let parent_offset = usize::try_from(u64::from_le_bytes(
                            payload[off + 32..off + 40]
                                .try_into()
                                .map_err(|_| -libc::EINVAL)?,
                        ))
                        .map_err(|_| -libc::EINVAL)?;

                        let sg_off = align8(sim_sg_cursor).ok_or(-libc::EINVAL)?;
                        let sg_end = sg_off.checked_add(length).ok_or(-libc::EINVAL)?;
                        if sg_end > sg_buf.len() {
                            return Err(-libc::EINVAL);
                        }
                        if (buf_flags & BINDER_BUFFER_FLAG_HAS_PARENT) != 0 {
                            let &(_, parent_len) =
                                sim_ptr_spans.get(&parent).ok_or(-libc::EINVAL)?;
                            if parent_offset
                                .checked_add(8)
                                .is_none_or(|end| end > parent_len)
                            {
                                return Err(-libc::EINVAL);
                            }
                        }
                        sim_ptr_spans.insert(idx, (sg_off, length));
                        sim_sg_cursor = sg_end;
                    }
                    BINDER_TYPE_FDA => {
                        let num_fds = usize::try_from(u64::from_le_bytes(
                            payload[off + 8..off + 16]
                                .try_into()
                                .map_err(|_| -libc::EINVAL)?,
                        ))
                        .map_err(|_| -libc::EINVAL)?;
                        let parent = usize::try_from(u64::from_le_bytes(
                            payload[off + 16..off + 24]
                                .try_into()
                                .map_err(|_| -libc::EINVAL)?,
                        ))
                        .map_err(|_| -libc::EINVAL)?;
                        let parent_offset = usize::try_from(u64::from_le_bytes(
                            payload[off + 24..off + 32]
                                .try_into()
                                .map_err(|_| -libc::EINVAL)?,
                        ))
                        .map_err(|_| -libc::EINVAL)?;

                        let &(_, parent_len) =
                            sim_ptr_spans.get(&parent).ok_or(-libc::EINVAL)?;
                        let fd_bytes = num_fds.checked_mul(4).ok_or(-libc::EINVAL)?;
                        if parent_offset
                            .checked_add(fd_bytes)
                            .is_none_or(|end| end > parent_len)
                        {
                            return Err(-libc::EINVAL);
                        }
                        let next_fd_idx = sim_fd_index.checked_add(num_fds).ok_or(-libc::EINVAL)?;
                        if next_fd_idx > fds_count {
                            return Err(-libc::EINVAL);
                        }
                        sim_fd_index = next_fd_idx;
                    }
                    _ => {}
                }
            }
        }

        let mut fd_index: u32 = 0;
        let mut sg_cursor: usize = 0;
        let mut ptr_spans: BTreeMap<usize, (usize, usize)> = BTreeMap::new();
        let mut pending_refs: Vec<(u64, bool, bool)> = Vec::new();

        for (idx, &off_u64) in offsets.iter().enumerate() {
            let off = usize::try_from(off_u64).map_err(|_| -libc::EINVAL)?;
            let obj_type = u32::from_le_bytes(
                payload[off..off + 4]
                    .try_into()
                    .map_err(|_| -libc::EINVAL)?,
            );

            match obj_type {
                BINDER_TYPE_BINDER | BINDER_TYPE_WEAK_BINDER => {
                    if off
                        .checked_add(FLAT_BINDER_OBJ_SIZE)
                        .is_none_or(|end| end > payload.len())
                    {
                        return Err(-libc::EINVAL);
                    }
                    let val_u64 = u64::from_le_bytes(
                        payload[off + 8..off + 16]
                            .try_into()
                            .map_err(|_| -libc::EINVAL)?,
                    );
                    let cookie = u64::from_le_bytes(
                        payload[off + 16..off + 24]
                            .try_into()
                            .map_err(|_| -libc::EINVAL)?,
                    );
                    if val_u64 == 0 && cookie == 0 {
                        // Null flat_binder_object: leave untouched so receiver sees null.
                        continue;
                    }
                    let sender_vpid = dom.clients.get(&sender_cid).ok_or(-libc::EBADF)?.vpid;
                    let node_id =
                        dom.get_or_create_node(sender_cid, sender_vpid, val_u64, cookie)?;
                    if dst_cid != sender_cid {
                        let dst = dom.clients.get_mut(&dst_cid).ok_or(-libc::ENOENT)?;
                        let (handle, is_new) = dst.alloc_handle_for_node(node_id)?;
                        let strong = obj_type == BINDER_TYPE_BINDER;
                        dst.inc_handle_ref(handle, strong);
                        pending_refs.push((node_id, strong, is_new));
                        let new_type = if strong {
                            BINDER_TYPE_HANDLE
                        } else {
                            BINDER_TYPE_WEAK_HANDLE
                        };
                        payload[off..off + 4].copy_from_slice(&new_type.to_le_bytes());
                        payload[off + 8..off + 16].copy_from_slice(&(handle as u64).to_le_bytes());
                        payload[off + 16..off + 24].copy_from_slice(&0u64.to_le_bytes());
                    }
                }
                BINDER_TYPE_HANDLE | BINDER_TYPE_WEAK_HANDLE => {
                    if off
                        .checked_add(FLAT_BINDER_OBJ_SIZE)
                        .is_none_or(|end| end > payload.len())
                    {
                        return Err(-libc::EINVAL);
                    }
                    let val_u64 = u64::from_le_bytes(
                        payload[off + 8..off + 16]
                            .try_into()
                            .map_err(|_| -libc::EINVAL)?,
                    );
                    let handle = val_u64 as u32;
                    let strong = obj_type == BINDER_TYPE_HANDLE;
                    if handle == 0 {
                        if dom.context_mgr_client == Some(dst_cid) {
                            let new_type = if strong {
                                BINDER_TYPE_BINDER
                            } else {
                                BINDER_TYPE_WEAK_BINDER
                            };
                            payload[off..off + 4].copy_from_slice(&new_type.to_le_bytes());
                            payload[off + 8..off + 16].copy_from_slice(&0u64.to_le_bytes());
                            payload[off + 16..off + 24].copy_from_slice(&0u64.to_le_bytes());
                        }
                    } else {
                        let node_id = dom
                            .clients
                            .get(&sender_cid)
                            .and_then(|c| c.handle_to_node.get(&handle).copied())
                            .ok_or(-libc::EINVAL)?;
                        let (node_dead, node_owner_cid, node_binder_ptr, node_cookie) = {
                            let node = dom.nodes.get(&node_id).ok_or(-libc::EINVAL)?;
                            (
                                node.dead,
                                node.owner_client_id,
                                node.binder_ptr,
                                node.cookie,
                            )
                        };
                        let owner_alive =
                            !node_dead && dom.is_client_alive(node_owner_cid);
                        if owner_alive && node_owner_cid == dst_cid {
                            let new_type = if strong {
                                BINDER_TYPE_BINDER
                            } else {
                                BINDER_TYPE_WEAK_BINDER
                            };
                            payload[off..off + 4].copy_from_slice(&new_type.to_le_bytes());
                            payload[off + 8..off + 16]
                                .copy_from_slice(&node_binder_ptr.to_le_bytes());
                            payload[off + 16..off + 24]
                                .copy_from_slice(&node_cookie.to_le_bytes());
                        } else {
                            // Living third-party node or dead node (`node.dead == true`):
                            // mint/reuse a handle in `dst_cid` so transactions to a living
                            // server carrying handles to a dead peer (e.g. InputWindowInfo
                            // tokens after systemui dies) succeed like Linux binder_translate_handle.
                            let dst = dom.clients.get_mut(&dst_cid).ok_or(-libc::ENOENT)?;
                            let (dst_handle, is_new) = dst.alloc_handle_for_node(node_id)?;
                            dst.inc_handle_ref(dst_handle, strong);
                            if owner_alive {
                                pending_refs.push((node_id, strong, is_new));
                            }
                            payload[off + 8..off + 16]
                                .copy_from_slice(&(dst_handle as u64).to_le_bytes());
                        }
                    }
                }
                BINDER_TYPE_FD => {
                    if off
                        .checked_add(FLAT_BINDER_OBJ_SIZE)
                        .is_none_or(|end| end > payload.len())
                    {
                        return Err(-libc::EINVAL);
                    }
                    if (fd_index as usize) >= fds_count {
                        return Err(-libc::EINVAL);
                    }
                    // Store sequential index into the accompanying `fds` Vec so the
                    // receiving `hl` process installs the SCM_RIGHTS fd into its
                    // guest fd table and patches this field with the new guest fd.
                    // Zero the upper 32 bits of `pad_binder` (matching Linux
                    // `binder_translate_fd`).
                    payload[off + 8..off + 16].copy_from_slice(&(fd_index as u64).to_le_bytes());
                    fd_index = fd_index.saturating_add(1);
                }
                BINDER_TYPE_PTR => {
                    if off
                        .checked_add(BINDER_BUFFER_OBJ_SIZE)
                        .is_none_or(|end| end > payload.len())
                    {
                        return Err(-libc::EINVAL);
                    }
                    let buf_flags = u32::from_le_bytes(
                        payload[off + 4..off + 8]
                            .try_into()
                            .map_err(|_| -libc::EINVAL)?,
                    );
                    let length = usize::try_from(u64::from_le_bytes(
                        payload[off + 16..off + 24]
                            .try_into()
                            .map_err(|_| -libc::EINVAL)?,
                    ))
                    .map_err(|_| -libc::EINVAL)?;
                    let parent = usize::try_from(u64::from_le_bytes(
                        payload[off + 24..off + 32]
                            .try_into()
                            .map_err(|_| -libc::EINVAL)?,
                    ))
                    .map_err(|_| -libc::EINVAL)?;
                    let parent_offset = usize::try_from(u64::from_le_bytes(
                        payload[off + 32..off + 40]
                            .try_into()
                            .map_err(|_| -libc::EINVAL)?,
                    ))
                    .map_err(|_| -libc::EINVAL)?;

                    let sg_off = align8(sg_cursor).ok_or(-libc::EINVAL)?;
                    let sg_end = sg_off.checked_add(length).ok_or(-libc::EINVAL)?;
                    if sg_end > sg_buf.len() {
                        return Err(-libc::EINVAL);
                    }
                    if (buf_flags & BINDER_BUFFER_FLAG_HAS_PARENT) != 0 {
                        let &(_, parent_len) = ptr_spans.get(&parent).ok_or(-libc::EINVAL)?;
                        if parent_offset
                            .checked_add(8)
                            .is_none_or(|end| end > parent_len)
                        {
                            return Err(-libc::EINVAL);
                        }
                    }
                    ptr_spans.insert(idx, (sg_off, length));
                    sg_cursor = sg_end;
                }
                BINDER_TYPE_FDA => {
                    if off
                        .checked_add(BINDER_FD_ARRAY_OBJ_SIZE)
                        .is_none_or(|end| end > payload.len())
                    {
                        return Err(-libc::EINVAL);
                    }
                    let num_fds = usize::try_from(u64::from_le_bytes(
                        payload[off + 8..off + 16]
                            .try_into()
                            .map_err(|_| -libc::EINVAL)?,
                    ))
                    .map_err(|_| -libc::EINVAL)?;
                    let parent = usize::try_from(u64::from_le_bytes(
                        payload[off + 16..off + 24]
                            .try_into()
                            .map_err(|_| -libc::EINVAL)?,
                    ))
                    .map_err(|_| -libc::EINVAL)?;
                    let parent_offset = usize::try_from(u64::from_le_bytes(
                        payload[off + 24..off + 32]
                            .try_into()
                            .map_err(|_| -libc::EINVAL)?,
                    ))
                    .map_err(|_| -libc::EINVAL)?;

                    let &(parent_sg_off, parent_len) =
                        ptr_spans.get(&parent).ok_or(-libc::EINVAL)?;
                    let fd_bytes = num_fds.checked_mul(4).ok_or(-libc::EINVAL)?;
                    if parent_offset
                        .checked_add(fd_bytes)
                        .is_none_or(|end| end > parent_len)
                    {
                        return Err(-libc::EINVAL);
                    }
                    if (fd_index as usize)
                        .checked_add(num_fds)
                        .is_none_or(|end| end > fds_count)
                    {
                        return Err(-libc::EINVAL);
                    }
                    for k in 0..num_fds {
                        let slot = parent_sg_off + parent_offset + k * 4;
                        sg_buf[slot..slot + 4].copy_from_slice(&fd_index.to_le_bytes());
                        fd_index = fd_index.saturating_add(1);
                    }
                }
                _ => {}
            }
        }

        // Enqueue BR_INCREFS / BR_ACQUIRE refcount notifications to owning processes
        // only after all objects in the transaction/reply translated cleanly.
        let mut ref_notifs: Vec<(u64, BinderRefEvent)> = Vec::new();
        for (node_id, strong, is_new) in pending_refs {
            dom.note_node_ref(node_id, strong, is_new, &mut ref_notifs);
        }
        for (owner_cid, ev) in ref_notifs {
            if let Some(owner) = dom.clients.get_mut(&owner_cid) {
                if owner_cid == sender_cid {
                    // Self-exported node ref events MUST go strictly to sender_vtid
                    // so sibling looper threads cannot steal them before sender_vtid
                    // receives BR_INCREFS / BR_ACQUIRE ahead of BR_TRANSACTION_COMPLETE.
                    if let Ok(t) = owner.ensure_thread_mut(sender_vtid) {
                        BinderClient::push_ref_event_bounded(&mut t.pending_ref_events, ev);
                    } else {
                        BinderClient::push_ref_event_bounded(&mut owner.pending_ref_events, ev);
                    }
                } else {
                    BinderClient::push_ref_event_bounded(&mut owner.pending_ref_events, ev);
                }
                owner.signal_wake();
            }
        }

        Ok(())
    }

    /// Format a human-readable snapshot of all Binder clients with in-flight
    /// synchronous calls (`pending_sync_replies > 0`), active `reply_stack`s,
    /// or non-empty `incoming` / `direct_queue` / `death_notifications` queues.
    pub fn dump_inflight(&self) -> String {
        let mut out = String::from("=== BinderBroker inflight dump ===\n");
        let mut any = false;
        for (domain, dom) in &self.domains {
            for (&cid, client) in &dom.clients {
                let has_inflight_thread = client.threads.values().any(|t| {
                    t.pending_sync_replies > 0
                        || !t.reply_stack.is_empty()
                        || !t.direct_queue.is_empty()
                        || !t.pending_ref_events.is_empty()
                });
                let has_client_queue = !client.incoming.is_empty()
                    || !client.death_notifications.is_empty()
                    || !client.pending_ref_events.is_empty();
                if !has_inflight_thread && !has_client_queue {
                    continue;
                }
                any = true;
                let loopers = client.threads.values().filter(|t| t.is_looper).count();
                let idle = client.idle_looper_count();
                let _ = writeln!(
                    out,
                    "  domain={domain:?} cid={cid} vpid={} loopers={loopers} (idle={idle}, max={}) incoming={} deaths={} refs={}",
                    client.vpid,
                    client.max_threads,
                    client.incoming.len(),
                    client.death_notifications.len(),
                    client.pending_ref_events.len(),
                );
                for (idx, qm) in client.incoming.iter().enumerate() {
                    let _ = writeln!(
                        out,
                        "    incoming[{idx}]: sender_vpid={} target_ptr=0x{:x} code={} flags=0x{:x} sync_caller={:?}",
                        qm.msg.sender_vpid,
                        qm.msg.target_ptr,
                        qm.msg.code,
                        qm.msg.flags,
                        qm.sync_caller,
                    );
                }
                for (&vtid, t) in &client.threads {
                    if t.pending_sync_replies == 0
                        && t.reply_stack.is_empty()
                        && t.direct_queue.is_empty()
                        && t.pending_ref_events.is_empty()
                    {
                        continue;
                    }
                    let _ = writeln!(
                        out,
                        "    thread vtid={vtid}: is_looper={} busy={} pending_sync_replies={} reply_stack={:?} direct_queue={} refs={}",
                        t.is_looper,
                        t.busy,
                        t.pending_sync_replies,
                        t.reply_stack,
                        t.direct_queue.len(),
                        t.pending_ref_events.len(),
                    );
                    for (idx, qm) in t.direct_queue.iter().enumerate() {
                        let _ = writeln!(
                            out,
                            "      direct[{idx}]: kind={:?} sender_vpid={} target_ptr=0x{:x} code={} flags=0x{:x} sync_caller={:?}",
                            qm.msg.kind,
                            qm.msg.sender_vpid,
                            qm.msg.target_ptr,
                            qm.msg.code,
                            qm.msg.flags,
                            qm.sync_caller,
                        );
                    }
                }
            }
        }
        if !any {
            out.push_str("  (no inflight transactions or queued messages)\n");
        }
        out
    }

    fn maybe_dump_inflight(&self) {
        if DUMP_INFLIGHT_REQUESTED.swap(false, Ordering::AcqRel) {
            eprint!("{}", self.dump_inflight());
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn transact_v2(
        &mut self,
        domain: BinderDomain,
        sender_client_id: u64,
        sender_vpid: i32,
        sender_vtid: i32,
        sender_uid: u32,
        target_handle: u32,
        code: u32,
        flags: u32,
        mut payload: Vec<u8>,
        offsets: Vec<u64>,
        mut sg_buf: Vec<u8>,
        fds: Vec<OwnedFd>,
    ) -> Result<i32, i32> {
        self.maybe_dump_inflight();
        let dom = self.domains.get_mut(&domain).ok_or(-libc::EBADF)?;
        let sender_cid = dom.resolve_client(sender_client_id, sender_vpid)?;
        let effective_sender_vpid = dom.clients.get(&sender_cid).ok_or(-libc::EBADF)?.vpid;

        let (dst_cid, dst_vpid, target_ptr, cookie, target_node_id) = if target_handle == 0 {
            let mgr_cid = dom.context_mgr_client.ok_or(-libc::ENOENT)?;
            let mgr_vpid = dom.clients.get(&mgr_cid).ok_or(-libc::ENOENT)?.vpid;
            (mgr_cid, mgr_vpid, 0u64, 0u64, None)
        } else {
            let sender = dom.clients.get(&sender_cid).ok_or(-libc::EBADF)?;
            let node_id = *sender
                .handle_to_node
                .get(&target_handle)
                .ok_or(-libc::ENOENT)?;
            let node = dom.nodes.get(&node_id).ok_or(-libc::ENOENT)?;
            if node.dead {
                return Err(-libc::ENOENT);
            }
            (
                node.owner_client_id,
                node.owner_vpid,
                node.binder_ptr,
                node.cookie,
                Some(node_id),
            )
        };

        if dom.is_virtual_client(dst_cid) {
            let is_sync = (flags & TF_ONE_WAY) == 0;
            if is_sync {
                let (reply_flags, reply_payload) = build_virtual_media_player_reply(code);
                let sender = dom.clients.get_mut(&sender_cid).ok_or(-libc::EBADF)?;
                let st = sender.ensure_thread_mut(sender_vtid)?;
                st.pending_sync_replies = st.pending_sync_replies.saturating_add(1);
                st.direct_queue.push_back(QueuedMsg {
                    msg: BinderMsg {
                        kind: BinderMsgKind::Reply,
                        is_reply: true,
                        sender_vpid: 0,
                        sender_uid: VIRTUAL_MEDIA_PLAYER_UID,
                        target_ptr: 0,
                        cookie: 0,
                        code: 0,
                        flags: reply_flags,
                        payload: reply_payload,
                        offsets: Vec::new(),
                        sg_buf: Vec::new(),
                        fds: Vec::new(),
                        has_more: false,
                        spawn_looper: false,
                        death_cookie: 0,
                        async_token: 0,
                        ref_events: Vec::new(),
                    },
                    fds: TrackedBinderFds::empty(),
                    sync_caller: None,
                });
                sender.signal_wake();
            } else if let Some(sender) = dom.clients.get_mut(&sender_cid) {
                let st = sender.ensure_thread_mut(sender_vtid)?;
                st.skip_proc_work_once = true;
            }
            return Ok(0);
        }

        // Enforce sender thread table cap before translating objects or queuing work.
        let sender_fd_counter = {
            let sender = dom.clients.get(&sender_cid).ok_or(-libc::EBADF)?;
            if !sender.threads.contains_key(&sender_vtid)
                && sender.threads.len() >= MAX_THREADS_PER_CLIENT
            {
                return Err(-libc::ENOMEM);
            }
            Arc::clone(&sender.sent_queued_fds)
        };

        let msg_bytes = payload
            .len()
            .saturating_add(offsets.len().saturating_mul(8))
            .saturating_add(sg_buf.len());
        let msg_fds = fds.len();
        if !dom.clients.contains_key(&dst_cid) {
            return Err(-libc::ENOENT);
        }
        let (cur_msgs, cur_bytes, cur_fds) = dom.client_queued_usage(dst_cid);
        if cur_msgs >= MAX_INCOMING_MSGS
            || cur_bytes.saturating_add(msg_bytes) > MAX_INCOMING_BYTES
            || cur_fds.saturating_add(msg_fds) > MAX_INCOMING_FDS
        {
            // Dropping `fds` on error immediately closes all incoming SCM_RIGHTS FDs.
            return Err(-libc::EAGAIN);
        }

        let is_sync = (flags & TF_ONE_WAY) == 0;
        if !is_sync {
            let (node_msgs, node_bytes, _) = match target_node_id {
                Some(nid) => dom
                    .nodes
                    .get(&nid)
                    .map_or((0, 0, 0), |n| queue_usage(&n.async_todo)),
                None => queue_usage(&dom.ctx_mgr_async_todo),
            };
            if node_msgs >= MAX_NODE_ASYNC_TODO_MSGS
                || node_bytes.saturating_add(msg_bytes) > MAX_NODE_ASYNC_TODO_BYTES
            {
                return Err(-libc::EAGAIN);
            }
        }

        // Reserve global (75% transact cap, leaving top 25% for sync replies)
        // and per-sender (128) queued-FD budgets using RAII drop accounting.
        let tracked_fds = TrackedBinderFds::try_reserve(
            fds,
            &self.total_queued_fds,
            MAX_TRANSACT_BINDER_QUEUED_FDS,
            Some(&sender_fd_counter),
            MAX_SENDER_QUEUED_FDS,
        )?;

        Self::translate_objects(
            dom,
            sender_cid,
            sender_vtid,
            dst_cid,
            &mut payload,
            &offsets,
            &mut sg_buf,
            tracked_fds.len(),
        )?;

        let nested_target_vtid = if is_sync {
            dom.find_nested_target_thread(sender_cid, sender_vtid, dst_cid)
        } else {
            None
        };

        if is_sync {
            if let Some(sender) = dom.clients.get_mut(&sender_cid) {
                let st = sender.threads.entry(sender_vtid).or_default();
                st.pending_sync_replies = st.pending_sync_replies.saturating_add(1);
            }
        } else if let Some(sender) = dom.clients.get_mut(&sender_cid) {
            let st = sender.threads.entry(sender_vtid).or_default();
            st.skip_proc_work_once = true;
        }

        let async_token = if is_sync { 0 } else { dom.alloc_async_token() };

        let qm = QueuedMsg {
            msg: BinderMsg {
                kind: BinderMsgKind::Transaction,
                is_reply: false,
                sender_vpid: effective_sender_vpid,
                sender_uid,
                target_ptr,
                cookie,
                code,
                flags,
                payload,
                offsets,
                sg_buf,
                fds: Vec::new(),
                has_more: false,
                spawn_looper: false,
                death_cookie: 0,
                async_token,
                ref_events: Vec::new(),
            },
            fds: tracked_fds,
            sync_caller: if is_sync {
                Some(ReplyTarget {
                    client_id: sender_cid,
                    vtid: sender_vtid,
                })
            } else {
                None
            },
        };

        if !is_sync {
            match target_node_id {
                Some(nid) => {
                    let node = dom.nodes.get_mut(&nid).ok_or(-libc::ENOENT)?;
                    if node.has_async_transaction {
                        node.async_todo.push_back(qm);
                    } else {
                        node.has_async_transaction = true;
                        node.active_async_token = async_token;
                        dom.active_async_tokens
                            .insert(async_token, (dst_cid, Some(nid)));
                        let dst = dom.clients.get_mut(&dst_cid).ok_or(-libc::ENOENT)?;
                        dst.incoming.push_back(qm);
                        dst.signal_wake();
                    }
                }
                None => {
                    if dom.ctx_mgr_has_async_transaction {
                        dom.ctx_mgr_async_todo.push_back(qm);
                    } else {
                        dom.ctx_mgr_has_async_transaction = true;
                        dom.ctx_mgr_active_async_token = async_token;
                        dom.active_async_tokens.insert(async_token, (dst_cid, None));
                        let dst = dom.clients.get_mut(&dst_cid).ok_or(-libc::ENOENT)?;
                        dst.incoming.push_back(qm);
                        dst.signal_wake();
                    }
                }
            }
        } else {
            let dst = dom.clients.get_mut(&dst_cid).ok_or(-libc::ENOENT)?;
            if let Some(target_vtid) = nested_target_vtid {
                dst.threads
                    .entry(target_vtid)
                    .or_default()
                    .direct_queue
                    .push_back(qm);
            } else {
                dst.incoming.push_back(qm);
            }
            dst.signal_wake();
        }
        Ok(dst_vpid)
    }

    /// Complete the active `TF_ONE_WAY` transaction identified by `async_token`
    /// (called on `BC_FREE_BUFFER` or delivery abort). Verifies that `client_id`
    /// owns the target node, then promotes the next queued `async_todo` message
    /// (if any) into `incoming` and wakes the client.
    pub fn complete_async(
        &mut self,
        domain: BinderDomain,
        client_id: u64,
        async_token: u64,
    ) -> Result<(), i32> {
        let dom = self.domains.get_mut(&domain).ok_or(-libc::EBADF)?;
        if !dom.clients.contains_key(&client_id) {
            return Err(-libc::EBADF);
        }
        if async_token == 0 {
            return Err(-libc::EINVAL);
        }
        let &(owner_cid, target_node_opt) = dom
            .active_async_tokens
            .get(&async_token)
            .ok_or(-libc::ENOENT)?;
        if owner_cid != client_id {
            return Err(-libc::EPERM);
        }
        dom.active_async_tokens.remove(&async_token);

        match target_node_opt {
            None => {
                if dom.context_mgr_client == Some(client_id)
                    && dom.ctx_mgr_active_async_token == async_token
                {
                    if let Some(next_qm) = dom.ctx_mgr_async_todo.pop_front() {
                        let next_token = next_qm.msg.async_token;
                        dom.ctx_mgr_has_async_transaction = true;
                        dom.ctx_mgr_active_async_token = next_token;
                        dom.active_async_tokens
                            .insert(next_token, (client_id, None));
                        if let Some(dst) = dom.clients.get_mut(&client_id) {
                            dst.incoming.push_back(next_qm);
                            dst.signal_wake();
                        }
                    } else {
                        dom.ctx_mgr_has_async_transaction = false;
                        dom.ctx_mgr_active_async_token = 0;
                    }
                }
            }
            Some(nid) => {
                let next_opt = if let Some(node) = dom.nodes.get_mut(&nid) {
                    if !node.dead
                        && node.owner_client_id == client_id
                        && node.active_async_token == async_token
                    {
                        if let Some(next_qm) = node.async_todo.pop_front() {
                            let next_token = next_qm.msg.async_token;
                            node.has_async_transaction = true;
                            node.active_async_token = next_token;
                            Some((next_token, next_qm))
                        } else {
                            node.has_async_transaction = false;
                            node.active_async_token = 0;
                            None
                        }
                    } else {
                        None
                    }
                } else {
                    None
                };
                if let Some((next_token, next_qm)) = next_opt {
                    dom.active_async_tokens
                        .insert(next_token, (client_id, Some(nid)));
                    if let Some(dst) = dom.clients.get_mut(&client_id) {
                        dst.incoming.push_back(next_qm);
                        dst.signal_wake();
                    }
                }
            }
        }
        Ok(())
    }

    /// Apply strong/weak reference count deltas (`BC_INCREFS`, `BC_ACQUIRE`,
    /// `BC_RELEASE`, `BC_DECREFS`) to `handle` in `client_id`'s handle table.
    /// When both strong and weak refcounts reach 0, removes the handle and
    /// garbage-collects dead unreferenced nodes immediately.
    pub fn update_handle_ref(
        &mut self,
        domain: BinderDomain,
        client_id: u64,
        vpid: i32,
        handle: u32,
        strong_delta: i32,
        weak_delta: i32,
    ) -> Result<(), i32> {
        let dom = self.domains.get_mut(&domain).ok_or(-libc::EBADF)?;
        let cid = dom.resolve_client(client_id, vpid)?;
        if handle == 0 {
            return Ok(());
        }
        let node_id = match dom
            .clients
            .get(&cid)
            .and_then(|c| c.handle_to_node.get(&handle).copied())
        {
            Some(nid) => nid,
            None => {
                if strong_delta <= 0 && weak_delta <= 0 {
                    return Ok(());
                }
                return Err(-libc::EINVAL);
            }
        };

        let mut drop_handle = false;
        if let Some(client) = dom.clients.get_mut(&cid) {
            let entry = client.handle_refs.entry(handle).or_insert((0, 0));
            if strong_delta >= 0 {
                entry.0 = entry.0.saturating_add(strong_delta as u32);
            } else {
                entry.0 = entry.0.saturating_sub(strong_delta.unsigned_abs());
            }
            if weak_delta >= 0 {
                entry.1 = entry.1.saturating_add(weak_delta as u32);
            } else {
                entry.1 = entry.1.saturating_sub(weak_delta.unsigned_abs());
            }
            if entry.0 == 0 && entry.1 == 0 {
                client.handle_refs.remove(&handle);
                client.handle_to_node.remove(&handle);
                client.node_to_handle.remove(&node_id);
                drop_handle = true;
            }
        }

        if drop_handle {
            // Remove any death subscriptions attached to this released handle.
            let mut removed_subs = 0usize;
            for subs in dom.death_subs.values_mut() {
                let before = subs.len();
                subs.retain(|s| !(s.subscriber_client_id == cid && s.handle == handle));
                removed_subs += before - subs.len();
            }
            dom.death_subs.retain(|_, subs| !subs.is_empty());
            if removed_subs > 0
                && let Some(client) = dom.clients.get_mut(&cid)
            {
                client.death_sub_count = client.death_sub_count.saturating_sub(removed_subs);
            }

            if let Some(node) = dom.nodes.get_mut(&node_id) {
                node.strong_refs = node.strong_refs.saturating_sub(1);
                node.weak_refs = node.weak_refs.saturating_sub(1);
            }
            let can_gc_dead = dom.nodes.get(&node_id).is_some_and(|n| n.dead)
                && !dom
                    .clients
                    .values()
                    .any(|c| c.node_to_handle.contains_key(&node_id));
            if can_gc_dead {
                dom.nodes.remove(&node_id);
            }
        }
        Ok(())
    }

    /// Abort the top in-flight synchronous transaction on `(client_id, vtid)`
    /// when the receiving process fails irrecoverably before delivering
    /// `BR_TRANSACTION` to guest userspace, popping `reply_stack` and waking
    /// the waiting caller with `BR_FAILED_REPLY`.
    pub fn abort_txn(
        &mut self,
        domain: BinderDomain,
        client_id: u64,
        vpid: i32,
        vtid: i32,
    ) -> Result<(), i32> {
        let dom = self.domains.get_mut(&domain).ok_or(-libc::EBADF)?;
        let cid = dom.resolve_client(client_id, vpid)?;
        let (sender_vpid, target_opt) = {
            let client = dom.clients.get_mut(&cid).ok_or(-libc::EBADF)?;
            let vpid = client.vpid;
            let popped = client.threads.get_mut(&vtid).and_then(|t| {
                let top = t.reply_stack.pop();
                t.busy = !t.reply_stack.is_empty();
                top
            });
            client.sync_wake();
            (vpid, popped)
        };
        if let Some(target) = target_opt
            && !dom.is_virtual_client(target.client_id)
            && let Some(dst) = dom.clients.get_mut(&target.client_id)
            && let Some(dt) = dst.threads.get_mut(&target.vtid)
            && dt.pending_sync_replies > 0
        {
            dt.direct_queue.push_back(QueuedMsg {
                msg: BinderMsg::failed_reply(sender_vpid),
                fds: TrackedBinderFds::empty(),
                sync_caller: None,
            });
            dst.signal_wake();
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn transact(
        &mut self,
        domain: BinderDomain,
        sender_vpid: i32,
        sender_uid: u32,
        target_handle: u32,
        code: u32,
        flags: u32,
        payload: Vec<u8>,
        offsets: Vec<u64>,
        fds: Vec<OwnedFd>,
    ) -> Result<i32, i32> {
        self.transact_v2(
            domain,
            0,
            sender_vpid,
            0,
            sender_uid,
            target_handle,
            code,
            flags,
            payload,
            offsets,
            Vec::new(),
            fds,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn reply_v2(
        &mut self,
        domain: BinderDomain,
        sender_client_id: u64,
        sender_vpid: i32,
        sender_vtid: i32,
        sender_uid: u32,
        code: u32,
        flags: u32,
        mut payload: Vec<u8>,
        offsets: Vec<u64>,
        mut sg_buf: Vec<u8>,
        fds: Vec<OwnedFd>,
    ) -> Result<i32, i32> {
        self.maybe_dump_inflight();
        let dom = self.domains.get_mut(&domain).ok_or(-libc::EBADF)?;
        let sender_cid = dom.resolve_client(sender_client_id, sender_vpid)?;
        let (effective_sender_vpid, target) = {
            let sender = dom.clients.get(&sender_cid).ok_or(-libc::EBADF)?;
            let thread = sender.threads.get(&sender_vtid).ok_or(-libc::EINVAL)?;
            let target = *thread.reply_stack.last().ok_or(-libc::EINVAL)?;
            (sender.vpid, target)
        };

        if dom.is_virtual_client(target.client_id) {
            if let Some(sender) = dom.clients.get_mut(&sender_cid)
                && let Some(thread) = sender.threads.get_mut(&sender_vtid)
            {
                let _ = thread.reply_stack.pop();
                thread.busy = !thread.reply_stack.is_empty();
            }
            return Ok(0);
        }

        let target_alive = dom
            .clients
            .get(&target.client_id)
            .is_some_and(|dst| dst.threads.contains_key(&target.vtid));
        if !target_alive {
            // Pop the dead caller from `reply_stack` so the server looper thread
            // is never permanently wedged after a caller disconnects mid-transaction.
            if let Some(sender) = dom.clients.get_mut(&sender_cid) {
                if let Some(thread) = sender.threads.get_mut(&sender_vtid) {
                    let _ = thread.reply_stack.pop();
                    thread.busy = !thread.reply_stack.is_empty();
                }
                sender.sync_wake();
            }
            drop(fds);
            return Err(-libc::ENOENT);
        }

        let msg_bytes = payload
            .len()
            .saturating_add(offsets.len().saturating_mul(8))
            .saturating_add(sg_buf.len());
        let msg_fds = fds.len();
        let dst_vpid = {
            let dst = dom.clients.get(&target.client_id).ok_or(-libc::ENOENT)?;
            let vpid = dst.vpid;
            let (cur_msgs, cur_bytes, cur_fds) = dom.client_queued_usage(target.client_id);
            if cur_msgs >= MAX_INCOMING_MSGS
                || cur_bytes.saturating_add(msg_bytes) > MAX_INCOMING_BYTES
                || cur_fds.saturating_add(msg_fds) > MAX_INCOMING_FDS
            {
                // Dropping `fds` on error immediately closes all incoming SCM_RIGHTS FDs,
                // while leaving `target` on `reply_stack` so the sender can retry after drain.
                return Err(-libc::EAGAIN);
            }
            vpid
        };

        // Reserve from the full 100% global budget (including the top 25%
        // reserved exclusively for synchronous replies) before popping reply_stack.
        let tracked_fds = TrackedBinderFds::try_reserve(
            fds,
            &self.total_queued_fds,
            MAX_TOTAL_BINDER_QUEUED_FDS,
            None,
            0,
        )?;

        {
            let sender = dom.clients.get_mut(&sender_cid).ok_or(-libc::EBADF)?;
            let thread = sender.threads.get_mut(&sender_vtid).ok_or(-libc::EINVAL)?;
            let _ = thread.reply_stack.pop();
            thread.busy = !thread.reply_stack.is_empty();
            sender.sync_wake();
        }

        if let Err(err) = Self::translate_objects(
            dom,
            sender_cid,
            sender_vtid,
            target.client_id,
            &mut payload,
            &offsets,
            &mut sg_buf,
            tracked_fds.len(),
        ) {
            // `target` was already popped from `reply_stack`: wake the waiting
            // caller with `BR_DEAD_REPLY` so it never hangs forever waiting on
            // a reply whose object translation failed.
            if let Some(dst) = dom.clients.get_mut(&target.client_id)
                && let Some(dt) = dst.threads.get_mut(&target.vtid)
                && dt.pending_sync_replies > 0
            {
                dt.direct_queue.push_back(QueuedMsg {
                    msg: BinderMsg::dead_reply(effective_sender_vpid),
                    fds: TrackedBinderFds::empty(),
                    sync_caller: None,
                });
                dst.signal_wake();
            }
            return Err(err);
        }

        let dst = dom
            .clients
            .get_mut(&target.client_id)
            .ok_or(-libc::ENOENT)?;
        let dst_thread = dst.threads.get_mut(&target.vtid).ok_or(-libc::ENOENT)?;
        dst_thread.direct_queue.push_back(QueuedMsg {
            msg: BinderMsg {
                kind: BinderMsgKind::Reply,
                is_reply: true,
                sender_vpid: effective_sender_vpid,
                sender_uid,
                target_ptr: 0,
                cookie: 0,
                code,
                flags,
                payload,
                offsets,
                sg_buf,
                fds: Vec::new(),
                has_more: false,
                spawn_looper: false,
                death_cookie: 0,
                async_token: 0,
                ref_events: Vec::new(),
            },
            fds: tracked_fds,
            sync_caller: None,
        });
        dst.signal_wake();
        Ok(dst_vpid)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn reply(
        &mut self,
        domain: BinderDomain,
        sender_vpid: i32,
        sender_uid: u32,
        code: u32,
        flags: u32,
        payload: Vec<u8>,
        offsets: Vec<u64>,
        fds: Vec<OwnedFd>,
    ) -> Result<i32, i32> {
        self.reply_v2(
            domain,
            0,
            sender_vpid,
            0,
            sender_uid,
            code,
            flags,
            payload,
            offsets,
            Vec::new(),
            fds,
        )
    }

    /// Pop one pending Binder message for `(client_id, vtid)`.
    ///
    /// Priority order:
    /// 1. Per-thread `direct_queue` (`BR_REPLY`, `BR_DEAD_REPLY`, and nested
    ///    re-entrant `BR_TRANSACTION`s routed to `vtid`).
    /// 2. Process-wide `death_notifications` (`BR_DEAD_BINDER`) when this
    ///    thread is not currently blocked waiting on a synchronous reply.
    /// 3. Process-wide `incoming` transactions (`BR_TRANSACTION`) when this
    ///    thread is not currently blocked waiting on a synchronous reply.
    /// 4. Standalone `RefNotify` if `pending_ref_events` is non-empty.
    ///
    /// Any pending `BR_INCREFS` / `BR_ACQUIRE` events are piggybacked onto the
    /// returned message's `ref_events`, `has_more` reflects remaining work for
    /// this thread, `spawn_looper` is set when all looper threads are busy and
    /// more pool threads may be spawned, and `wake_fd` is re-armed if any work
    /// remains for the client.
    pub fn recv_v2(
        &mut self,
        domain: BinderDomain,
        client_id: u64,
        vpid: i32,
        vtid: i32,
    ) -> Result<Option<BinderMsg>, i32> {
        self.maybe_dump_inflight();
        let dom = self.domains.get_mut(&domain).ok_or(-libc::EBADF)?;
        let cid = dom.resolve_client(client_id, vpid)?;
        let client = dom.clients.get_mut(&cid).ok_or(-libc::EBADF)?;

        if !client.threads.contains_key(&vtid) && client.threads.len() >= MAX_THREADS_PER_CLIENT {
            return Err(-libc::ENOMEM);
        }

        // Prioritize BR_DEAD_BINDER delivery ahead of standalone RefNotify
        // bursts when this thread is eligible for process work and has no
        // direct reply pending, so ref floods cannot starve death notifications.
        let has_any_looper = client.has_any_looper();
        let (thread_ref_count, can_deliver_death_now) = {
            let (refs, waiting, stack_empty, is_looper, skip, has_direct) = client
                .threads
                .get(&vtid)
                .map_or((0, false, true, false, false, false), |t| {
                    (
                        t.pending_ref_events.len(),
                        t.pending_sync_replies > 0,
                        t.reply_stack.is_empty(),
                        t.is_looper,
                        t.skip_proc_work_once,
                        !t.direct_queue.is_empty(),
                    )
                });
            let can_proc = !waiting && !skip && stack_empty && (is_looper || !has_any_looper);
            (
                refs,
                can_proc && !has_direct && !client.death_notifications.is_empty(),
            )
        };
        if can_deliver_death_now && let Some(cookie) = client.death_notifications.pop_front() {
            let mut msg = BinderMsg::dead_binder(cookie);
            let mut refs: Vec<BinderRefEvent> = Vec::new();
            if let Some(t) = client.threads.get_mut(&vtid)
                && !t.pending_ref_events.is_empty()
            {
                let take_n = t.pending_ref_events.len().min(MAX_PIGGYBACK_REF_EVENTS);
                refs.extend(t.pending_ref_events.drain(..take_n));
            }
            let rem = MAX_PIGGYBACK_REF_EVENTS.saturating_sub(refs.len());
            if rem > 0 && !client.pending_ref_events.is_empty() {
                let take_n = client.pending_ref_events.len().min(rem);
                refs.extend(client.pending_ref_events.drain(..take_n));
            }
            msg.ref_events = refs;
            msg.has_more = client.has_any_pending_work();
            client.sync_wake();
            return Ok(Some(msg));
        }

        // If this thread has more self-exported ref events than can safely
        // piggyback alongside BR_TRANSACTION_COMPLETE + a Transaction/Reply in
        // libbinder's 256-byte read buffer, deliver a standalone RefNotify
        // batch first without popping direct_queue / incoming or consuming
        // skip_proc_work_once.
        if thread_ref_count > MAX_PIGGYBACK_REF_EVENTS {
            let take_n = thread_ref_count.min(MAX_REF_EVENTS_PER_RECV);
            let refs: Vec<BinderRefEvent> = client
                .threads
                .get_mut(&vtid)
                .ok_or(-libc::EBADF)?
                .pending_ref_events
                .drain(..take_n)
                .collect();
            let mut msg = BinderMsg::ref_notify(refs);
            msg.has_more = client.has_any_pending_work();
            client.sync_wake();
            return Ok(Some(msg));
        }
        let (thread_waiting, reply_stack_empty, is_looper, skip_proc_work, direct_item) = {
            let t = client.threads.entry(vtid).or_default();
            if t.reply_stack.is_empty() {
                t.busy = false;
            }
            let skip = t.skip_proc_work_once;
            t.skip_proc_work_once = false;
            let item = t.direct_queue.pop_front();
            (
                t.pending_sync_replies > 0,
                t.reply_stack.is_empty(),
                t.is_looper,
                skip,
                item,
            )
        };

        // Match Linux kernel `binder_available_for_proc_work_ilocked`:
        // Only idle looper threads with an empty transaction stack (and not
        // immediately draining `BR_TRANSACTION_COMPLETE` after a `TF_ONE_WAY`
        // send) may dequeue process-wide `incoming` / `death_notifications`.
        // Fall back to allowing non-looper threads only when the client has no
        // registered/entered looper threads at all (legacy v1 / simple clients).
        let can_take_proc_work = !thread_waiting
            && !skip_proc_work
            && reply_stack_empty
            && (is_looper || !has_any_looper);

        let mut spawn_looper = false;
        let mut out_msg: Option<BinderMsg> = None;

        if let Some(qm) = direct_item {
            let t = client.threads.entry(vtid).or_default();
            match qm.msg.kind {
                BinderMsgKind::Reply | BinderMsgKind::DeadReply => {
                    t.pending_sync_replies = t.pending_sync_replies.saturating_sub(1);
                }
                BinderMsgKind::Transaction => {
                    if let Some(caller) = qm.sync_caller {
                        t.reply_stack.push(caller);
                    }
                    t.busy = true;
                }
                _ => {}
            }
            out_msg = Some(qm.into_msg());
        } else if can_take_proc_work {
            if let Some(cookie) = client.death_notifications.pop_front() {
                out_msg = Some(BinderMsg::dead_binder(cookie));
            } else if let Some(qm) = client.incoming.pop_front() {
                let is_looper = {
                    let t = client.threads.entry(vtid).or_default();
                    if let Some(caller) = qm.sync_caller {
                        t.reply_stack.push(caller);
                    }
                    t.busy = true;
                    t.is_looper
                };
                if is_looper
                    && client.idle_looper_count() == 0
                    && client.requested_threads == 0
                    && client.requested_threads_started < client.max_threads
                {
                    client.requested_threads = client.requested_threads.saturating_add(1);
                    spawn_looper = true;
                }
                out_msg = Some(qm.into_msg());
            }
        }

        if let Some(mut msg) = out_msg {
            let mut refs: Vec<BinderRefEvent> = client
                .threads
                .get_mut(&vtid)
                .map(|t| {
                    let take_n = t.pending_ref_events.len().min(MAX_PIGGYBACK_REF_EVENTS);
                    t.pending_ref_events.drain(..take_n).collect()
                })
                .unwrap_or_default();
            let rem = MAX_PIGGYBACK_REF_EVENTS.saturating_sub(refs.len());
            if rem > 0 && !client.pending_ref_events.is_empty() {
                let take_n = client.pending_ref_events.len().min(rem);
                refs.extend(client.pending_ref_events.drain(..take_n));
            }
            msg.ref_events = refs;
            msg.spawn_looper = spawn_looper;
            msg.has_more = client.has_any_pending_work();
            client.sync_wake();
            return Ok(Some(msg));
        }

        let mut refs: Vec<BinderRefEvent> = Vec::new();
        if let Some(t) = client.threads.get_mut(&vtid)
            && !t.pending_ref_events.is_empty()
        {
            let take_n = t.pending_ref_events.len().min(MAX_REF_EVENTS_PER_RECV);
            refs.extend(t.pending_ref_events.drain(..take_n));
        }
        let rem = MAX_REF_EVENTS_PER_RECV.saturating_sub(refs.len());
        if rem > 0 && !client.pending_ref_events.is_empty() {
            let take_n = client.pending_ref_events.len().min(rem);
            refs.extend(client.pending_ref_events.drain(..take_n));
        }
        if !refs.is_empty() {
            let mut msg = BinderMsg::ref_notify(refs);
            msg.has_more = client.has_any_pending_work();
            client.sync_wake();
            return Ok(Some(msg));
        }

        client.sync_wake();
        Ok(None)
    }

    pub fn pop_inbox(&mut self, domain: BinderDomain, vpid: i32) -> Result<Option<BinderMsg>, i32> {
        self.recv_v2(domain, 0, vpid, 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::fd::AsFd;

    fn make_binder_obj(
        obj_type: u32,
        ptr_or_handle: u64,
        cookie: u64,
    ) -> [u8; FLAT_BINDER_OBJ_SIZE] {
        let mut buf = [0u8; FLAT_BINDER_OBJ_SIZE];
        buf[0..4].copy_from_slice(&obj_type.to_le_bytes());
        buf[8..16].copy_from_slice(&ptr_or_handle.to_le_bytes());
        buf[16..24].copy_from_slice(&cookie.to_le_bytes());
        buf
    }

    fn make_ptr_obj(
        flags: u32,
        buffer: u64,
        length: u64,
        parent: u64,
        parent_offset: u64,
    ) -> [u8; BINDER_BUFFER_OBJ_SIZE] {
        let mut buf = [0u8; BINDER_BUFFER_OBJ_SIZE];
        buf[0..4].copy_from_slice(&BINDER_TYPE_PTR.to_le_bytes());
        buf[4..8].copy_from_slice(&flags.to_le_bytes());
        buf[8..16].copy_from_slice(&buffer.to_le_bytes());
        buf[16..24].copy_from_slice(&length.to_le_bytes());
        buf[24..32].copy_from_slice(&parent.to_le_bytes());
        buf[32..40].copy_from_slice(&parent_offset.to_le_bytes());
        buf
    }

    fn make_fda_obj(
        num_fds: u64,
        parent: u64,
        parent_offset: u64,
    ) -> [u8; BINDER_FD_ARRAY_OBJ_SIZE] {
        let mut buf = [0u8; BINDER_FD_ARRAY_OBJ_SIZE];
        buf[0..4].copy_from_slice(&BINDER_TYPE_FDA.to_le_bytes());
        buf[8..16].copy_from_slice(&num_fds.to_le_bytes());
        buf[16..24].copy_from_slice(&parent.to_le_bytes());
        buf[24..32].copy_from_slice(&parent_offset.to_le_bytes());
        buf
    }

    #[test]
    fn context_manager_node_registration_reply_and_fd_transfer() {
        let mut b = BinderBroker::default();
        let mgr_pipe = b.open(BinderDomain::Binder, 10).unwrap();
        let svc_pipe = b.open(BinderDomain::Binder, 20).unwrap();
        let cli_pipe = b.open(BinderDomain::Binder, 30).unwrap();
        b.set_context_mgr(BinderDomain::Binder, 10).unwrap();
        assert_eq!(b.set_context_mgr(BinderDomain::Binder, 20), Err(-libc::EBUSY));

        // Service (vpid 20) registers a binder node (ptr=0x1111, cookie=0x2222) with ContextManager (handle 0).
        let obj = make_binder_obj(BINDER_TYPE_BINDER, 0x1111, 0x2222);
        b.transact(
            BinderDomain::Binder,
            20,
            1000,
            0,
            1, // ADD_SERVICE
            0,
            obj.to_vec(),
            vec![0],
            vec![],
        )
        .unwrap();

        // Wake pipe for mgr (10) is immediately readable.
        let mut pfd = [wc_unix_ipc::PollEntry::new(mgr_pipe.as_fd(), libc::POLLIN)];
        assert_eq!(wc_unix_ipc::poll_fds(&mut pfd, 50).unwrap(), 1);

        let reg_msg = b.pop_inbox(BinderDomain::Binder, 10).unwrap().unwrap();
        assert!(!reg_msg.is_reply);
        assert_eq!(reg_msg.sender_vpid, 20);
        // Binder node was translated to a handle in mgr's handle space.
        let recv_type = u32::from_le_bytes(reg_msg.payload[0..4].try_into().unwrap());
        let mgr_handle = u64::from_le_bytes(reg_msg.payload[8..16].try_into().unwrap()) as u32;
        assert_eq!(recv_type, BINDER_TYPE_HANDLE);
        assert!(mgr_handle >= 1);

        // Manager replies OK to service; service also gets BR_INCREFS + BR_ACQUIRE for newly minted handle.
        b.reply(BinderDomain::Binder, 10, 0, 0, 0, b"OK".to_vec(), vec![], vec![])
            .unwrap();
        let rep = b.pop_inbox(BinderDomain::Binder, 20).unwrap().unwrap();
        assert!(rep.is_reply);
        assert_eq!(rep.payload, b"OK");
        assert_eq!(
            rep.ref_events,
            vec![
                BinderRefEvent {
                    binder_ptr: 0x1111,
                    cookie: 0x2222,
                    strong: false,
                },
                BinderRefEvent {
                    binder_ptr: 0x1111,
                    cookie: 0x2222,
                    strong: true,
                },
            ]
        );

        // Client (vpid 30) queries manager for service; manager replies with mgr_handle -> translated to cli_handle.
        b.transact(
            BinderDomain::Binder,
            30,
            1000,
            0,
            2,
            0,
            b"get".to_vec(),
            vec![],
            vec![],
        )
        .unwrap();
        let _ = b.pop_inbox(BinderDomain::Binder, 10).unwrap().unwrap();
        let handle_obj = make_binder_obj(BINDER_TYPE_HANDLE, mgr_handle as u64, 0);
        b.reply(
            BinderDomain::Binder,
            10,
            0,
            0,
            0,
            handle_obj.to_vec(),
            vec![0],
            vec![],
        )
        .unwrap();
        let cli_rep = b.pop_inbox(BinderDomain::Binder, 30).unwrap().unwrap();
        let cli_handle = u64::from_le_bytes(cli_rep.payload[8..16].try_into().unwrap()) as u32;
        assert!(cli_handle >= 1);

        // Client calls Service directly via cli_handle and transfers a real pipe fd via BINDER_TYPE_FD.
        let (rfd, wfd) = make_nonblock_pipe().unwrap();
        let mut wf = std::fs::File::from(wfd);
        wf.write_all(b"surface").unwrap();
        let fd_obj = make_binder_obj(BINDER_TYPE_FD, 99, 0);
        b.transact(
            BinderDomain::Binder,
            30,
            1000,
            cli_handle,
            7,
            TF_ONE_WAY | TF_ACCEPT_FDS,
            fd_obj.to_vec(),
            vec![0],
            vec![rfd],
        )
        .unwrap();
        let svc_msg = b.pop_inbox(BinderDomain::Binder, 20).unwrap().unwrap();
        assert_eq!(svc_msg.target_ptr, 0x1111);
        assert_eq!(svc_msg.cookie, 0x2222);
        assert_eq!(svc_msg.fds.len(), 1);
        let mut buf = [0u8; 7];
        // SAFETY: The destination buffer is writable for the requested byte count.
        let n = unsafe { libc::read(svc_msg.fds[0].as_raw_fd(), buf.as_mut_ptr().cast(), 7) };
        assert_eq!(n, 7);
        assert_eq!(&buf, b"surface");
        drop((svc_pipe, cli_pipe));
    }

    #[test]
    fn duplicate_opens_in_same_process_do_not_clobber_each_other() {
        let mut b = BinderBroker::default();
        let (mgr_cid, _mgr_wake) = b.open_client(BinderDomain::Binder, 10).unwrap();
        b.set_context_mgr_client(BinderDomain::Binder, mgr_cid, 10)
            .unwrap();

        // Same vpid (20) opens /dev/binder twice.
        let (cid_a, _wake_a) = b.open_client(BinderDomain::Binder, 20).unwrap();
        let (cid_b, _wake_b) = b.open_client(BinderDomain::Binder, 20).unwrap();
        assert_ne!(cid_a, cid_b);

        // Each open handle sends a sync transaction to context manager.
        b.transact_v2(
            BinderDomain::Binder,
            cid_a,
            20,
            201,
            1000,
            0,
            10,
            0,
            b"from-a".to_vec(),
            vec![],
            vec![],
            vec![],
        )
        .unwrap();
        b.transact_v2(
            BinderDomain::Binder,
            cid_b,
            20,
            202,
            1000,
            0,
            11,
            0,
            b"from-b".to_vec(),
            vec![],
            vec![],
            vec![],
        )
        .unwrap();

        // Manager receives both and replies in reverse order.
        let m1 = b.recv_v2(BinderDomain::Binder, mgr_cid, 10, 101).unwrap().unwrap();
        assert_eq!(m1.payload, b"from-a");
        assert!(m1.has_more);
        let m2 = b.recv_v2(BinderDomain::Binder, mgr_cid, 10, 102).unwrap().unwrap();
        assert_eq!(m2.payload, b"from-b");
        assert!(!m2.has_more);

        b.reply_v2(
            BinderDomain::Binder,
            mgr_cid,
            10,
            102,
            0,
            0,
            0,
            b"reply-b".to_vec(),
            vec![],
            vec![],
            vec![],
        )
        .unwrap();
        b.reply_v2(
            BinderDomain::Binder,
            mgr_cid,
            10,
            101,
            0,
            0,
            0,
            b"reply-a".to_vec(),
            vec![],
            vec![],
            vec![],
        )
        .unwrap();

        // Closing cid_a does not disturb cid_b's pending reply.
        b.close_client(BinderDomain::Binder, cid_a);
        let rb = b.recv_v2(BinderDomain::Binder, cid_b, 20, 202).unwrap().unwrap();
        assert_eq!(rb.kind, BinderMsgKind::Reply);
        assert_eq!(rb.payload, b"reply-b");
    }

    #[test]
    fn multithreaded_vtid_replies_nested_callback_and_spawn_looper() {
        let mut b = BinderBroker::default();
        let (srv_cid, _srv_wake) = b.open_client(BinderDomain::Binder, 100).unwrap();
        let (cli_cid, _cli_wake) = b.open_client(BinderDomain::Binder, 200).unwrap();
        b.set_context_mgr_client(BinderDomain::Binder, srv_cid, 100)
            .unwrap();
        b.set_max_threads_client(BinderDomain::Binder, srv_cid, 100, 2)
            .unwrap();

        // Server main looper thread 1001 enters looper.
        b.looper_ctl(
            BinderDomain::Binder,
            srv_cid,
            100,
            1001,
            BinderLooperOp::Enter,
        )
        .unwrap();

        // Client thread 2001 sends sync txn #1 with a callback BBinder node (0xabc0).
        // Client thread 2002 concurrently sends sync txn #2.
        let cb_obj = make_binder_obj(BINDER_TYPE_BINDER, 0xabc0, 0xdef0);
        b.transact_v2(
            BinderDomain::Binder,
            cli_cid,
            200,
            2001,
            1000,
            0,
            1,
            0,
            cb_obj.to_vec(),
            vec![0],
            vec![],
            vec![],
        )
        .unwrap();
        b.transact_v2(
            BinderDomain::Binder,
            cli_cid,
            200,
            2002,
            1000,
            0,
            2,
            0,
            b"req2".to_vec(),
            vec![],
            vec![],
            vec![],
        )
        .unwrap();

        // Server thread 1001 pops txn #1 -> all loopers busy -> spawn_looper == true and has_more == true!
        let s1 = b
            .recv_v2(BinderDomain::Binder, srv_cid, 100, 1001)
            .unwrap()
            .unwrap();
        assert_eq!(s1.kind, BinderMsgKind::Transaction);
        assert_eq!(s1.code, 1);
        assert!(s1.spawn_looper);
        assert!(s1.has_more);
        let cb_handle = u64::from_le_bytes(s1.payload[8..16].try_into().unwrap()) as u32;

        // Server spawns worker thread 1002 and registers it.
        b.looper_ctl(
            BinderDomain::Binder,
            srv_cid,
            100,
            1002,
            BinderLooperOp::Register,
        )
        .unwrap();

        // Server thread 1002 pops txn #2 -> now both 1001 & 1002 are busy, registered=1 < max=2 -> spawn_looper == true.
        let s2 = b
            .recv_v2(BinderDomain::Binder, srv_cid, 100, 1002)
            .unwrap()
            .unwrap();
        assert_eq!(s2.code, 2);
        assert!(s2.spawn_looper);
        assert!(!s2.has_more);

        // Server thread 1002 replies to client thread 2002 FIRST!
        b.reply_v2(
            BinderDomain::Binder,
            srv_cid,
            100,
            1002,
            0,
            0,
            0,
            b"rep2".to_vec(),
            vec![],
            vec![],
            vec![],
        )
        .unwrap();

        // Client thread 2001 MUST NOT steal thread 2002's reply (only gets RefNotify for its BBinder, never rep2).
        let ref_msg = b
            .recv_v2(BinderDomain::Binder, cli_cid, 200, 2001)
            .unwrap()
            .unwrap();
        assert_eq!(ref_msg.kind, BinderMsgKind::RefNotify);
        assert_eq!(ref_msg.ref_events.len(), 2);
        assert!(
            b.recv_v2(BinderDomain::Binder, cli_cid, 200, 2001)
                .unwrap()
                .is_none()
        );

        // Client thread 2002 gets its exact reply "rep2"!
        let c2_rep = b
            .recv_v2(BinderDomain::Binder, cli_cid, 200, 2002)
            .unwrap()
            .unwrap();
        assert_eq!(c2_rep.kind, BinderMsgKind::Reply);
        assert_eq!(c2_rep.payload, b"rep2");

        // Now server thread 1001 performs a nested synchronous callback back to cli_cid via cb_handle!
        b.transact_v2(
            BinderDomain::Binder,
            srv_cid,
            100,
            1001,
            0,
            cb_handle,
            99,
            0,
            b"nested-cb".to_vec(),
            vec![],
            vec![],
            vec![],
        )
        .unwrap();

        // Nested callback is routed directly to client thread 2001 (the waiting origin thread)!
        assert!(
            b.recv_v2(BinderDomain::Binder, cli_cid, 200, 2002)
                .unwrap()
                .is_none()
        );
        let nested = b
            .recv_v2(BinderDomain::Binder, cli_cid, 200, 2001)
            .unwrap()
            .unwrap();
        assert_eq!(nested.kind, BinderMsgKind::Transaction);
        assert_eq!(nested.target_ptr, 0xabc0);
        assert_eq!(nested.cookie, 0xdef0);
        assert_eq!(nested.code, 99);
        assert_eq!(nested.payload, b"nested-cb");

        // Client thread 2001 replies to the nested callback -> goes back to server thread 1001.
        b.reply_v2(
            BinderDomain::Binder,
            cli_cid,
            200,
            2001,
            1000,
            0,
            0,
            b"cb-ok".to_vec(),
            vec![],
            vec![],
            vec![],
        )
        .unwrap();
        let cb_rep = b
            .recv_v2(BinderDomain::Binder, srv_cid, 100, 1001)
            .unwrap()
            .unwrap();
        assert_eq!(cb_rep.kind, BinderMsgKind::Reply);
        assert_eq!(cb_rep.payload, b"cb-ok");

        // Server thread 1001 now sends final reply to client thread 2001.
        b.reply_v2(
            BinderDomain::Binder,
            srv_cid,
            100,
            1001,
            0,
            0,
            0,
            b"rep1-final".to_vec(),
            vec![],
            vec![],
            vec![],
        )
        .unwrap();
        let c1_rep = b
            .recv_v2(BinderDomain::Binder, cli_cid, 200, 2001)
            .unwrap()
            .unwrap();
        assert_eq!(c1_rep.kind, BinderMsgKind::Reply);
        assert_eq!(c1_rep.payload, b"rep1-final");

        // Verify max_threads cap: register thread 1003 (now registered=2 == max_threads=2),
        // even when all loopers become busy, spawn_looper must be false.
        b.looper_ctl(
            BinderDomain::Binder,
            srv_cid,
            100,
            1003,
            BinderLooperOp::Register,
        )
        .unwrap();
        for i in 0..3u32 {
            b.transact_v2(
                BinderDomain::Binder,
                cli_cid,
                200,
                2001 + i as i32,
                1000,
                0,
                50 + i,
                0,
                vec![],
                vec![],
                vec![],
                vec![],
            )
            .unwrap();
        }
        let r1 = b.recv_v2(BinderDomain::Binder, srv_cid, 100, 1001).unwrap().unwrap();
        let r2 = b.recv_v2(BinderDomain::Binder, srv_cid, 100, 1002).unwrap().unwrap();
        let r3 = b.recv_v2(BinderDomain::Binder, srv_cid, 100, 1003).unwrap().unwrap();
        assert!(!r1.spawn_looper);
        assert!(!r2.spawn_looper);
        assert!(!r3.spawn_looper);
    }

    #[test]
    fn scatter_gather_ptr_and_fda_native_handle_three_fds() {
        let mut b = BinderBroker::default();
        let (hw_cid, _hw_wake) = b.open_client(BinderDomain::HwBinder, 10).unwrap();
        let (sf_cid, _sf_wake) = b.open_client(BinderDomain::HwBinder, 20).unwrap();
        b.set_context_mgr_client(BinderDomain::HwBinder, hw_cid, 10)
            .unwrap();

        // Build a HIDL transaction carrying:
        //   offsets[0]: BINDER_TYPE_PTR (32-byte native_handle_t: version=12, numFds=3, numInts=2, 3 fds @ +12, 2 ints @ +24)
        //   offsets[1]: BINDER_TYPE_FDA (num_fds=3, parent=0, parent_offset=12)
        //   offsets[2]: BINDER_TYPE_PTR child buffer (16 bytes, HAS_PARENT, parent=0, parent_offset=24)
        let mut payload = Vec::new();
        let off0 = payload.len() as u64;
        payload.extend_from_slice(&make_ptr_obj(0, 0x7000_0000, 32, 0, 0));
        let off1 = payload.len() as u64;
        payload.extend_from_slice(&make_fda_obj(3, 0, 12));
        let off2 = payload.len() as u64;
        payload.extend_from_slice(&make_ptr_obj(
            BINDER_BUFFER_FLAG_HAS_PARENT,
            0x7000_1000,
            16,
            0,
            24,
        ));

        let mut sg_buf = vec![0u8; 48]; // 32 bytes (parent) + 16 bytes (child, already 8-byte aligned)
        sg_buf[0..4].copy_from_slice(&12u32.to_le_bytes()); // version
        sg_buf[4..8].copy_from_slice(&3u32.to_le_bytes()); // numFds
        sg_buf[8..12].copy_from_slice(&2u32.to_le_bytes()); // numInts
        // Placeholder sender fds 101, 102, 103
        sg_buf[12..16].copy_from_slice(&101u32.to_le_bytes());
        sg_buf[16..20].copy_from_slice(&102u32.to_le_bytes());
        sg_buf[20..24].copy_from_slice(&103u32.to_le_bytes());
        sg_buf[32..48].copy_from_slice(b"gralloc-metadata");

        let mut send_fds = Vec::new();
        for tag in [b"fd0!", b"fd1!", b"fd2!"] {
            let (r, w) = make_nonblock_pipe().unwrap();
            let mut wf = std::fs::File::from(w);
            wf.write_all(tag).unwrap();
            send_fds.push(r);
        }

        b.transact_v2(
            BinderDomain::HwBinder,
            sf_cid,
            20,
            201,
            1000,
            0,
            7,
            TF_ACCEPT_FDS,
            payload,
            vec![off0, off1, off2],
            sg_buf,
            send_fds,
        )
        .unwrap();

        let msg = b
            .recv_v2(BinderDomain::HwBinder, hw_cid, 10, 101)
            .unwrap()
            .unwrap();
        assert_eq!(msg.kind, BinderMsgKind::Transaction);
        assert_eq!(msg.offsets, vec![off0, off1, off2]);
        // BINDER_TYPE_PTR and BINDER_TYPE_FDA objects are preserved intact.
        assert_eq!(
            u32::from_le_bytes(msg.payload[0..4].try_into().unwrap()),
            BINDER_TYPE_PTR
        );
        assert_eq!(
            u32::from_le_bytes(msg.payload[40..44].try_into().unwrap()),
            BINDER_TYPE_FDA
        );
        assert_eq!(
            u32::from_le_bytes(msg.payload[72..76].try_into().unwrap()),
            BINDER_TYPE_PTR
        );
        // Embedded FDA fd slots in sg_buf were rewritten to sequential indices 0, 1, 2.
        assert_eq!(u32::from_le_bytes(msg.sg_buf[12..16].try_into().unwrap()), 0);
        assert_eq!(u32::from_le_bytes(msg.sg_buf[16..20].try_into().unwrap()), 1);
        assert_eq!(u32::from_le_bytes(msg.sg_buf[20..24].try_into().unwrap()), 2);
        assert_eq!(&msg.sg_buf[32..48], b"gralloc-metadata");
        assert_eq!(msg.fds.len(), 3);

        for (i, expected) in [b"fd0!", b"fd1!", b"fd2!"].iter().enumerate() {
            let mut buf = [0u8; 4];
            // SAFETY: The destination buffer is writable for the requested byte count.
            let n = unsafe { libc::read(msg.fds[i].as_raw_fd(), buf.as_mut_ptr().cast(), 4) };
            assert_eq!(n, 4);
            assert_eq!(&buf, *expected);
        }
    }

    #[test]
    fn death_notification_delivered_on_owner_close_and_clear_suppresses_it() {
        let mut b = BinderBroker::default();
        let (mgr_cid, _mgr_wake) = b.open_client(BinderDomain::Binder, 10).unwrap();
        let (svc_cid, _svc_wake) = b.open_client(BinderDomain::Binder, 20).unwrap();
        let (sub_cid, sub_wake) = b.open_client(BinderDomain::Binder, 30).unwrap();
        b.set_context_mgr_client(BinderDomain::Binder, mgr_cid, 10)
            .unwrap();

        // Register svc node with mgr and forward handle to sub.
        let obj = make_binder_obj(BINDER_TYPE_BINDER, 0x5555, 0x6666);
        b.transact_v2(
            BinderDomain::Binder,
            svc_cid,
            20,
            201,
            1000,
            0,
            1,
            TF_ONE_WAY,
            obj.to_vec(),
            vec![0],
            vec![],
            vec![],
        )
        .unwrap();
        let m = b
            .recv_v2(BinderDomain::Binder, mgr_cid, 10, 101)
            .unwrap()
            .unwrap();
        let mgr_h = u64::from_le_bytes(m.payload[8..16].try_into().unwrap()) as u32;

        // sub queries mgr; mgr replies with handle.
        b.transact_v2(
            BinderDomain::Binder,
            sub_cid,
            30,
            301,
            1000,
            0,
            2,
            0,
            vec![],
            vec![],
            vec![],
            vec![],
        )
        .unwrap();
        let _ = b.recv_v2(BinderDomain::Binder, mgr_cid, 10, 101).unwrap().unwrap();
        let h_obj = make_binder_obj(BINDER_TYPE_HANDLE, mgr_h as u64, 0);
        b.reply_v2(
            BinderDomain::Binder,
            mgr_cid,
            10,
            101,
            0,
            0,
            0,
            h_obj.to_vec(),
            vec![0],
            vec![],
            vec![],
        )
        .unwrap();
        let sub_rep = b
            .recv_v2(BinderDomain::Binder, sub_cid, 30, 301)
            .unwrap()
            .unwrap();
        let sub_h = u64::from_le_bytes(sub_rep.payload[8..16].try_into().unwrap()) as u32;

        // Drain sub wake pipe before requesting death notification.
        let mut drain = [0u8; 64];
        // SAFETY: The destination buffer is writable for the requested byte count.
        while unsafe { libc::read(sub_wake.as_raw_fd(), drain.as_mut_ptr().cast(), drain.len()) }
            > 0
        {}

        // Register two death cookies; clear one of them.
        b.request_death_notification(BinderDomain::Binder, sub_cid, 30, sub_h, 0xdead_beef_0001)
            .unwrap();
        b.request_death_notification(BinderDomain::Binder, sub_cid, 30, sub_h, 0xdead_beef_0002)
            .unwrap();
        b.clear_death_notification(BinderDomain::Binder, sub_cid, 30, sub_h, 0xdead_beef_0002)
            .unwrap();

        // Owner crashes / closes!
        b.close_all_for_vpid(20);

        // Subscriber wake_fd must be readable immediately.
        let mut pfd = [wc_unix_ipc::PollEntry::new(sub_wake.as_fd(), libc::POLLIN)];
        assert_eq!(wc_unix_ipc::poll_fds(&mut pfd, 50).unwrap(), 1);

        let dead = b
            .recv_v2(BinderDomain::Binder, sub_cid, 30, 301)
            .unwrap()
            .unwrap();
        assert_eq!(dead.kind, BinderMsgKind::DeadBinder);
        assert_eq!(dead.death_cookie, 0xdead_beef_0001);
        assert_eq!(dead.cookie, 0xdead_beef_0001);
        assert!(!dead.has_more);
        assert!(
            b.recv_v2(BinderDomain::Binder, sub_cid, 30, 301)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn weak_and_strong_binder_refcount_notifications() {
        let mut b = BinderBroker::default();
        let (mgr_cid, _mgr_wake) = b.open_client(BinderDomain::Binder, 10).unwrap();
        let (svc_cid, svc_wake) = b.open_client(BinderDomain::Binder, 20).unwrap();
        b.set_context_mgr_client(BinderDomain::Binder, mgr_cid, 10)
            .unwrap();

        // Drain svc wake pipe.
        let mut drain = [0u8; 64];
        // SAFETY: The destination buffer is writable for the requested byte count.
        while unsafe { libc::read(svc_wake.as_raw_fd(), drain.as_mut_ptr().cast(), drain.len()) }
            > 0
        {}

        // First send WEAK_BINDER -> owner receives BR_INCREFS only.
        let weak_obj = make_binder_obj(BINDER_TYPE_WEAK_BINDER, 0xaaaa, 0xbbbb);
        b.transact_v2(
            BinderDomain::Binder,
            svc_cid,
            20,
            201,
            1000,
            0,
            1,
            TF_ONE_WAY,
            weak_obj.to_vec(),
            vec![0],
            vec![],
            vec![],
        )
        .unwrap();
        let ev1 = b
            .recv_v2(BinderDomain::Binder, svc_cid, 20, 201)
            .unwrap()
            .unwrap();
        assert_eq!(ev1.kind, BinderMsgKind::RefNotify);
        assert_eq!(
            ev1.ref_events,
            vec![BinderRefEvent {
                binder_ptr: 0xaaaa,
                cookie: 0xbbbb,
                strong: false,
            }]
        );

        // Next send strong BINDER for same node -> owner receives BR_ACQUIRE (no duplicate BR_INCREFS).
        let strong_obj = make_binder_obj(BINDER_TYPE_BINDER, 0xaaaa, 0xbbbb);
        b.transact_v2(
            BinderDomain::Binder,
            svc_cid,
            20,
            201,
            1000,
            0,
            2,
            TF_ONE_WAY,
            strong_obj.to_vec(),
            vec![0],
            vec![],
            vec![],
        )
        .unwrap();
        let ev2 = b
            .recv_v2(BinderDomain::Binder, svc_cid, 20, 201)
            .unwrap()
            .unwrap();
        assert_eq!(ev2.kind, BinderMsgKind::RefNotify);
        assert_eq!(
            ev2.ref_events,
            vec![BinderRefEvent {
                binder_ptr: 0xaaaa,
                cookie: 0xbbbb,
                strong: true,
            }]
        );
    }

    #[test]
    fn wake_pipe_stays_armed_for_other_thread_direct_queue_and_drains_when_empty() {
        let mut b = BinderBroker::default();
        let (srv_cid, srv_wake) = b.open_client(BinderDomain::Binder, 10).unwrap();
        b.set_context_mgr(BinderDomain::Binder, 10).unwrap();
        let (cli_cid, cli_wake) = b.open_client(BinderDomain::Binder, 20).unwrap();

        let is_readable = |fd: &OwnedFd| -> bool {
            let mut pfd = [wc_unix_ipc::PollEntry::new(fd.as_fd(), libc::POLLIN)];
            wc_unix_ipc::poll_fds(&mut pfd, 0).unwrap() > 0 && (pfd[0].revents & libc::POLLIN) != 0
        };

        assert!(!is_readable(&cli_wake));
        assert!(!is_readable(&srv_wake));

        // Thread 201 sends sync txn to server; server pops and replies to 201.
        b.transact_v2(
            BinderDomain::Binder,
            cli_cid,
            20,
            201,
            1000,
            0,
            1,
            0,
            b"ping".to_vec(),
            vec![],
            vec![],
            vec![],
        )
        .unwrap();
        assert!(is_readable(&srv_wake));
        let req = b.recv_v2(BinderDomain::Binder, srv_cid, 10, 101).unwrap().unwrap();
        assert!(!req.has_more);
        assert!(!is_readable(&srv_wake));

        b.reply_v2(
            BinderDomain::Binder,
            srv_cid,
            10,
            101,
            0,
            0,
            0,
            b"pong".to_vec(),
            vec![],
            vec![],
            vec![],
        )
        .unwrap();
        assert!(is_readable(&cli_wake));

        // Sibling thread 202 wakes up first and gets None: wake_fd MUST remain armed for 201.
        assert!(b.recv_v2(BinderDomain::Binder, cli_cid, 20, 202).unwrap().is_none());
        assert!(is_readable(&cli_wake));

        // Target thread 201 pops its reply: wake_fd MUST now be atomically drained.
        let rep = b.recv_v2(BinderDomain::Binder, cli_cid, 20, 201).unwrap().unwrap();
        assert_eq!(rep.kind, BinderMsgKind::Reply);
        assert!(!rep.has_more);
        assert!(!is_readable(&cli_wake));
    }

    #[test]
    fn non_looper_thread_cannot_steal_incoming_or_death_notifications() {
        let mut b = BinderBroker::default();
        let (srv_cid, srv_wake) = b.open_client(BinderDomain::Binder, 10).unwrap();
        b.set_context_mgr_client(BinderDomain::Binder, srv_cid, 10)
            .unwrap();
        let (cli_cid, _cli_wake) = b.open_client(BinderDomain::Binder, 20).unwrap();

        let is_readable = |fd: &OwnedFd| -> bool {
            let mut pfd = [wc_unix_ipc::PollEntry::new(fd.as_fd(), libc::POLLIN)];
            wc_unix_ipc::poll_fds(&mut pfd, 0).unwrap() > 0 && (pfd[0].revents & libc::POLLIN) != 0
        };

        // Server registers thread 101 as its Binder looper; thread 102 is a non-looper (e.g. AudioDeviceBroker).
        b.looper_ctl(BinderDomain::Binder, srv_cid, 10, 101, BinderLooperOp::Enter)
            .unwrap();

        // Client sends a sync transaction to server.
        b.transact_v2(
            BinderDomain::Binder,
            cli_cid,
            20,
            201,
            1000,
            0,
            42,
            0,
            b"sync-req".to_vec(),
            vec![],
            vec![],
            vec![],
        )
        .unwrap();
        assert!(is_readable(&srv_wake));

        // Non-looper thread 102 calls recv_v2 (e.g. post-write of TF_ONE_WAY / flushCommands):
        // it MUST NOT steal cli's sync transaction from `incoming`, and `srv_wake` MUST stay armed.
        assert!(
            b.recv_v2(BinderDomain::Binder, srv_cid, 10, 102)
                .unwrap()
                .is_none()
        );
        assert!(is_readable(&srv_wake));

        // Real looper thread 101 pops the transaction and drains the wake pipe.
        let req = b
            .recv_v2(BinderDomain::Binder, srv_cid, 10, 101)
            .unwrap()
            .unwrap();
        assert_eq!(req.kind, BinderMsgKind::Transaction);
        assert_eq!(req.code, 42);
        assert_eq!(req.payload, b"sync-req");
        assert!(!is_readable(&srv_wake));
    }

    #[test]
    fn looper_with_active_reply_stack_or_oneway_cannot_steal_incoming() {
        let mut b = BinderBroker::default();
        let (srv_cid, srv_wake) = b.open_client(BinderDomain::Binder, 10).unwrap();
        b.set_context_mgr_client(BinderDomain::Binder, srv_cid, 10)
            .unwrap();
        let (cli_cid, _cli_wake) = b.open_client(BinderDomain::Binder, 20).unwrap();

        let is_readable = |fd: &OwnedFd| -> bool {
            let mut pfd = [wc_unix_ipc::PollEntry::new(fd.as_fd(), libc::POLLIN)];
            wc_unix_ipc::poll_fds(&mut pfd, 0).unwrap() > 0 && (pfd[0].revents & libc::POLLIN) != 0
        };

        b.looper_ctl(BinderDomain::Binder, srv_cid, 10, 101, BinderLooperOp::Enter)
            .unwrap();
        b.looper_ctl(BinderDomain::Binder, srv_cid, 10, 102, BinderLooperOp::Register)
            .unwrap();

        // Client sends sync txn #1 and sync txn #2 to server.
        b.transact_v2(
            BinderDomain::Binder,
            cli_cid,
            20,
            201,
            1000,
            0,
            1,
            0,
            b"req1".to_vec(),
            vec![],
            vec![],
            vec![],
        )
        .unwrap();
        b.transact_v2(
            BinderDomain::Binder,
            cli_cid,
            20,
            202,
            1000,
            0,
            2,
            0,
            b"req2".to_vec(),
            vec![],
            vec![],
            vec![],
        )
        .unwrap();

        // Looper 101 pops txn #1 (its reply_stack now has (cli_cid, 201)).
        let m1 = b
            .recv_v2(BinderDomain::Binder, srv_cid, 10, 101)
            .unwrap()
            .unwrap();
        assert_eq!(m1.code, 1);

        // While handling txn #1, looper 101 calls recv_v2 (e.g. after sending a TF_ONE_WAY):
        // it MUST NOT pop txn #2 (which would push 202 onto 101's reply_stack!).
        assert!(
            b.recv_v2(BinderDomain::Binder, srv_cid, 10, 101)
                .unwrap()
                .is_none()
        );
        assert!(is_readable(&srv_wake));

        // Looper 102 pops txn #2 cleanly.
        let m2 = b
            .recv_v2(BinderDomain::Binder, srv_cid, 10, 102)
            .unwrap()
            .unwrap();
        assert_eq!(m2.code, 2);

        // Looper 101 replies to txn #1 -> MUST reach cli thread 201, NOT 202!
        b.reply_v2(
            BinderDomain::Binder,
            srv_cid,
            10,
            101,
            0,
            0,
            0,
            b"rep1".to_vec(),
            vec![],
            vec![],
            vec![],
        )
        .unwrap();
        let r1 = b
            .recv_v2(BinderDomain::Binder, cli_cid, 20, 201)
            .unwrap()
            .unwrap();
        assert_eq!(r1.payload, b"rep1");

        // Now test looper 101 sending a TF_ONE_WAY while idle/handling oneway:
        // immediate post-write recv_v2 must skip `incoming`, then subsequent recv_v2 pops it.
        b.transact_v2(
            BinderDomain::Binder,
            srv_cid,
            10,
            101,
            0,
            0,
            99,
            TF_ONE_WAY,
            b"oneway".to_vec(),
            vec![],
            vec![],
            vec![],
        )
        .unwrap();
        assert!(
            b.recv_v2(BinderDomain::Binder, srv_cid, 10, 101)
                .unwrap()
                .is_none()
        );
        let ow = b
            .recv_v2(BinderDomain::Binder, srv_cid, 10, 101)
            .unwrap()
            .unwrap();
        assert_eq!(ow.code, 99);
    }

    #[test]
    fn reply_v2_translate_error_delivers_dead_reply_to_waiting_caller() {
        let mut b = BinderBroker::default();
        let (srv_cid, _srv_wake) = b.open_client(BinderDomain::Binder, 10).unwrap();
        b.set_context_mgr_client(BinderDomain::Binder, srv_cid, 10)
            .unwrap();
        let (cli_cid, cli_wake) = b.open_client(BinderDomain::Binder, 20).unwrap();

        b.looper_ctl(BinderDomain::Binder, srv_cid, 10, 101, BinderLooperOp::Enter)
            .unwrap();

        // Client 201 sends sync txn to server.
        b.transact_v2(
            BinderDomain::Binder,
            cli_cid,
            20,
            201,
            1000,
            0,
            7,
            0,
            b"ping".to_vec(),
            vec![],
            vec![],
            vec![],
        )
        .unwrap();
        let _ = b
            .recv_v2(BinderDomain::Binder, srv_cid, 10, 101)
            .unwrap()
            .unwrap();

        // Server attempts to reply with an unknown/dead BINDER_TYPE_HANDLE (handle=999).
        let bad_handle = make_binder_obj(BINDER_TYPE_HANDLE, 999, 0);
        let err = b.reply_v2(
            BinderDomain::Binder,
            srv_cid,
            10,
            101,
            0,
            0,
            0,
            bad_handle.to_vec(),
            vec![0],
            vec![],
            vec![],
        );
        assert_eq!(err, Err(-libc::EINVAL));

        // Waiting caller 201 MUST receive BR_DEAD_REPLY instead of hanging forever!
        let mut pfd = [wc_unix_ipc::PollEntry::new(cli_wake.as_fd(), libc::POLLIN)];
        assert_eq!(wc_unix_ipc::poll_fds(&mut pfd, 50).unwrap(), 1);
        let dead = b
            .recv_v2(BinderDomain::Binder, cli_cid, 20, 201)
            .unwrap()
            .unwrap();
        assert_eq!(dead.kind, BinderMsgKind::DeadReply);
        assert_eq!(dead.sender_vpid, 10);
    }

    #[test]
    fn dump_inflight_reports_pending_sync_replies_and_queues() {
        let mut b = BinderBroker::default();
        let (srv_cid, _srv_wake) = b.open_client(BinderDomain::Binder, 58).unwrap();
        b.set_context_mgr_client(BinderDomain::Binder, srv_cid, 58)
            .unwrap();
        let (cli_cid, _cli_wake) = b.open_client(BinderDomain::Binder, 89).unwrap();

        b.transact_v2(
            BinderDomain::Binder,
            cli_cid,
            89,
            142,
            1000,
            0,
            33,
            0,
            b"req".to_vec(),
            vec![],
            vec![],
            vec![],
        )
        .unwrap();

        let dump = b.dump_inflight();
        assert!(dump.contains("vpid=58"), "dump was:\n{dump}");
        assert!(dump.contains("incoming=1"), "dump was:\n{dump}");
        assert!(dump.contains("code=33"), "dump was:\n{dump}");
        assert!(dump.contains("vpid=89"), "dump was:\n{dump}");
        assert!(dump.contains("vtid=142"), "dump was:\n{dump}");
        assert!(dump.contains("pending_sync_replies=1"), "dump was:\n{dump}");
    }

    #[test]
    fn dead_client_handle_in_parcel_does_not_poison_live_server_or_break_reply_binders() {
        // Reproduces live Android 13 sequence:
        // - SurfaceFlinger (vpid 60) registers ISurfaceComposer with servicemanager (vpid 10).
        // - Both system_server (vpid 85) and com.android.systemui (vpid 93) hold handles to
        //   SurfaceFlinger; systemui also passes an IWindow BBinder to system_server and
        //   SurfaceFlinger, and SurfaceFlinger links death notifications on systemui's handle.
        // - systemui (vpid 93) crashes -> SurfaceFlinger receives BR_DEAD_BINDER and calls
        //   BC_CLEAR_DEATH_NOTIFICATION (BpBinder::onLastStrongRef).
        // - system_server then sends a sync transaction to SurfaceFlinger whose parcel still
        //   carries systemui's now-dead handle (e.g. InputWindowInfo token in setTransactionState),
        //   and subsequently calls createConnection() + getDisplayDecorationSupport().
        // - Neither transact_v2 nor reply_v2 may fail with -ENOENT / BR_DEAD_REPLY, and
        //   createConnection()'s BC_REPLY must translate SurfaceFlinger's fresh BBinder cleanly.
        let mut b = BinderBroker::default();
        let (mgr_cid, _mgr_wake) = b.open_client(BinderDomain::Binder, 10).unwrap();
        let (sf_cid, _sf_wake) = b.open_client(BinderDomain::Binder, 60).unwrap();
        let (ss_cid, _ss_wake) = b.open_client(BinderDomain::Binder, 85).unwrap();
        let (ui_cid, _ui_wake) = b.open_client(BinderDomain::Binder, 93).unwrap();
        b.set_context_mgr_client(BinderDomain::Binder, mgr_cid, 10)
            .unwrap();
        b.looper_ctl(BinderDomain::Binder, mgr_cid, 10, 101, BinderLooperOp::Enter)
            .unwrap();
        b.looper_ctl(BinderDomain::Binder, sf_cid, 60, 601, BinderLooperOp::Enter)
            .unwrap();

        // 1. SurfaceFlinger registers ISurfaceComposer (0x5f00, 0x5f01) with servicemanager.
        let sf_obj = make_binder_obj(BINDER_TYPE_BINDER, 0x5f00, 0x5f01);
        b.transact_v2(
            BinderDomain::Binder,
            sf_cid,
            60,
            602,
            1000,
            0,
            1,
            TF_ONE_WAY,
            sf_obj.to_vec(),
            vec![0],
            vec![],
            vec![],
        )
        .unwrap();
        let reg = b.recv_v2(BinderDomain::Binder, mgr_cid, 10, 101).unwrap().unwrap();
        let mgr_sf_h = u64::from_le_bytes(reg.payload[8..16].try_into().unwrap()) as u32;
        // Drain SurfaceFlinger's BR_INCREFS / BR_ACQUIRE RefNotify.
        let _ = b.recv_v2(BinderDomain::Binder, sf_cid, 60, 601).unwrap();

        // Helper: query servicemanager for SurfaceFlinger handle.
        let mut get_sf_handle = |cid: u64, vpid: i32, vtid: i32| -> u32 {
            b.transact_v2(
                BinderDomain::Binder,
                cid,
                vpid,
                vtid,
                1000,
                0,
                2,
                0,
                vec![],
                vec![],
                vec![],
                vec![],
            )
            .unwrap();
            let _ = b.recv_v2(BinderDomain::Binder, mgr_cid, 10, 101).unwrap().unwrap();
            let h_obj = make_binder_obj(BINDER_TYPE_HANDLE, mgr_sf_h as u64, 0);
            b.reply_v2(
                BinderDomain::Binder,
                mgr_cid,
                10,
                101,
                0,
                0,
                0,
                h_obj.to_vec(),
                vec![0],
                vec![],
                vec![],
            )
            .unwrap();
            let rep = b.recv_v2(BinderDomain::Binder, cid, vpid, vtid).unwrap().unwrap();
            assert_eq!(rep.kind, BinderMsgKind::Reply);
            u64::from_le_bytes(rep.payload[8..16].try_into().unwrap()) as u32
        };

        let ss_sf_h = get_sf_handle(ss_cid, 85, 851);
        let ui_sf_h = get_sf_handle(ui_cid, 93, 931);

        // 2. systemui exports an IWindow BBinder (0x9300, 0x9301) to SurfaceFlinger, and
        //    SurfaceFlinger forwards it to system_server (also linking death notification on it).
        let ui_win_obj = make_binder_obj(BINDER_TYPE_BINDER, 0x9300, 0x9301);
        b.transact_v2(
            BinderDomain::Binder,
            ui_cid,
            93,
            931,
            1000,
            ui_sf_h,
            10,
            TF_ONE_WAY,
            ui_win_obj.to_vec(),
            vec![0],
            vec![],
            vec![],
        )
        .unwrap();
        let sf_got_ui = b.recv_v2(BinderDomain::Binder, sf_cid, 60, 601).unwrap().unwrap();
        let sf_ui_h = u64::from_le_bytes(sf_got_ui.payload[8..16].try_into().unwrap()) as u32;
        b.request_death_notification(BinderDomain::Binder, sf_cid, 60, sf_ui_h, 0xdead_9300)
            .unwrap();

        // system_server also gets a handle to systemui's IWindow node via SurfaceFlinger reply.
        b.transact_v2(
            BinderDomain::Binder,
            ss_cid,
            85,
            851,
            1000,
            ss_sf_h,
            11,
            0,
            vec![],
            vec![],
            vec![],
            vec![],
        )
        .unwrap();
        let _ = b.recv_v2(BinderDomain::Binder, sf_cid, 60, 601).unwrap().unwrap();
        let sf_ui_obj = make_binder_obj(BINDER_TYPE_HANDLE, sf_ui_h as u64, 0);
        b.reply_v2(
            BinderDomain::Binder,
            sf_cid,
            60,
            601,
            1000,
            0,
            0,
            sf_ui_obj.to_vec(),
            vec![0],
            vec![],
            vec![],
        )
        .unwrap();
        let ss_got_ui = b.recv_v2(BinderDomain::Binder, ss_cid, 85, 851).unwrap().unwrap();
        assert_eq!(ss_got_ui.kind, BinderMsgKind::Reply);
        let ss_ui_h = u64::from_le_bytes(ss_got_ui.payload[8..16].try_into().unwrap()) as u32;

        // 3. com.android.systemui (vpid 93) crashes!
        b.close_all_for_vpid(93);

        // SurfaceFlinger receives BR_DEAD_BINDER and unlinks death recipient (onLastStrongRef).
        let dead_notif = b.recv_v2(BinderDomain::Binder, sf_cid, 60, 601).unwrap().unwrap();
        assert_eq!(dead_notif.kind, BinderMsgKind::DeadBinder);
        assert_eq!(dead_notif.death_cookie, 0xdead_9300);
        b.clear_death_notification(BinderDomain::Binder, sf_cid, 60, sf_ui_h, 0xdead_9300)
            .unwrap();

        // Direct transaction to dead systemui handle MUST still fail with -ENOENT (DEAD_OBJECT).
        assert_eq!(
            b.transact_v2(
                BinderDomain::Binder,
                ss_cid,
                85,
                851,
                1000,
                ss_ui_h,
                99,
                0,
                vec![],
                vec![],
                vec![],
                vec![],
            ),
            Err(-libc::ENOENT)
        );

        // 4. system_server sends setTransactionState to LIVE SurfaceFlinger with a parcel
        //    carrying systemui's now-dead IWindow handle: MUST succeed without BR_DEAD_REPLY!
        let dead_win_in_parcel = make_binder_obj(BINDER_TYPE_HANDLE, ss_ui_h as u64, 0);
        let dst_vpid = b
            .transact_v2(
                BinderDomain::Binder,
                ss_cid,
                85,
                851,
                1000,
                ss_sf_h,
                20, // setTransactionState
                0,
                dead_win_in_parcel.to_vec(),
                vec![0],
                vec![],
                vec![],
            )
            .unwrap();
        assert_eq!(dst_vpid, 60);

        let sf_txn = b.recv_v2(BinderDomain::Binder, sf_cid, 60, 601).unwrap().unwrap();
        assert_eq!(sf_txn.kind, BinderMsgKind::Transaction);
        assert_eq!(sf_txn.code, 20);
        assert_eq!(sf_txn.target_ptr, 0x5f00);
        let translated_dead_h =
            u64::from_le_bytes(sf_txn.payload[8..16].try_into().unwrap()) as u32;
        assert_eq!(translated_dead_h, sf_ui_h);

        // Subscribing to death notification on the dead handle must immediately deliver BR_DEAD_BINDER.
        b.request_death_notification(
            BinderDomain::Binder,
            sf_cid,
            60,
            translated_dead_h,
            0xdead_9301,
        )
        .unwrap();

        // SurfaceFlinger replies to setTransactionState (even echoing the dead handle back!).
        let echo_dead = make_binder_obj(BINDER_TYPE_HANDLE, translated_dead_h as u64, 0);
        b.reply_v2(
            BinderDomain::Binder,
            sf_cid,
            60,
            601,
            1000,
            0,
            0,
            echo_dead.to_vec(),
            vec![0],
            vec![],
            vec![],
        )
        .unwrap();
        let ss_rep = b.recv_v2(BinderDomain::Binder, ss_cid, 85, 851).unwrap().unwrap();
        assert_eq!(ss_rep.kind, BinderMsgKind::Reply);
        let echoed_h = u64::from_le_bytes(ss_rep.payload[8..16].try_into().unwrap()) as u32;
        assert_eq!(echoed_h, ss_ui_h);

        // Drain the immediate BR_DEAD_BINDER on SurfaceFlinger.
        let dead2 = b.recv_v2(BinderDomain::Binder, sf_cid, 60, 601).unwrap().unwrap();
        assert_eq!(dead2.kind, BinderMsgKind::DeadBinder);
        assert_eq!(dead2.death_cookie, 0xdead_9301);

        // 5. system_server now calls ISurfaceComposer::createConnection() and receives a brand-new
        //    SurfaceFlinger::Client BBinder (0x5f10, 0x5f11) in BC_REPLY!
        b.transact_v2(
            BinderDomain::Binder,
            ss_cid,
            85,
            851,
            1000,
            ss_sf_h,
            21, // CREATE_CONNECTION
            0,
            b"createConnection".to_vec(),
            vec![],
            vec![],
            vec![],
        )
        .unwrap();
        let cc_req = b.recv_v2(BinderDomain::Binder, sf_cid, 60, 601).unwrap().unwrap();
        assert_eq!(cc_req.kind, BinderMsgKind::Transaction);
        assert_eq!(cc_req.code, 21);

        let new_client_bbinder = make_binder_obj(BINDER_TYPE_BINDER, 0x5f10, 0x5f11);
        b.reply_v2(
            BinderDomain::Binder,
            sf_cid,
            60,
            601,
            1000,
            0,
            0,
            new_client_bbinder.to_vec(),
            vec![0],
            vec![],
            vec![],
        )
        .unwrap();
        let cc_rep = b.recv_v2(BinderDomain::Binder, ss_cid, 85, 851).unwrap().unwrap();
        assert_eq!(cc_rep.kind, BinderMsgKind::Reply);
        let rep_type = u32::from_le_bytes(cc_rep.payload[0..4].try_into().unwrap());
        let new_client_h = u64::from_le_bytes(cc_rep.payload[8..16].try_into().unwrap()) as u32;
        assert_eq!(rep_type, BINDER_TYPE_HANDLE);
        assert!(new_client_h >= 1);

        // SurfaceFlinger receives BR_INCREFS + BR_ACQUIRE for the new Client BBinder.
        let sf_refs = b.recv_v2(BinderDomain::Binder, sf_cid, 60, 601).unwrap().unwrap();
        assert_eq!(sf_refs.kind, BinderMsgKind::RefNotify);
        assert_eq!(
            sf_refs.ref_events,
            vec![
                BinderRefEvent {
                    binder_ptr: 0x5f10,
                    cookie: 0x5f11,
                    strong: false,
                },
                BinderRefEvent {
                    binder_ptr: 0x5f10,
                    cookie: 0x5f11,
                    strong: true,
                },
            ]
        );

        // system_server can immediately transact on the new Client handle AND call getDisplayDecorationSupport.
        b.transact_v2(
            BinderDomain::Binder,
            ss_cid,
            85,
            851,
            1000,
            new_client_h,
            22,
            0,
            b"createSurface".to_vec(),
            vec![],
            vec![],
            vec![],
        )
        .unwrap();
        let cs_req = b.recv_v2(BinderDomain::Binder, sf_cid, 60, 601).unwrap().unwrap();
        assert_eq!(cs_req.target_ptr, 0x5f10);
        assert_eq!(cs_req.cookie, 0x5f11);
        b.reply_v2(
            BinderDomain::Binder,
            sf_cid,
            60,
            601,
            1000,
            0,
            0,
            b"ok".to_vec(),
            vec![],
            vec![],
            vec![],
        )
        .unwrap();
        let cs_rep = b.recv_v2(BinderDomain::Binder, ss_cid, 85, 851).unwrap().unwrap();
        assert_eq!(cs_rep.kind, BinderMsgKind::Reply);
        assert_eq!(cs_rep.payload, b"ok");

        // Dead nodes are garbage-collected once all clients holding handles to them close.
        b.close_all_for_vpid(85);
        b.close_all_for_vpid(60);
        let dom = b.domains.get(&BinderDomain::Binder).unwrap();
        assert!(
            dom.nodes.values().all(|n| n.owner_vpid != 93),
            "dead node for vpid 93 should be GC'd once no living client holds a handle to it"
        );
    }

    #[test]
    fn binder_node_address_reuse_with_new_cookie_allocates_fresh_node_and_ref_notifs() {
        let mut b = BinderBroker::default();
        let (mgr_cid, _mgr_wake) = b.open_client(BinderDomain::Binder, 10).unwrap();
        let (sf_cid, _sf_wake) = b.open_client(BinderDomain::Binder, 60).unwrap();
        let (ss_cid, _ss_wake) = b.open_client(BinderDomain::Binder, 85).unwrap();
        b.set_context_mgr_client(BinderDomain::Binder, mgr_cid, 10)
            .unwrap();
        b.looper_ctl(BinderDomain::Binder, sf_cid, 60, 601, BinderLooperOp::Enter)
            .unwrap();

        // Export BBinder #1 at (ptr=0x7000, cookie=0x1111) to mgr.
        let obj1 = make_binder_obj(BINDER_TYPE_BINDER, 0x7000, 0x1111);
        b.transact_v2(
            BinderDomain::Binder,
            sf_cid,
            60,
            601,
            1000,
            0,
            1,
            TF_ONE_WAY,
            obj1.to_vec(),
            vec![0],
            vec![],
            vec![],
        )
        .unwrap();
        let m1 = b.recv_v2(BinderDomain::Binder, mgr_cid, 10, 101).unwrap().unwrap();
        let mgr_h1 = u64::from_le_bytes(m1.payload[8..16].try_into().unwrap()) as u32;
        b.complete_async(BinderDomain::Binder, mgr_cid, m1.async_token)
            .unwrap();
        let _ = b.recv_v2(BinderDomain::Binder, sf_cid, 60, 601).unwrap().unwrap();

        // Now SF frees BBinder #1 and allocates BBinder #2 at the SAME ptr=0x7000, cookie=0x2222.
        let obj2 = make_binder_obj(BINDER_TYPE_BINDER, 0x7000, 0x2222);
        b.transact_v2(
            BinderDomain::Binder,
            sf_cid,
            60,
            601,
            1000,
            0,
            2,
            TF_ONE_WAY,
            obj2.to_vec(),
            vec![0],
            vec![],
            vec![],
        )
        .unwrap();
        let m2 = b.recv_v2(BinderDomain::Binder, mgr_cid, 10, 101).unwrap().unwrap();
        let mgr_h2 = u64::from_le_bytes(m2.payload[8..16].try_into().unwrap()) as u32;
        assert_ne!(mgr_h1, mgr_h2);

        // SF must receive fresh BR_INCREFS + BR_ACQUIRE for the new cookie=0x2222.
        let ref2 = b.recv_v2(BinderDomain::Binder, sf_cid, 60, 601).unwrap().unwrap();
        assert_eq!(ref2.kind, BinderMsgKind::RefNotify);
        assert_eq!(
            ref2.ref_events,
            vec![
                BinderRefEvent {
                    binder_ptr: 0x7000,
                    cookie: 0x2222,
                    strong: false,
                },
                BinderRefEvent {
                    binder_ptr: 0x7000,
                    cookie: 0x2222,
                    strong: true,
                },
            ]
        );

        // Transacting on the old handle fails with -ENOENT, while the new handle delivers cookie=0x2222.
        assert_eq!(
            b.transact_v2(
                BinderDomain::Binder,
                mgr_cid,
                10,
                101,
                0,
                mgr_h1,
                7,
                TF_ONE_WAY,
                vec![],
                vec![],
                vec![],
                vec![],
            ),
            Err(-libc::ENOENT)
        );
        b.transact_v2(
            BinderDomain::Binder,
            mgr_cid,
            10,
            101,
            0,
            mgr_h2,
            8,
            TF_ONE_WAY,
            vec![],
            vec![],
            vec![],
            vec![],
        )
        .unwrap();
        let got = b.recv_v2(BinderDomain::Binder, sf_cid, 60, 601).unwrap().unwrap();
        assert_eq!(got.target_ptr, 0x7000);
        assert_eq!(got.cookie, 0x2222);
        let _ = ss_cid;
    }

    #[test]
    fn null_binder_object_in_offsets_is_preserved_not_minted_as_handle() {
        let mut b = BinderBroker::default();
        let (mgr_cid, _mgr_wake) = b.open_client(BinderDomain::Binder, 10).unwrap();
        let (cli_cid, _cli_wake) = b.open_client(BinderDomain::Binder, 20).unwrap();
        b.set_context_mgr_client(BinderDomain::Binder, mgr_cid, 10)
            .unwrap();

        let null_obj = make_binder_obj(BINDER_TYPE_BINDER, 0, 0);
        b.transact_v2(
            BinderDomain::Binder,
            cli_cid,
            20,
            201,
            1000,
            0,
            1,
            TF_ONE_WAY,
            null_obj.to_vec(),
            vec![0],
            vec![],
            vec![],
        )
        .unwrap();
        let msg = b.recv_v2(BinderDomain::Binder, mgr_cid, 10, 101).unwrap().unwrap();
        assert_eq!(
            u32::from_le_bytes(msg.payload[0..4].try_into().unwrap()),
            BINDER_TYPE_BINDER
        );
        assert_eq!(
            u64::from_le_bytes(msg.payload[8..16].try_into().unwrap()),
            0
        );
        assert_eq!(
            u64::from_le_bytes(msg.payload[16..24].try_into().unwrap()),
            0
        );
        assert!(b.recv_v2(BinderDomain::Binder, cli_cid, 20, 201).unwrap().is_none());
    }

    #[test]
    fn dead_caller_thread_exit_does_not_create_ghost_wake_on_server_close() {
        let mut b = BinderBroker::default();
        let (srv_cid, _srv_wake) = b.open_client(BinderDomain::Binder, 10).unwrap();
        let (cli_cid, cli_wake) = b.open_client(BinderDomain::Binder, 20).unwrap();
        b.set_context_mgr_client(BinderDomain::Binder, srv_cid, 10)
            .unwrap();

        // Client thread 201 sends a sync txn, then exits via BINDER_THREAD_EXIT before reply.
        b.transact_v2(
            BinderDomain::Binder,
            cli_cid,
            20,
            201,
            1000,
            0,
            1,
            0,
            b"hi".to_vec(),
            vec![],
            vec![],
            vec![],
        )
        .unwrap();
        let _ = b.recv_v2(BinderDomain::Binder, srv_cid, 10, 101).unwrap().unwrap();
        b.looper_ctl(
            BinderDomain::Binder,
            cli_cid,
            20,
            201,
            BinderLooperOp::ThreadExit,
        )
        .unwrap();

        // Server closes -> must NOT create a ghost thread entry or arm cli_wake forever.
        b.close_client(BinderDomain::Binder, srv_cid);
        let mut pfd = [wc_unix_ipc::PollEntry::new(cli_wake.as_fd(), libc::POLLIN)];
        assert_eq!(wc_unix_ipc::poll_fds(&mut pfd, 0).unwrap(), 0);
    }

    #[test]
    fn oneway_many_binders_refs_stay_on_sender_thread_not_stolen_by_sibling_looper() {
        let mut b = BinderBroker::default();
        let (srv_cid, _srv_wake) = b.open_client(BinderDomain::Binder, 10).unwrap();
        let (cli_cid, cli_wake) = b.open_client(BinderDomain::Binder, 93).unwrap();
        b.set_context_mgr_client(BinderDomain::Binder, srv_cid, 10)
            .unwrap();
        // Register sibling looper thread 94 on the same client (like SystemUI binder pool).
        b.looper_ctl(
            BinderDomain::Binder,
            cli_cid,
            93,
            94,
            BinderLooperOp::Enter,
        )
        .unwrap();

        // Main thread 93 sends a single oneway transaction exporting 15 BBinders (30 ref events),
        // mirroring OverviewProxyService.onInitialize(Bundle).
        let n_binders = 15usize;
        let mut payload = Vec::with_capacity(n_binders * FLAT_BINDER_OBJ_SIZE);
        let mut offsets = Vec::with_capacity(n_binders);
        let mut expected_refs = Vec::with_capacity(n_binders * 2);
        for i in 0..n_binders {
            let ptr = 0x1000_0000u64 + (i as u64) * 0x100;
            let cookie = 0x2000_0000u64 + (i as u64) * 0x100;
            offsets.push(payload.len() as u64);
            payload.extend_from_slice(&make_binder_obj(BINDER_TYPE_BINDER, ptr, cookie));
            expected_refs.push(BinderRefEvent {
                binder_ptr: ptr,
                cookie,
                strong: false,
            });
            expected_refs.push(BinderRefEvent {
                binder_ptr: ptr,
                cookie,
                strong: true,
            });
        }

        b.transact_v2(
            BinderDomain::Binder,
            cli_cid,
            93,
            93,
            1000,
            0,
            1,
            TF_ONE_WAY,
            payload,
            offsets,
            vec![],
            vec![],
        )
        .unwrap();

        // Sibling looper thread 94 polling recv_v2 concurrently MUST NOT steal thread 93's refs!
        assert!(
            b.recv_v2(BinderDomain::Binder, cli_cid, 93, 94)
                .unwrap()
                .is_none(),
            "sibling looper must never steal sender_vtid's self-exported ref events"
        );
        // Wake pipe must remain armed for thread 93's pending ref events.
        let mut pfd = [wc_unix_ipc::PollEntry::new(cli_wake.as_fd(), libc::POLLIN)];
        assert_eq!(wc_unix_ipc::poll_fds(&mut pfd, 0).unwrap(), 1);

        // Sending thread 93 receives all 30 BR_INCREFS/BR_ACQUIRE events in exact order.
        let ref_msg = b
            .recv_v2(BinderDomain::Binder, cli_cid, 93, 93)
            .unwrap()
            .expect("sender_vtid must receive RefNotify for its 15 exported binders");
        assert_eq!(ref_msg.kind, BinderMsgKind::RefNotify);
        assert_eq!(ref_msg.ref_events, expected_refs);
        assert!(!ref_msg.has_more);

        // Nothing remains for thread 93 and wake pipe is drained.
        assert!(
            b.recv_v2(BinderDomain::Binder, cli_cid, 93, 93)
                .unwrap()
                .is_none()
        );
        assert_eq!(wc_unix_ipc::poll_fds(&mut pfd, 0).unwrap(), 0);
    }

    #[test]
    fn sync_many_binders_delivers_refs_before_fast_reply_and_chunks_over_128_refs() {
        let mut b = BinderBroker::default();
        let (srv_cid, _srv_wake) = b.open_client(BinderDomain::Binder, 10).unwrap();
        let (cli_cid, _cli_wake) = b.open_client(BinderDomain::Binder, 93).unwrap();
        b.set_context_mgr_client(BinderDomain::Binder, srv_cid, 10)
            .unwrap();
        b.looper_ctl(
            BinderDomain::Binder,
            srv_cid,
            10,
            101,
            BinderLooperOp::Enter,
        )
        .unwrap();
        b.looper_ctl(
            BinderDomain::Binder,
            cli_cid,
            93,
            93,
            BinderLooperOp::Enter,
        )
        .unwrap();

        // Sync txn exporting 15 binders (30 ref events); server replies immediately BEFORE caller calls recv_v2.
        let mut payload = Vec::new();
        let mut offsets = Vec::new();
        for i in 0..15u64 {
            offsets.push(payload.len() as u64);
            payload.extend_from_slice(&make_binder_obj(
                BINDER_TYPE_BINDER,
                0x3000 + i * 0x10,
                0x4000 + i * 0x10,
            ));
        }
        b.transact_v2(
            BinderDomain::Binder,
            cli_cid,
            93,
            93,
            1000,
            0,
            7,
            0,
            payload,
            offsets,
            vec![],
            vec![],
        )
        .unwrap();
        let srv_req = b
            .recv_v2(BinderDomain::Binder, srv_cid, 10, 101)
            .unwrap()
            .unwrap();
        assert_eq!(srv_req.kind, BinderMsgKind::Transaction);
        let first_handle = u64::from_le_bytes(srv_req.payload[8..16].try_into().unwrap()) as u32;
        b.reply_v2(
            BinderDomain::Binder,
            srv_cid,
            10,
            101,
            0,
            0,
            0,
            b"fast-reply".to_vec(),
            vec![],
            vec![],
            vec![],
        )
        .unwrap();

        // Caller thread 93 MUST receive standalone RefNotify (30 refs) BEFORE Reply so
        // hl_container.c never overflows 256B readbuf or emits BR_REPLY ahead of BR_ACQUIRE.
        let m1 = b
            .recv_v2(BinderDomain::Binder, cli_cid, 93, 93)
            .unwrap()
            .unwrap();
        assert_eq!(m1.kind, BinderMsgKind::RefNotify);
        assert_eq!(m1.ref_events.len(), 30);
        assert!(m1.has_more);

        let m2 = b
            .recv_v2(BinderDomain::Binder, cli_cid, 93, 93)
            .unwrap()
            .unwrap();
        assert_eq!(m2.kind, BinderMsgKind::Reply);
        assert_eq!(m2.payload, b"fast-reply");
        assert!(m2.ref_events.is_empty());

        // Now export 70 binders (140 ref events > MAX_REF_EVENTS_PER_RECV=128) in one oneway txn
        // while an unrelated incoming transaction is queued on cli_cid.
        let mut big_payload = Vec::new();
        let mut big_offsets = Vec::new();
        for i in 0..70u64 {
            big_offsets.push(big_payload.len() as u64);
            big_payload.extend_from_slice(&make_binder_obj(
                BINDER_TYPE_BINDER,
                0x5000 + i * 0x10,
                0x6000 + i * 0x10,
            ));
        }
        b.transact_v2(
            BinderDomain::Binder,
            cli_cid,
            93,
            93,
            1000,
            0,
            8,
            TF_ONE_WAY,
            big_payload,
            big_offsets,
            vec![],
            vec![],
        )
        .unwrap();
        b.transact_v2(
            BinderDomain::Binder,
            srv_cid,
            10,
            101,
            0,
            first_handle,
            99,
            TF_ONE_WAY,
            b"unrelated-incoming".to_vec(),
            vec![],
            vec![],
            vec![],
        )
        .unwrap();

        // Batch 1: first 128 ref events (does not pop unrelated incoming or consume skip_proc_work_once).
        let b1 = b
            .recv_v2(BinderDomain::Binder, cli_cid, 93, 93)
            .unwrap()
            .unwrap();
        assert_eq!(b1.kind, BinderMsgKind::RefNotify);
        assert_eq!(b1.ref_events.len(), MAX_REF_EVENTS_PER_RECV);
        assert!(b1.has_more);

        // Batch 2: remaining 12 ref events (still does not pop unrelated incoming).
        let b2 = b
            .recv_v2(BinderDomain::Binder, cli_cid, 93, 93)
            .unwrap()
            .unwrap();
        assert_eq!(b2.kind, BinderMsgKind::RefNotify);
        assert_eq!(b2.ref_events.len(), 140 - MAX_REF_EVENTS_PER_RECV);
        assert!(b2.has_more);

        // Batch 3: skip_proc_work_once was preserved so thread 93 drains BR_TRANSACTION_COMPLETE
        // cleanly without stealing unrelated incoming work on the post-oneway check.
        assert!(
            b.recv_v2(BinderDomain::Binder, cli_cid, 93, 93)
                .unwrap()
                .is_none()
        );

        // Batch 4: now thread 93 is back in its looper and receives the unrelated incoming txn.
        let inc = b
            .recv_v2(BinderDomain::Binder, cli_cid, 93, 93)
            .unwrap()
            .unwrap();
        assert_eq!(inc.kind, BinderMsgKind::Transaction);
        assert_eq!(inc.code, 99);
        assert_eq!(inc.payload, b"unrelated-incoming");
    }

    #[test]
    fn remote_ref_events_still_delivered_to_owner_looper_thread() {
        let mut b = BinderBroker::default();
        let (a_cid, _a_wake) = b.open_client(BinderDomain::Binder, 10).unwrap();
        let (b_cid, _b_wake) = b.open_client(BinderDomain::Binder, 20).unwrap();
        let (c_cid, c_wake) = b.open_client(BinderDomain::Binder, 30).unwrap();
        b.set_context_mgr_client(BinderDomain::Binder, a_cid, 10)
            .unwrap();
        b.looper_ctl(BinderDomain::Binder, a_cid, 10, 101, BinderLooperOp::Enter)
            .unwrap();
        b.looper_ctl(BinderDomain::Binder, b_cid, 20, 201, BinderLooperOp::Enter)
            .unwrap();
        b.looper_ctl(BinderDomain::Binder, c_cid, 30, 302, BinderLooperOp::Enter)
            .unwrap();

        // Client B registers a service with A so A holds a handle to B.
        let b_svc = make_binder_obj(BINDER_TYPE_BINDER, 0xb000, 0xb001);
        b.transact_v2(
            BinderDomain::Binder,
            b_cid,
            20,
            201,
            1000,
            0,
            1,
            TF_ONE_WAY,
            b_svc.to_vec(),
            vec![0],
            vec![],
            vec![],
        )
        .unwrap();
        let a_got_b = b
            .recv_v2(BinderDomain::Binder, a_cid, 10, 101)
            .unwrap()
            .unwrap();
        let a_handle_to_b =
            u64::from_le_bytes(a_got_b.payload[8..16].try_into().unwrap()) as u32;
        b.complete_async(BinderDomain::Binder, a_cid, a_got_b.async_token)
            .unwrap();

        // Client C thread 301 exports a WEAK binder (ptr=0xc000, cookie=0xc001) to A.
        let c_weak = make_binder_obj(BINDER_TYPE_WEAK_BINDER, 0xc000, 0xc001);
        b.transact_v2(
            BinderDomain::Binder,
            c_cid,
            30,
            301,
            1000,
            0,
            2,
            TF_ONE_WAY,
            c_weak.to_vec(),
            vec![0],
            vec![],
            vec![],
        )
        .unwrap();
        let a_got_c = b
            .recv_v2(BinderDomain::Binder, a_cid, 10, 101)
            .unwrap()
            .unwrap();
        let a_handle_to_c =
            u64::from_le_bytes(a_got_c.payload[8..16].try_into().unwrap()) as u32;

        // C's sending thread 301 drains its self-exported BR_INCREFS.
        let c_weak_ref = b
            .recv_v2(BinderDomain::Binder, c_cid, 30, 301)
            .unwrap()
            .unwrap();
        assert_eq!(c_weak_ref.kind, BinderMsgKind::RefNotify);
        assert_eq!(
            c_weak_ref.ref_events,
            vec![BinderRefEvent {
                binder_ptr: 0xc000,
                cookie: 0xc001,
                strong: false,
            }]
        );

        // Remote client A now forwards a STRONG handle to C's node to client B.
        // This generates a remote BR_ACQUIRE for C (owner_cid != sender_cid).
        let fwd_strong = make_binder_obj(BINDER_TYPE_HANDLE, a_handle_to_c as u64, 0);
        b.transact_v2(
            BinderDomain::Binder,
            a_cid,
            10,
            101,
            1000,
            a_handle_to_b,
            3,
            TF_ONE_WAY,
            fwd_strong.to_vec(),
            vec![0],
            vec![],
            vec![],
        )
        .unwrap();

        // Client C's wake pipe is armed and its looper thread 302 (not 301!) receives BR_ACQUIRE.
        let mut pfd = [wc_unix_ipc::PollEntry::new(c_wake.as_fd(), libc::POLLIN)];
        assert_eq!(wc_unix_ipc::poll_fds(&mut pfd, 0).unwrap(), 1);
        let c_remote_ref = b
            .recv_v2(BinderDomain::Binder, c_cid, 30, 302)
            .unwrap()
            .expect("looper thread 302 must receive remote BR_ACQUIRE for C's node");
        assert_eq!(c_remote_ref.kind, BinderMsgKind::RefNotify);
        assert_eq!(
            c_remote_ref.ref_events,
            vec![BinderRefEvent {
                binder_ptr: 0xc000,
                cookie: 0xc001,
                strong: true,
            }]
        );
    }

    #[test]
    fn virtual_media_player_registers_with_servicemanager_and_serves_transactions() {
        let mut b = BinderBroker::default();
        b.enable_android_media_stub();

        // HwBinder context manager must NOT receive media.player addService.
        let (hw_cid, _hw_wake) = b.open_client(BinderDomain::HwBinder, 5).unwrap();
        b.set_context_mgr_client(BinderDomain::HwBinder, hw_cid, 5)
            .unwrap();
        assert!(b.recv_v2(BinderDomain::HwBinder, hw_cid, 5, 51).unwrap().is_none());

        // Binder context manager (servicemanager) receives addService("media.player", ...).
        let (sm_cid, _sm_wake) = b.open_client(BinderDomain::Binder, 10).unwrap();
        b.looper_ctl(BinderDomain::Binder, sm_cid, 10, 101, BinderLooperOp::Enter)
            .unwrap();
        b.set_context_mgr_client(BinderDomain::Binder, sm_cid, 10)
            .unwrap();

        let reg = b
            .recv_v2(BinderDomain::Binder, sm_cid, 10, 101)
            .unwrap()
            .expect("servicemanager must receive addService(media.player)");
        assert_eq!(reg.kind, BinderMsgKind::Transaction);
        assert_eq!(reg.code, ISERVICE_MANAGER_ADD_SERVICE_TXN);
        assert_eq!(reg.sender_uid, VIRTUAL_MEDIA_PLAYER_UID);
        assert_eq!(reg.offsets.len(), 1);

        // Verify Android 13 writeInterfaceToken header ('SYST').
        assert_eq!(
            u32::from_le_bytes(reg.payload[0..4].try_into().unwrap()),
            STRICT_MODE_PENALTY_GATHER
        );
        assert_eq!(
            i32::from_le_bytes(reg.payload[4..8].try_into().unwrap()),
            UNSET_WORK_SOURCE_UID
        );
        assert_eq!(
            u32::from_le_bytes(reg.payload[8..12].try_into().unwrap()),
            BINDER_SYSTEM_HEADER
        );

        let obj_off = reg.offsets[0] as usize;
        assert_eq!(
            u32::from_le_bytes(reg.payload[obj_off..obj_off + 4].try_into().unwrap()),
            BINDER_TYPE_HANDLE
        );
        let sm_handle =
            u64::from_le_bytes(reg.payload[obj_off + 8..obj_off + 16].try_into().unwrap()) as u32;
        assert!(sm_handle > 0);
        // Stability (SYSTEM = 0x0c), allowIsolated (0), dumpPriority (8) follow flat_binder_object.
        let tail = &reg.payload[obj_off + FLAT_BINDER_OBJ_SIZE..];
        assert_eq!(tail.len(), 12);
        assert_eq!(
            i32::from_le_bytes(tail[0..4].try_into().unwrap()),
            STABILITY_LEVEL_SYSTEM
        );
        assert_eq!(i32::from_le_bytes(tail[4..8].try_into().unwrap()), 0);
        assert_eq!(
            i32::from_le_bytes(tail[8..12].try_into().unwrap()),
            DUMP_FLAG_PRIORITY_DEFAULT
        );

        // servicemanager links to death on the virtual service (must NOT fire BR_DEAD_BINDER)
        // and sends its addService reply (must succeed cleanly).
        b.request_death_notification(BinderDomain::Binder, sm_cid, 10, sm_handle, 0xdead_0001)
            .unwrap();
        b.reply_v2(
            BinderDomain::Binder,
            sm_cid,
            10,
            101,
            0,
            0,
            0,
            0i32.to_le_bytes().to_vec(),
            vec![],
            vec![],
            vec![],
        )
        .unwrap();
        assert!(b.recv_v2(BinderDomain::Binder, sm_cid, 10, 101).unwrap().is_none());

        // App process (e.g. ShatteredPD / MediaProvider) queries servicemanager and receives
        // a handle to media.player.
        let (app_cid, _app_wake) = b.open_client(BinderDomain::Binder, 20).unwrap();
        b.transact_v2(
            BinderDomain::Binder,
            app_cid,
            20,
            201,
            10050,
            0,
            1, // GET_SERVICE
            0,
            b"media.player".to_vec(),
            vec![],
            vec![],
            vec![],
        )
        .unwrap();
        let req = b.recv_v2(BinderDomain::Binder, sm_cid, 10, 101).unwrap().unwrap();
        assert_eq!(req.kind, BinderMsgKind::Transaction);

        let ret_obj = make_binder_obj(BINDER_TYPE_HANDLE, sm_handle as u64, 0);
        b.reply_v2(
            BinderDomain::Binder,
            sm_cid,
            10,
            101,
            0,
            0,
            0,
            ret_obj.to_vec(),
            vec![0],
            vec![],
            vec![],
        )
        .unwrap();
        let app_got = b.recv_v2(BinderDomain::Binder, app_cid, 20, 201).unwrap().unwrap();
        assert_eq!(app_got.kind, BinderMsgKind::Reply);
        let app_handle =
            u64::from_le_bytes(app_got.payload[8..16].try_into().unwrap()) as u32;
        assert!(app_handle > 0);

        // App links to death (IMediaDeathNotifier::getMediaPlayerService).
        b.request_death_notification(BinderDomain::Binder, app_cid, 20, app_handle, 0xbeef_0001)
            .unwrap();
        assert!(b.recv_v2(BinderDomain::Binder, app_cid, 20, 201).unwrap().is_none());

        // 1. PING_TRANSACTION -> empty NO_ERROR reply.
        b.transact_v2(
            BinderDomain::Binder,
            app_cid,
            20,
            201,
            10050,
            app_handle,
            PING_TRANSACTION,
            0,
            vec![],
            vec![],
            vec![],
            vec![],
        )
        .unwrap();
        let ping_rep = b.recv_v2(BinderDomain::Binder, app_cid, 20, 201).unwrap().unwrap();
        assert_eq!(ping_rep.kind, BinderMsgKind::Reply);
        assert_eq!(ping_rep.flags, 0);
        assert!(ping_rep.payload.is_empty());

        // 2. INTERFACE_TRANSACTION -> String16("android.media.IMediaPlayerService").
        b.transact_v2(
            BinderDomain::Binder,
            app_cid,
            20,
            201,
            10050,
            app_handle,
            INTERFACE_TRANSACTION,
            0,
            vec![],
            vec![],
            vec![],
            vec![],
        )
        .unwrap();
        let iface_rep = b.recv_v2(BinderDomain::Binder, app_cid, 20, 201).unwrap().unwrap();
        let mut expected_iface = Vec::new();
        parcel_write_string16(&mut expected_iface, MEDIA_PLAYER_DESCRIPTOR);
        assert_eq!(iface_rep.payload, expected_iface);

        // 3. CREATE (code 1) and CREATE_METADATA_RETRIEVER (code 4) -> 28-byte null binder.
        for code in [1u32, 3, 4, 5, 6, 8] {
            b.transact_v2(
                BinderDomain::Binder,
                app_cid,
                20,
                201,
                10050,
                app_handle,
                code,
                0,
                vec![],
                vec![],
                vec![],
                vec![],
            )
            .unwrap();
            let rep = b.recv_v2(BinderDomain::Binder, app_cid, 20, 201).unwrap().unwrap();
            assert_eq!(rep.kind, BinderMsgKind::Reply);
            assert_eq!(rep.flags, 0);
            assert_eq!(rep.payload.len(), FLAT_BINDER_OBJ_SIZE + 4);
            assert_eq!(
                u32::from_le_bytes(rep.payload[0..4].try_into().unwrap()),
                BINDER_TYPE_BINDER
            );
            assert_eq!(u64::from_le_bytes(rep.payload[8..16].try_into().unwrap()), 0);
            assert_eq!(u64::from_le_bytes(rep.payload[16..24].try_into().unwrap()), 0);
            assert_eq!(i32::from_le_bytes(rep.payload[24..28].try_into().unwrap()), 0);
            assert!(rep.offsets.is_empty());
        }

        // 4. Unknown transaction code -> TF_STATUS_CODE with ANDROID_UNKNOWN_TRANSACTION.
        b.transact_v2(
            BinderDomain::Binder,
            app_cid,
            20,
            201,
            10050,
            app_handle,
            99,
            0,
            vec![],
            vec![],
            vec![],
            vec![],
        )
        .unwrap();
        let unk_rep = b.recv_v2(BinderDomain::Binder, app_cid, 20, 201).unwrap().unwrap();
        assert_eq!(unk_rep.flags, TF_STATUS_CODE);
        assert_eq!(
            i32::from_le_bytes(unk_rep.payload.try_into().unwrap()),
            ANDROID_UNKNOWN_TRANSACTION
        );

        // 5. One-way transaction -> succeeds with no queued reply.
        b.transact_v2(
            BinderDomain::Binder,
            app_cid,
            20,
            201,
            10050,
            app_handle,
            2,
            TF_ONE_WAY,
            vec![],
            vec![],
            vec![],
            vec![],
        )
        .unwrap();
        assert!(b.recv_v2(BinderDomain::Binder, app_cid, 20, 201).unwrap().is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn edge_triggered_wake_retriggers_only_on_new_enqueue_not_sibling_sync_wake() {
        let mut b = BinderBroker::default();
        let (srv_cid, _srv_wake) = b.open_client(BinderDomain::Binder, 10).unwrap();
        b.set_context_mgr_client(BinderDomain::Binder, srv_cid, 10)
            .unwrap();
        let (cli_cid, cli_wake) = b.open_client(BinderDomain::Binder, 20).unwrap();
        b.looper_ctl(
            BinderDomain::Binder,
            cli_cid,
            20,
            202,
            BinderLooperOp::Enter,
        )
        .unwrap();

        // SAFETY: EPOLL_CLOEXEC is a valid flag and no pointers are passed.
        let ep = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
        assert!(ep >= 0);
        let mut ev = libc::epoll_event {
            events: (libc::EPOLLIN | libc::EPOLLET) as u32,
            u64: 1,
        };
        assert_eq!(
            // SAFETY: The target is open and ev is initialized for EPOLL_CTL_ADD.
            unsafe { libc::epoll_ctl(ep, libc::EPOLL_CTL_ADD, cli_wake.as_raw_fd(), &mut ev) },
            0
        );
        let mut out = libc::epoll_event { events: 0, u64: 0 };

        // Idle: no edge.
        // SAFETY: The output slot can hold the single requested epoll event.
        assert_eq!(unsafe { libc::epoll_wait(ep, &mut out, 1, 0) }, 0);

        // Thread 201 sends a sync txn, server replies -> direct_queue for 201 arms wake_fd.
        b.transact_v2(
            BinderDomain::Binder,
            cli_cid,
            20,
            201,
            1000,
            0,
            1,
            0,
            b"req".to_vec(),
            vec![],
            vec![],
            vec![],
        )
        .unwrap();
        let _ = b.recv_v2(BinderDomain::Binder, srv_cid, 10, 101).unwrap().unwrap();
        b.reply_v2(
            BinderDomain::Binder,
            srv_cid,
            10,
            101,
            0,
            0,
            0,
            b"rep".to_vec(),
            vec![],
            vec![],
            vec![],
        )
        .unwrap();

        // Edge-triggered waiter wakes ONCE for thread 201's reply.
        // SAFETY: The output slot can hold the single requested epoll event.
        assert_eq!(unsafe { libc::epoll_wait(ep, &mut out, 1, 0) }, 1);
        // Without a new enqueue, edge does NOT re-trigger.
        // SAFETY: The output slot can hold the single requested epoll event.
        assert_eq!(unsafe { libc::epoll_wait(ep, &mut out, 1, 0) }, 0);

        // Sibling looper 202 calls recv_v2 -> None, sync_wake() must NOT re-trigger edge,
        // while keeping wake_fd level-readable (POLLIN) for thread 201.
        assert!(
            b.recv_v2(BinderDomain::Binder, cli_cid, 20, 202)
                .unwrap()
                .is_none()
        );
        // SAFETY: The output slot can hold the single requested epoll event.
        assert_eq!(unsafe { libc::epoll_wait(ep, &mut out, 1, 0) }, 0);
        let mut pfd = [wc_unix_ipc::PollEntry::new(cli_wake.as_fd(), libc::POLLIN)];
        assert_eq!(wc_unix_ipc::poll_fds(&mut pfd, 0).unwrap(), 1);

        // New work arrives for client 20 while thread 201's reply is STILL unconsumed:
        // signal_wake() MUST emit a fresh edge without overflowing the pipe.
        b.request_death_notification(BinderDomain::Binder, cli_cid, 20, 999999, 0xdead)
            .ok();
        // Close server to enqueue BR_DEAD_BINDER onto cli_cid's death_notifications.
        b.request_death_notification(BinderDomain::Binder, cli_cid, 20, 0, 0x1234)
            .unwrap();
        b.close_client(BinderDomain::Binder, srv_cid);

        // Fresh edge MUST fire even though wake_fd was already armed!
        // SAFETY: The output slot can hold the single requested epoll event.
        assert_eq!(unsafe { libc::epoll_wait(ep, &mut out, 1, 0) }, 1);
        // And pipe remains bounded (1 byte readable, not overflowing).
        let mut nbytes: libc::c_int = 0;
        assert_eq!(
            // SAFETY: FIONREAD writes one c_int to the supplied local slot.
            unsafe { libc::ioctl(cli_wake.as_raw_fd(), libc::FIONREAD, &mut nbytes) },
            0
        );
        assert_eq!(nbytes, 1);

        // SAFETY: This scope owns the raw descriptor and does not use it after close.
        unsafe {
            libc::close(ep);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn concurrent_multithread_sync_direct_queue_and_looper_wakeups() {
        let mut b = BinderBroker::default();
        let (srv_cid, _srv_wake) = b.open_client(BinderDomain::Binder, 10).unwrap();
        b.set_context_mgr_client(BinderDomain::Binder, srv_cid, 10)
            .unwrap();
        let (cli_cid, cli_wake) = b.open_client(BinderDomain::Binder, 20).unwrap();

        // Register two looper threads (301, 302) alongside four sync-caller threads (201..=204)
        // on the same client (mirroring system_server).
        b.looper_ctl(
            BinderDomain::Binder,
            cli_cid,
            20,
            301,
            BinderLooperOp::Enter,
        )
        .unwrap();
        b.looper_ctl(
            BinderDomain::Binder,
            cli_cid,
            20,
            302,
            BinderLooperOp::Register,
        )
        .unwrap();

        // SAFETY: EPOLL_CLOEXEC is a valid flag and no pointers are passed.
        let ep = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
        assert!(ep >= 0);
        let mut ev = libc::epoll_event {
            events: (libc::EPOLLIN | libc::EPOLLET) as u32,
            u64: 1,
        };
        assert_eq!(
            // SAFETY: The target is open and ev is initialized for EPOLL_CTL_ADD.
            unsafe { libc::epoll_ctl(ep, libc::EPOLL_CTL_ADD, cli_wake.as_raw_fd(), &mut ev) },
            0
        );
        let mut out = libc::epoll_event { events: 0, u64: 0 };

        // All 4 sync callers issue synchronous transactions to the server.
        for (idx, vtid) in [201i32, 202, 203, 204].into_iter().enumerate() {
            b.transact_v2(
                BinderDomain::Binder,
                cli_cid,
                20,
                vtid,
                1000,
                0,
                100 + idx as u32,
                0,
                format!("req-{vtid}").into_bytes(),
                vec![],
                vec![],
                vec![],
            )
            .unwrap();
        }

        // Server pops all 4 transactions on 4 server threads and replies out of order.
        for (idx, srv_vtid) in [101i32, 102, 103, 104].into_iter().enumerate() {
            let req = b
                .recv_v2(BinderDomain::Binder, srv_cid, 10, srv_vtid)
                .unwrap()
                .unwrap();
            assert_eq!(req.code, 100 + idx as u32);
        }

        // Reply to caller 204 first -> edge fires once; pipe has exactly 1 byte.
        b.reply_v2(
            BinderDomain::Binder,
            srv_cid,
            10,
            104,
            0,
            0,
            0,
            b"rep-204".to_vec(),
            vec![],
            vec![],
            vec![],
        )
        .unwrap();
        // SAFETY: The output slot can hold the single requested epoll event.
        assert_eq!(unsafe { libc::epoll_wait(ep, &mut out, 1, 0) }, 1);

        // Idle looper threads 301 & 302 and wrong caller 201 check recv_v2 -> None;
        // edge must NOT re-trigger while 204's reply sits unconsumed.
        assert!(
            b.recv_v2(BinderDomain::Binder, cli_cid, 20, 301)
                .unwrap()
                .is_none()
        );
        assert!(
            b.recv_v2(BinderDomain::Binder, cli_cid, 20, 302)
                .unwrap()
                .is_none()
        );
        assert!(
            b.recv_v2(BinderDomain::Binder, cli_cid, 20, 201)
                .unwrap()
                .is_none()
        );
        // SAFETY: The output slot can hold the single requested epoll event.
        assert_eq!(unsafe { libc::epoll_wait(ep, &mut out, 1, 0) }, 0);

        // Now replies for 203, 202, 201 arrive while 204's reply is STILL unread:
        // each enqueue must fire a fresh edge AND keep pipe byte count == 1.
        for (srv_vtid, tag) in [(103i32, b"rep-203"), (102, b"rep-202"), (101, b"rep-201")] {
            b.reply_v2(
                BinderDomain::Binder,
                srv_cid,
                10,
                srv_vtid,
                0,
                0,
                0,
                tag.to_vec(),
                vec![],
                vec![],
                vec![],
            )
            .unwrap();
            // SAFETY: The output slot can hold the single requested epoll event.
            assert_eq!(unsafe { libc::epoll_wait(ep, &mut out, 1, 0) }, 1);
            let mut nbytes: libc::c_int = 0;
            assert_eq!(
                // SAFETY: FIONREAD writes one c_int to the supplied local slot.
                unsafe { libc::ioctl(cli_wake.as_raw_fd(), libc::FIONREAD, &mut nbytes) },
                0
            );
            assert_eq!(nbytes, 1);
        }

        // Each caller receives its exact own reply; has_more stays true until the last one.
        for (i, (vtid, expected)) in [
            (201i32, b"rep-201".as_slice()),
            (202, b"rep-202".as_slice()),
            (203, b"rep-203".as_slice()),
            (204, b"rep-204".as_slice()),
        ]
        .into_iter()
        .enumerate()
        {
            let rep = b
                .recv_v2(BinderDomain::Binder, cli_cid, 20, vtid)
                .unwrap()
                .unwrap();
            assert_eq!(rep.kind, BinderMsgKind::Reply);
            assert_eq!(rep.payload.as_slice(), expected);
            assert_eq!(rep.has_more, i < 3);
        }

        // Once all replies are drained, wake_fd is completely empty (FIONREAD == 0).
        let mut nbytes: libc::c_int = -1;
        assert_eq!(
            // SAFETY: FIONREAD writes one c_int to the supplied local slot.
            unsafe { libc::ioctl(cli_wake.as_raw_fd(), libc::FIONREAD, &mut nbytes) },
            0
        );
        assert_eq!(nbytes, 0);

        // SAFETY: This scope owns the raw descriptor and does not use it after close.
        unsafe {
            libc::close(ep);
        }
    }

    #[test]
    fn concurrent_multithread_sync_replies_and_interleaved_incoming_never_cross_route() {
        use std::sync::{Arc, Barrier, Mutex};
        use std::thread;

        let broker = Arc::new(Mutex::new(BinderBroker::default()));
        let (srv_cid, srv_wake, sys_cid, sys_wake, ext_cid, sys_handle_in_ext) = {
            let mut b = broker.lock().unwrap();
            let (srv_cid, srv_wake) = b.open_client(BinderDomain::Binder, 10).unwrap();
            b.set_context_mgr_client(BinderDomain::Binder, srv_cid, 10)
                .unwrap();
            for t in 101..=104 {
                b.looper_ctl(BinderDomain::Binder, srv_cid, 10, t, BinderLooperOp::Enter)
                    .unwrap();
            }

            // `sys_cid` mimics `system_server`: has both looper threads receiving
            // incoming BR_TRANSACTIONs and caller threads blocked on sync BR_REPLYs.
            let (sys_cid, sys_wake) = b.open_client(BinderDomain::Binder, 20).unwrap();
            for t in 301..=303 {
                b.looper_ctl(BinderDomain::Binder, sys_cid, 20, t, BinderLooperOp::Enter)
                    .unwrap();
            }

            // External client sends incoming BR_TRANSACTIONs into `sys_cid` via a
            // binder object exported by `sys_cid` through servicemanager (`srv_cid`).
            let (ext_cid, _ext_wake) = b.open_client(BinderDomain::Binder, 30).unwrap();
            // Export binder node from `sys_cid` -> `srv_cid` -> `ext_cid`.
            let mut reg_payload = vec![0u8; 24];
            reg_payload[0..4].copy_from_slice(&BINDER_TYPE_BINDER.to_ne_bytes());
            reg_payload[8..16].copy_from_slice(&0x1111_2222u64.to_ne_bytes());
            reg_payload[16..24].copy_from_slice(&0x3333_4444u64.to_ne_bytes());
            b.transact_v2(
                BinderDomain::Binder,
                sys_cid,
                20,
                299,
                0,
                0,
                1,
                TF_ONE_WAY,
                reg_payload,
                vec![0],
                vec![],
                vec![],
            )
            .unwrap();
            let reg_msg = b
                .recv_v2(BinderDomain::Binder, srv_cid, 10, 101)
                .unwrap()
                .unwrap();
            let sys_handle_in_srv = u32::from_ne_bytes(reg_msg.payload[8..12].try_into().unwrap());
            if reg_msg.async_token != 0 {
                b.complete_async(BinderDomain::Binder, srv_cid, reg_msg.async_token)
                    .unwrap();
            }
            // Drain self-exported ref events on `sys_cid` thread 299.
            let _ = b.recv_v2(BinderDomain::Binder, sys_cid, 20, 299).unwrap();

            // `ext_cid` looks up the service from `srv_cid` and gets a handle to `sys_cid`.
            b.transact_v2(
                BinderDomain::Binder,
                ext_cid,
                30,
                401,
                0,
                0,
                2,
                0,
                b"lookup".to_vec(),
                vec![],
                vec![],
                vec![],
            )
            .unwrap();
            let _ = b
                .recv_v2(BinderDomain::Binder, srv_cid, 10, 102)
                .unwrap()
                .unwrap();
            let mut handle_payload = vec![0u8; 24];
            handle_payload[0..4].copy_from_slice(&BINDER_TYPE_HANDLE.to_ne_bytes());
            handle_payload[8..12].copy_from_slice(&sys_handle_in_srv.to_ne_bytes());
            b.reply_v2(
                BinderDomain::Binder,
                srv_cid,
                10,
                102,
                0,
                0,
                0,
                handle_payload,
                vec![0],
                vec![],
                vec![],
            )
            .unwrap();
            let lookup_rep = b
                .recv_v2(BinderDomain::Binder, ext_cid, 30, 401)
                .unwrap()
                .unwrap();
            let sys_handle_in_ext =
                u32::from_ne_bytes(lookup_rep.payload[8..12].try_into().unwrap());
            (srv_cid, srv_wake, sys_cid, sys_wake, ext_cid, sys_handle_in_ext)
        };

        const CALLERS: usize = 6;
        const ROUNDS: usize = 20;
        const INCOMING_TOTAL: usize = 40;
        let interfaces = [
            "android.app.IActivityManager",
            "android.net.netstats.provider.INetworkStatsProviderCallback",
            "android.media.IDataSource",
            "android.os.IServiceManager",
            "android.view.IWindowManager",
            "android.hardware.graphics.composer.IComposer",
        ];

        let start = Arc::new(Barrier::new(CALLERS + 3 + 2)); // callers + 3 loopers + srv + ext
        let sys_wake_fd = sys_wake.as_raw_fd();
        let srv_wake_fd = srv_wake.as_raw_fd();

        // Server thread: pops sync requests in batches and replies in reverse order
        // so multiple direct_queue replies are queued simultaneously on `sys_cid`.
        let srv_broker = Arc::clone(&broker);
        let srv_start = Arc::clone(&start);
        let srv_handle = thread::spawn(move || {
            srv_start.wait();
            let total = CALLERS * ROUNDS;
            let mut handled = 0usize;
            while handled < total {
                let mut batch = Vec::new();
                {
                    let mut b = srv_broker.lock().unwrap();
                    for slot in 0..4i32 {
                        let srv_vtid = 101 + slot;
                        if let Some(req) = b
                            .recv_v2(BinderDomain::Binder, srv_cid, 10, srv_vtid)
                            .unwrap()
                        {
                            assert_eq!(req.kind, BinderMsgKind::Transaction);
                            batch.push((srv_vtid, req.code, req.payload));
                        }
                    }
                }
                if batch.is_empty() {
                    let mut pfd = libc::pollfd {
                        fd: srv_wake_fd,
                        events: libc::POLLIN,
                        revents: 0,
                    };
                    // SAFETY: poll receives one initialized, writable pollfd and a count of one.
                    unsafe { libc::poll(&mut pfd, 1, 20) };
                    continue;
                }
                // Reply in reverse order to maximize cross-thread interleaving.
                let mut b = srv_broker.lock().unwrap();
                for (srv_vtid, code, req_payload) in batch.into_iter().rev() {
                    let mut reply = b"REPLY:".to_vec();
                    reply.extend_from_slice(&req_payload);
                    b.reply_v2(
                        BinderDomain::Binder,
                        srv_cid,
                        10,
                        srv_vtid,
                        0,
                        code,
                        0,
                        reply,
                        vec![],
                        vec![],
                        vec![],
                    )
                    .unwrap();
                    handled += 1;
                }
            }
        });

        // External sender: injects interleaved incoming one-way BR_TRANSACTIONs into `sys_cid`.
        let ext_broker = Arc::clone(&broker);
        let ext_start = Arc::clone(&start);
        let ext_handle = thread::spawn(move || {
            ext_start.wait();
            for seq in 0..INCOMING_TOTAL {
                let payload = format!("INCOMING:android.media.IDataSource:{seq}").into_bytes();
                let mut b = ext_broker.lock().unwrap();
                b.transact_v2(
                    BinderDomain::Binder,
                    ext_cid,
                    30,
                    402,
                    0,
                    sys_handle_in_ext,
                    9000 + seq as u32,
                    TF_ONE_WAY,
                    payload,
                    vec![],
                    vec![],
                    vec![],
                )
                .unwrap();
                drop(b);
                if seq % 4 == 0 {
                    thread::yield_now();
                }
            }
        });

        // 3 looper threads on `sys_cid`: must ONLY receive INCOMING BR_TRANSACTIONs,
        // never a caller's BR_REPLY.
        let received_incoming = Arc::new(Mutex::new(Vec::<u32>::new()));
        let mut looper_handles = Vec::new();
        for lidx in 0..3i32 {
            let l_broker = Arc::clone(&broker);
            let l_start = Arc::clone(&start);
            let l_seen = Arc::clone(&received_incoming);
            let vtid = 301 + lidx;
            looper_handles.push(thread::spawn(move || {
                l_start.wait();
                loop {
                    if l_seen.lock().unwrap().len() >= INCOMING_TOTAL {
                        break;
                    }
                    let msg = {
                        let mut b = l_broker.lock().unwrap();
                        b.recv_v2(BinderDomain::Binder, sys_cid, 20, vtid).unwrap()
                    };
                    if let Some(m) = msg {
                        assert_eq!(
                            m.kind,
                            BinderMsgKind::Transaction,
                            "looper vtid={vtid} stole non-Transaction msg: {:?}",
                            m.kind
                        );
                        let body = String::from_utf8(m.payload).unwrap();
                        assert!(
                            body.starts_with("INCOMING:android.media.IDataSource:"),
                            "looper vtid={vtid} got corrupted payload: {body}"
                        );
                        l_seen.lock().unwrap().push(m.code);
                        if m.async_token != 0 {
                            let mut b = l_broker.lock().unwrap();
                            b.complete_async(BinderDomain::Binder, sys_cid, m.async_token)
                                .unwrap();
                        }
                    } else {
                        let mut pfd = libc::pollfd {
                            fd: sys_wake_fd,
                            events: libc::POLLIN,
                            revents: 0,
                        };
                        // SAFETY: poll receives one initialized, writable pollfd and a count of one.
                        unsafe { libc::poll(&mut pfd, 1, 5) };
                    }
                }
            }));
        }

        // 6 concurrent caller threads on `sys_cid`: each sends sync calls and waits
        // via `sys_wake_fd` for its own exact BR_REPLY.
        let mut caller_handles = Vec::new();
        for (cidx, &iface) in interfaces.iter().enumerate() {
            let c_broker = Arc::clone(&broker);
            let c_start = Arc::clone(&start);
            let vtid = 201 + cidx as i32;
            caller_handles.push(thread::spawn(move || {
                c_start.wait();
                for round in 0..ROUNDS {
                    let code = (cidx as u32) * 1000 + round as u32;
                    let req_body = format!("{iface}:vtid={vtid}:round={round}");
                    let expected_reply = format!("REPLY:{req_body}");
                    {
                        let mut b = c_broker.lock().unwrap();
                        b.transact_v2(
                            BinderDomain::Binder,
                            sys_cid,
                            20,
                            vtid,
                            0,
                            0,
                            code,
                            0,
                            req_body.into_bytes(),
                            vec![],
                            vec![],
                            vec![],
                        )
                        .unwrap();
                    }
                    loop {
                        let msg = {
                            let mut b = c_broker.lock().unwrap();
                            b.recv_v2(BinderDomain::Binder, sys_cid, 20, vtid).unwrap()
                        };
                        if let Some(m) = msg {
                            assert_eq!(
                                m.kind,
                                BinderMsgKind::Reply,
                                "caller vtid={vtid} got wrong msg kind: {:?}",
                                m.kind
                            );
                            assert_eq!(m.code, code);
                            let body = String::from_utf8(m.payload).unwrap();
                            assert_eq!(
                                body, expected_reply,
                                "cross-thread reply corruption on vtid={vtid}"
                            );
                            break;
                        }
                        let mut pfd = libc::pollfd {
                            fd: sys_wake_fd,
                            events: libc::POLLIN,
                            revents: 0,
                        };
                        // SAFETY: poll receives one initialized, writable pollfd and a count of one.
                        unsafe { libc::poll(&mut pfd, 1, 10) };
                    }
                }
            }));
        }

        for h in caller_handles {
            h.join().unwrap();
        }
        ext_handle.join().unwrap();
        srv_handle.join().unwrap();
        for h in looper_handles {
            h.join().unwrap();
        }

        let mut seen = received_incoming.lock().unwrap().clone();
        seen.sort_unstable();
        let expected_codes: Vec<u32> = (0..INCOMING_TOTAL).map(|i| 9000 + i as u32).collect();
        assert_eq!(seen, expected_codes);

        // Once all work is drained, `sys_wake` must be completely empty (0 bytes -> 0% idle CPU).
        let mut nbytes: libc::c_int = -1;
        assert_eq!(
            // SAFETY: FIONREAD writes one c_int to the supplied local slot.
            unsafe { libc::ioctl(sys_wake_fd, libc::FIONREAD, &mut nbytes) },
            0
        );
        assert_eq!(nbytes, 0);
    }

    #[test]
    fn binder_type_fd_zeroes_pad_binder_and_rejects_duplicate_offsets() {
        let mut broker = BinderBroker::default();
        let (srv_cid, _srv_wake) = broker.open_client(BinderDomain::Binder, 10).unwrap();
        broker
            .set_context_mgr_client(BinderDomain::Binder, srv_cid, 10)
            .unwrap();
        let (cli_cid, _cli_wake) = broker.open_client(BinderDomain::Binder, 20).unwrap();

        // Set non-zero upper 32 bits in pad_binder (bytes 12..16) to confirm
        // translation zeroes the full 8-byte union like Linux binder_translate_fd.
        let fd_obj = make_binder_obj(BINDER_TYPE_FD, 0xdead_beef_0000_002a, 1);
        let (rfd, _wfd) = make_nonblock_pipe().unwrap();
        broker
            .transact_v2(
                BinderDomain::Binder,
                cli_cid,
                20,
                20,
                1000,
                0,
                1,
                TF_ONE_WAY,
                fd_obj.to_vec(),
                vec![0],
                vec![],
                vec![rfd],
            )
            .unwrap();

        let msg = broker
            .recv_v2(BinderDomain::Binder, srv_cid, 10, 10)
            .unwrap()
            .expect("expected transaction");
        assert_eq!(msg.fds.len(), 1);
        assert_eq!(
            u64::from_le_bytes(msg.payload[8..16].try_into().unwrap()),
            0,
            "upper 32 bits of pad_binder must be zeroed"
        );

        // Duplicate offsets pointing to the same BINDER_TYPE_FD must be rejected.
        let (rfd1, _wfd1) = make_nonblock_pipe().unwrap();
        let (rfd2, _wfd2) = make_nonblock_pipe().unwrap();
        let err = broker
            .transact_v2(
                BinderDomain::Binder,
                cli_cid,
                20,
                20,
                1000,
                0,
                2,
                TF_ONE_WAY,
                fd_obj.to_vec(),
                vec![0, 0],
                vec![],
                vec![rfd1, rfd2],
            )
            .unwrap_err();
        assert_eq!(err, -libc::EINVAL);
    }

    #[test]
    fn transact_v2_enforces_incoming_msg_byte_and_fd_caps_and_closes_rejected_fds() {
        let mut broker = BinderBroker::default();
        let (srv_cid, _srv_wake) = broker.open_client(BinderDomain::Binder, 10).unwrap();
        broker
            .set_context_mgr_client(BinderDomain::Binder, srv_cid, 10)
            .unwrap();
        let (cli_cid, _cli_wake) = broker.open_client(BinderDomain::Binder, 20).unwrap();

        // 1. Message count cap (MAX_INCOMING_MSGS = 256).
        for i in 0..MAX_INCOMING_MSGS {
            broker
                .transact_v2(
                    BinderDomain::Binder,
                    cli_cid,
                    20,
                    20,
                    1000,
                    0,
                    i as u32,
                    TF_ONE_WAY,
                    vec![0xAA; 16],
                    vec![],
                    vec![],
                    vec![],
                )
                .unwrap();
        }
        let (rfd_extra, wfd_extra) = make_nonblock_pipe().unwrap();
        let err = broker
            .transact_v2(
                BinderDomain::Binder,
                cli_cid,
                20,
                20,
                1000,
                0,
                999,
                TF_ONE_WAY,
                make_binder_obj(BINDER_TYPE_FD, 0, 0).to_vec(),
                vec![0],
                vec![],
                vec![rfd_extra],
            )
            .unwrap_err();
        assert_eq!(err, -libc::EAGAIN);
        // Rejected FD must have been dropped/closed immediately (peer write gets EPIPE).
        let byte = [1u8];
        // SAFETY: Valid single-byte buffer written to open pipe write end.
        let rc = unsafe { libc::write(wfd_extra.as_raw_fd(), byte.as_ptr().cast(), 1) };
        assert_eq!(rc, -1);
        assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EPIPE));
        drop(wfd_extra);

        // Drain all MAX_INCOMING_MSGS serialized oneway messages.
        for _ in 0..MAX_INCOMING_MSGS {
            let msg = broker
                .recv_v2(BinderDomain::Binder, srv_cid, 10, 10)
                .unwrap()
                .expect("expected queued oneway message");
            assert!(msg.async_token != 0);
            broker
                .complete_async(BinderDomain::Binder, srv_cid, msg.async_token)
                .unwrap();
        }

        // 2. Byte cap (MAX_INCOMING_BYTES = 16 MiB).
        let chunk = 4 * 1024 * 1024;
        for i in 0..4 {
            broker
                .transact_v2(
                    BinderDomain::Binder,
                    cli_cid,
                    20,
                    20,
                    1000,
                    0,
                    i,
                    TF_ONE_WAY,
                    vec![0x55; chunk],
                    vec![],
                    vec![],
                    vec![],
                )
                .unwrap();
        }
        assert_eq!(
            broker
                .transact_v2(
                    BinderDomain::Binder,
                    cli_cid,
                    20,
                    20,
                    1000,
                    0,
                    5,
                    TF_ONE_WAY,
                    vec![1u8],
                    vec![],
                    vec![],
                    vec![],
                )
                .unwrap_err(),
            -libc::EAGAIN
        );
        for _ in 0..4 {
            let msg = broker
                .recv_v2(BinderDomain::Binder, srv_cid, 10, 10)
                .unwrap()
                .expect("expected queued 4 MiB oneway chunk");
            assert!(msg.async_token != 0);
            broker
                .complete_async(BinderDomain::Binder, srv_cid, msg.async_token)
                .unwrap();
        }

        // 3. FD cap (MAX_INCOMING_FDS = 128).
        let fd_obj = make_binder_obj(BINDER_TYPE_FD, 0, 0);
        let mut writers = Vec::new();
        for i in 0..MAX_INCOMING_FDS {
            let (r, w) = make_nonblock_pipe().unwrap();
            writers.push(w);
            broker
                .transact_v2(
                    BinderDomain::Binder,
                    cli_cid,
                    20,
                    20,
                    1000,
                    0,
                    i as u32,
                    TF_ONE_WAY,
                    fd_obj.to_vec(),
                    vec![0],
                    vec![],
                    vec![r],
                )
                .unwrap();
        }
        let (r_over, w_over) = make_nonblock_pipe().unwrap();
        assert_eq!(
            broker
                .transact_v2(
                    BinderDomain::Binder,
                    cli_cid,
                    20,
                    20,
                    1000,
                    0,
                    999,
                    TF_ONE_WAY,
                    fd_obj.to_vec(),
                    vec![0],
                    vec![],
                    vec![r_over],
                )
                .unwrap_err(),
            -libc::EAGAIN
        );
        // SAFETY: Valid single-byte buffer written to open pipe write end.
        let rc = unsafe { libc::write(w_over.as_raw_fd(), byte.as_ptr().cast(), 1) };
        assert_eq!(rc, -1);
        assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EPIPE));
        drop(w_over);
        drop(writers);
    }

    #[test]
    fn translate_objects_rejects_misaligned_and_overlapping_offsets_without_mutation() {
        let mut broker = BinderBroker::default();
        let (srv_cid, _srv_wake) = broker.open_client(BinderDomain::Binder, 10).unwrap();
        broker
            .set_context_mgr_client(BinderDomain::Binder, srv_cid, 10)
            .unwrap();
        let (cli_cid, _cli_wake) = broker.open_client(BinderDomain::Binder, 20).unwrap();

        // 1. Misaligned offset (off = 2) -> -EINVAL.
        let mut mis = vec![0u8; 32];
        mis[2..26].copy_from_slice(&make_binder_obj(BINDER_TYPE_BINDER, 0x1000, 0x2000));
        assert_eq!(
            broker
                .transact_v2(
                    BinderDomain::Binder,
                    cli_cid,
                    20,
                    20,
                    1000,
                    0,
                    1,
                    TF_ONE_WAY,
                    mis,
                    vec![2],
                    vec![],
                    vec![],
                )
                .unwrap_err(),
            -libc::EINVAL
        );

        // 2. Overlapping 24-byte flat_binder_objects at offsets [0, 12] -> -EINVAL
        //    BEFORE any handle allocation occurs.
        let mut overlap = vec![0u8; 40];
        overlap[0..24].copy_from_slice(&make_binder_obj(BINDER_TYPE_BINDER, 0x1111, 0x2222));
        overlap[12..16].copy_from_slice(&BINDER_TYPE_BINDER.to_le_bytes());
        assert_eq!(
            broker
                .transact_v2(
                    BinderDomain::Binder,
                    cli_cid,
                    20,
                    20,
                    1000,
                    0,
                    2,
                    TF_ONE_WAY,
                    overlap,
                    vec![0, 12],
                    vec![],
                    vec![],
                )
                .unwrap_err(),
            -libc::EINVAL
        );
        // No nodes or handles may have been allocated in the failed translation.
        assert!(
            broker.domains[&BinderDomain::Binder].nodes.is_empty(),
            "failed overlapping translation must not allocate binder nodes"
        );

        // 3. Adjacent non-overlapping 4-byte-aligned objects at [0, 24] succeed.
        let mut ok_buf = vec![0u8; 48];
        ok_buf[0..24].copy_from_slice(&make_binder_obj(BINDER_TYPE_BINDER, 0x3333, 0x4444));
        ok_buf[24..48].copy_from_slice(&make_binder_obj(BINDER_TYPE_BINDER, 0x5555, 0x6666));
        broker
            .transact_v2(
                BinderDomain::Binder,
                cli_cid,
                20,
                20,
                1000,
                0,
                3,
                TF_ONE_WAY,
                ok_buf,
                vec![24, 0],
                vec![],
                vec![],
            )
            .unwrap();
    }

    #[test]
    fn binder_caps_clients_and_death_subs_and_keeps_translate_objects_atomic_on_error() {
        let mut broker = BinderBroker::default();
        let (mgr_cid, _mw) = broker.open_client(BinderDomain::Binder, 1).unwrap();
        broker
            .set_context_mgr_client(BinderDomain::Binder, mgr_cid, 1)
            .unwrap();
        let (cli_cid, _cw) = broker.open_client(BinderDomain::Binder, 2).unwrap();

        // 1. Atomic translate_objects: valid BINDER_TYPE_BINDER followed by BINDER_TYPE_FD
        //    with zero attached FDs must fail with -EINVAL and leak ZERO nodes or handles.
        let mut payload = vec![0u8; FLAT_BINDER_OBJ_SIZE * 2];
        payload[0..FLAT_BINDER_OBJ_SIZE]
            .copy_from_slice(&make_binder_obj(BINDER_TYPE_BINDER, 0xdead_beef, 0xcafe));
        payload[FLAT_BINDER_OBJ_SIZE..FLAT_BINDER_OBJ_SIZE * 2]
            .copy_from_slice(&make_binder_obj(BINDER_TYPE_FD, 0, 0));
        assert_eq!(
            broker.transact_v2(
                BinderDomain::Binder,
                cli_cid,
                2,
                2,
                1000,
                0,
                1,
                TF_ONE_WAY,
                payload,
                vec![0, FLAT_BINDER_OBJ_SIZE as u64],
                vec![],
                vec![],
            ),
            Err(-libc::EINVAL)
        );
        let dom = &broker.domains[&BinderDomain::Binder];
        assert!(dom.nodes.is_empty(), "partial failure must not leak nodes");
        assert!(
            dom.owner_ptr_to_node.is_empty(),
            "partial failure must not leak owner_ptr_to_node"
        );
        assert!(
            dom.clients[&mgr_cid].handle_to_node.is_empty(),
            "partial failure must not leak dst handles"
        );

        // 2. Death subscriptions cap at MAX_DEATH_SUBS_PER_CLIENT (-ENOMEM) with O(log N) dedup.
        for i in 0..MAX_DEATH_SUBS_PER_CLIENT as u64 {
            broker
                .request_death_notification(BinderDomain::Binder, cli_cid, 2, 0, i + 1)
                .unwrap();
        }
        // Duplicate subscription is idempotent even at cap.
        broker
            .request_death_notification(BinderDomain::Binder, cli_cid, 2, 0, 1)
            .unwrap();
        // One more distinct subscription exceeds cap -> -ENOMEM.
        assert_eq!(
            broker.request_death_notification(
                BinderDomain::Binder,
                cli_cid,
                2,
                0,
                MAX_DEATH_SUBS_PER_CLIENT as u64 + 99
            ),
            Err(-libc::ENOMEM)
        );
        // Clearing one allows adding one again.
        broker
            .clear_death_notification(BinderDomain::Binder, cli_cid, 2, 0, 1)
            .unwrap();
        broker
            .request_death_notification(
                BinderDomain::Binder,
                cli_cid,
                2,
                0,
                MAX_DEATH_SUBS_PER_CLIENT as u64 + 99,
            )
            .unwrap();

        // 3. Global client cap enforces MAX_BINDER_CLIENTS_TOTAL (-EMFILE).
        let mut extras = Vec::new();
        for i in 2..MAX_BINDER_CLIENTS_TOTAL {
            let (cid, _w) = broker
                .open_client(BinderDomain::Binder, (i + 10) as i32)
                .unwrap();
            extras.push(cid);
        }
        assert_eq!(
            broker.open_client(BinderDomain::Binder, 9999).err(),
            Some(-libc::EMFILE)
        );
        for cid in extras {
            broker.close_client(BinderDomain::Binder, cid);
        }
    }

    #[test]
    fn binder_enforces_thread_node_handle_ref_caps_and_prioritizes_dead_binder() {
        let mut broker = BinderBroker::default();
        let (mgr_cid, _mgr_w) = broker.open_client(BinderDomain::Binder, 1).unwrap();
        broker
            .set_context_mgr_client(BinderDomain::Binder, mgr_cid, 1)
            .unwrap();
        let (cli_cid, _cli_w) = broker.open_client(BinderDomain::Binder, 2).unwrap();
        let (peer_cid, _peer_w) = broker.open_client(BinderDomain::Binder, 3).unwrap();

        // 1. Thread table cap enforces MAX_THREADS_PER_CLIENT (-ENOMEM).
        for t in 0..MAX_THREADS_PER_CLIENT as i32 {
            broker
                .looper_ctl(BinderDomain::Binder, cli_cid, 2, 1000 + t, BinderLooperOp::Enter)
                .unwrap();
        }
        assert_eq!(
            broker.looper_ctl(
                BinderDomain::Binder,
                cli_cid,
                2,
                1000 + MAX_THREADS_PER_CLIENT as i32,
                BinderLooperOp::Enter,
            ),
            Err(-libc::ENOMEM)
        );

        // 2. Pending ref events are bounded and BR_DEAD_BINDER is never starved by RefNotify floods.
        broker
            .request_death_notification(BinderDomain::Binder, peer_cid, 3, 0, 0xDEAD_BEEFu64)
            .unwrap();
        // Export > MAX_PIGGYBACK_REF_EVENTS nodes from peer_cid to mgr_cid on vtid=300.
        for i in 0..16u64 {
            let obj = make_binder_obj(BINDER_TYPE_BINDER, 0x1000 + i * 0x10, 0x2000 + i);
            broker
                .transact_v2(
                    BinderDomain::Binder,
                    peer_cid,
                    3,
                    300,
                    1000,
                    0,
                    1,
                    TF_ONE_WAY,
                    obj.to_vec(),
                    vec![0],
                    Vec::new(),
                    Vec::new(),
                )
                .unwrap();
        }
        // Clear skip_proc_work_once by draining one RefNotify or registering peer_cid as idle looper.
        broker
            .looper_ctl(BinderDomain::Binder, peer_cid, 3, 300, BinderLooperOp::Enter)
            .unwrap();
        // Clear skip_proc_work_once without draining all refs (16 nodes -> 32 refs queued).
        {
            let dom = broker.domains.get_mut(&BinderDomain::Binder).unwrap();
            let c = dom.clients.get_mut(&peer_cid).unwrap();
            c.threads.get_mut(&300).unwrap().skip_proc_work_once = false;
        }
        // Now kill mgr_cid -> enqueues BR_DEAD_BINDER(0xDEAD_BEEF) on peer_cid.
        broker.close_client(BinderDomain::Binder, mgr_cid);

        // First recv_v2 on peer_cid MUST deliver BR_DEAD_BINDER immediately ahead of RefNotify flood!
        let msg = broker
            .recv_v2(BinderDomain::Binder, peer_cid, 3, 300)
            .unwrap()
            .expect("expected BR_DEAD_BINDER");
        assert_eq!(msg.kind, BinderMsgKind::DeadBinder);
        assert_eq!(msg.death_cookie, 0xDEAD_BEEFu64);
        assert!(msg.ref_events.len() <= MAX_PIGGYBACK_REF_EVENTS);

        // 3. Node / handle cap enforces MAX_NODES_PER_CLIENT / MAX_HANDLES_PER_CLIENT (-ENOMEM).
        let (srv_cid, _srv_w) = broker.open_client(BinderDomain::Binder, 4).unwrap();
        broker
            .set_context_mgr_client(BinderDomain::Binder, srv_cid, 4)
            .unwrap();
        let (exp_cid, _exp_w) = broker.open_client(BinderDomain::Binder, 5).unwrap();
        // Batch 32 nodes per transaction (64 transactions = 2048 nodes), draining srv_cid incoming.
        for batch in 0..(MAX_NODES_PER_CLIENT / 32) {
            let mut payload = Vec::with_capacity(32 * FLAT_BINDER_OBJ_SIZE);
            let mut offsets = Vec::with_capacity(32);
            for j in 0..32usize {
                let idx = (batch * 32 + j) as u64;
                offsets.push(payload.len() as u64);
                payload.extend_from_slice(&make_binder_obj(
                    BINDER_TYPE_BINDER,
                    0x50_0000 + idx * 8,
                    idx,
                ));
            }
            broker
                .transact_v2(
                    BinderDomain::Binder,
                    exp_cid,
                    5,
                    500,
                    1000,
                    0,
                    1,
                    TF_ONE_WAY,
                    payload,
                    offsets,
                    Vec::new(),
                    Vec::new(),
                )
                .unwrap();
            if let Some(m) = broker.recv_v2(BinderDomain::Binder, srv_cid, 4, 400).unwrap()
                && m.async_token != 0
            {
                broker
                    .complete_async(BinderDomain::Binder, srv_cid, m.async_token)
                    .unwrap();
            }
        }
        // Pending ref events on exp_cid must be strictly bounded <= MAX_PENDING_REF_EVENTS.
        {
            let dom = broker.domains.get(&BinderDomain::Binder).unwrap();
            let exp = &dom.clients[&exp_cid];
            assert!(exp.pending_ref_events.len() <= MAX_PENDING_REF_EVENTS);
            assert!(
                exp.threads[&500].pending_ref_events.len() <= MAX_PENDING_REF_EVENTS,
                "thread pending_ref_events exceeded cap"
            );
        }
        // One more distinct node exceeds MAX_NODES_PER_CLIENT -> -ENOMEM.
        let extra = make_binder_obj(BINDER_TYPE_BINDER, 0x9999_0000, 9999);
        assert_eq!(
            broker.transact_v2(
                BinderDomain::Binder,
                exp_cid,
                5,
                500,
                1000,
                0,
                1,
                TF_ONE_WAY,
                extra.to_vec(),
                vec![0],
                Vec::new(),
                Vec::new(),
            ),
            Err(-libc::ENOMEM)
        );
    }

    #[test]
    fn reply_v2_enforces_incoming_queue_byte_cap_without_dropping_reply_stack() {
        let mut broker = BinderBroker::default();
        let (srv_cid, _sw) = broker.open_client(BinderDomain::Binder, 10).unwrap();
        broker
            .set_context_mgr_client(BinderDomain::Binder, srv_cid, 10)
            .unwrap();
        let (cli_cid, _cw) = broker.open_client(BinderDomain::Binder, 11).unwrap();

        // Client sends a synchronous request to server so server has a pending reply_stack target.
        broker
            .transact_v2(
                BinderDomain::Binder,
                cli_cid,
                11,
                110,
                1000,
                0,
                1,
                0,
                b"req".to_vec(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
            )
            .unwrap();
        let _ = broker
            .recv_v2(BinderDomain::Binder, srv_cid, 10, 100)
            .unwrap()
            .unwrap();

        // Oversized reply exceeding MAX_INCOMING_BYTES returns -EAGAIN and keeps reply_stack intact.
        let huge = vec![0xAAu8; MAX_INCOMING_BYTES + 1];
        assert_eq!(
            broker.reply_v2(
                BinderDomain::Binder,
                srv_cid,
                10,
                100,
                0,
                0,
                0,
                huge,
                Vec::new(),
                Vec::new(),
                Vec::new(),
            ),
            Err(-libc::EAGAIN)
        );

        // Normal-sized reply succeeds on retry because reply_stack was preserved.
        assert_eq!(
            broker.reply_v2(
                BinderDomain::Binder,
                srv_cid,
                10,
                100,
                0,
                0,
                0,
                b"ok".to_vec(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
            ),
            Ok(11)
        );
        let rep = broker
            .recv_v2(BinderDomain::Binder, cli_cid, 11, 110)
            .unwrap()
            .unwrap();
        assert_eq!(rep.payload, b"ok");
    }

    #[test]
    fn round8_reply_v2_pops_dead_caller_and_unwedges_server_looper() {
        let mut broker = BinderBroker::default();
        let (srv_cid, _sw) = broker.open_client(BinderDomain::Binder, 20).unwrap();
        broker
            .set_context_mgr_client(BinderDomain::Binder, srv_cid, 20)
            .unwrap();
        broker
            .looper_ctl(BinderDomain::Binder, srv_cid, 20, 200, BinderLooperOp::Enter)
            .unwrap();

        let (caller_a, _aw) = broker.open_client(BinderDomain::Binder, 21).unwrap();
        let (caller_b, _bw) = broker.open_client(BinderDomain::Binder, 22).unwrap();

        // Caller A sends a synchronous request and Server receives it (pushing A onto reply_stack).
        broker
            .transact_v2(
                BinderDomain::Binder,
                caller_a,
                21,
                210,
                1000,
                0,
                1,
                0,
                b"from-a".to_vec(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
            )
            .unwrap();
        let msg_a = broker
            .recv_v2(BinderDomain::Binder, srv_cid, 20, 200)
            .unwrap()
            .expect("server receives caller A");
        assert_eq!(msg_a.payload, b"from-a");

        // Caller A disconnects while Server is processing A's request.
        broker.close_client(BinderDomain::Binder, caller_a);

        // Caller B sends a synchronous request while Server is finishing A.
        broker
            .transact_v2(
                BinderDomain::Binder,
                caller_b,
                22,
                220,
                1001,
                0,
                2,
                0,
                b"from-b".to_vec(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
            )
            .unwrap();

        // Server replies to dead Caller A: returns -ENOENT AND pops dead entry from reply_stack.
        assert_eq!(
            broker.reply_v2(
                BinderDomain::Binder,
                srv_cid,
                20,
                200,
                0,
                0,
                0,
                b"reply-a".to_vec(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
            ),
            Err(-libc::ENOENT)
        );

        // Server looper thread must NOT be deadlocked: recv_v2 immediately delivers Caller B.
        let msg_b = broker
            .recv_v2(BinderDomain::Binder, srv_cid, 20, 200)
            .unwrap()
            .expect("server must receive caller B after dead caller A pop");
        assert_eq!(msg_b.payload, b"from-b");
        assert_eq!(msg_b.sender_vpid, 22);

        // Server replies to Caller B cleanly.
        assert_eq!(
            broker.reply_v2(
                BinderDomain::Binder,
                srv_cid,
                20,
                200,
                0,
                0,
                0,
                b"reply-b".to_vec(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
            ),
            Ok(22)
        );
        let rep_b = broker
            .recv_v2(BinderDomain::Binder, caller_b, 22, 220)
            .unwrap()
            .expect("caller B receives reply");
        assert_eq!(rep_b.payload, b"reply-b");
    }

    #[test]
    fn p1_3_global_1024_fd_budget_25pct_reply_reserve_per_sender_quota_and_raii_drop() {
        // Raise soft RLIMIT_NOFILE up to hard limit (capped at 16384) so opening
        // real pipe FDs alongside parallel tests never hits default 1024 soft cap.
        // SAFETY: `libc::rlimit` is valid when zero-initialized.
        let mut rl: libc::rlimit = unsafe { std::mem::zeroed() };
        // SAFETY: `getrlimit`/`setrlimit` operate on valid local `rlimit` storage.
        if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) } == 0 {
            let target = rl.rlim_max.min(16_384);
            if rl.rlim_cur < target {
                rl.rlim_cur = target;
                // SAFETY: raising soft limit within rlim_max.
                let _ = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &rl) };
            }
        }

        let shared_budget = Arc::new(AtomicUsize::new(0));
        let mut b_main = BinderBroker::with_fd_budget(Arc::clone(&shared_budget));
        let mut b_hw = BinderBroker::with_fd_budget(Arc::clone(&shared_budget));
        let mut b_vnd = BinderBroker::with_fd_budget(Arc::clone(&shared_budget));

        let (base_r, _base_w) = make_nonblock_pipe().unwrap();
        let make_fd_parcel = |count: usize| -> (Vec<u8>, Vec<u64>, Vec<OwnedFd>) {
            let mut payload = Vec::with_capacity(count * FLAT_BINDER_OBJ_SIZE);
            let mut offsets = Vec::with_capacity(count);
            let mut fds = Vec::with_capacity(count);
            for i in 0..count {
                offsets.push((i * FLAT_BINDER_OBJ_SIZE) as u64);
                payload.extend_from_slice(&make_binder_obj(BINDER_TYPE_FD, 0, 0));
                fds.push(base_r.try_clone().unwrap());
            }
            (payload, offsets, fds)
        };

        // 1. Per-sender quota (MAX_SENDER_QUEUED_FDS = 128) and RAII drop on close_client.
        let (mgr_a, _) = b_main.open_client(BinderDomain::Binder, 1).unwrap();
        b_main
            .set_context_mgr_client(BinderDomain::Binder, mgr_a, 1)
            .unwrap();
        let (sender_one, _) = b_main.open_client(BinderDomain::Binder, 3).unwrap();
        let (p64, o64, f64) = make_fd_parcel(64);
        b_main
            .transact_v2(
                BinderDomain::Binder,
                sender_one,
                3,
                30,
                1000,
                0,
                1,
                TF_ONE_WAY,
                p64,
                o64,
                Vec::new(),
                f64,
            )
            .unwrap();
        let (p64b, o64b, f64b) = make_fd_parcel(64);
        b_main
            .transact_v2(
                BinderDomain::Binder,
                sender_one,
                3,
                30,
                1000,
                0,
                2,
                TF_ONE_WAY,
                p64b,
                o64b,
                Vec::new(),
                f64b,
            )
            .unwrap();
        assert_eq!(shared_budget.load(Ordering::Acquire), 128);
        let (p1, o1, f1) = make_fd_parcel(1);
        assert_eq!(
            b_main.transact_v2(
                BinderDomain::Binder,
                sender_one,
                3,
                30,
                1000,
                0,
                3,
                TF_ONE_WAY,
                p1,
                o1,
                Vec::new(),
                f1,
            ),
            Err(-libc::EAGAIN)
        );
        // Closing mgr_a immediately reclaims all 128 queued FDs via RAII TrackedBinderFds drop!
        b_main.close_client(BinderDomain::Binder, mgr_a);
        b_main.close_client(BinderDomain::Binder, sender_one);
        assert_eq!(shared_budget.load(Ordering::Acquire), 0);

        // 2. Global 1024-FD budget shared across all 3 Binder domains:
        //    - 75% (768) cap for TF_ONE_WAY / transact_v2
        //    - Top 25% (256) headroom reserved exclusively for synchronous reply_v2
        let (sync_srv, _) = b_main.open_client(BinderDomain::Binder, 10).unwrap();
        b_main
            .set_context_mgr_client(BinderDomain::Binder, sync_srv, 10)
            .unwrap();
        let (sync_cli, _) = b_main.open_client(BinderDomain::Binder, 11).unwrap();
        b_main
            .transact_v2(
                BinderDomain::Binder,
                sync_cli,
                11,
                110,
                1000,
                0,
                77,
                0, // synchronous
                b"ping".to_vec(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
            )
            .unwrap();
        let req = b_main
            .recv_v2(BinderDomain::Binder, sync_srv, 10, 100)
            .unwrap()
            .expect("sync_srv receives request");
        assert_eq!(req.code, 77);

        // Pre-seed 576 in-flight FDs + enqueue 192 real FDs across all 3 domains
        // (64 on Binder + 64 on HwBinder + 64 on VndBinder) to reach exact
        // MAX_TRANSACT_BINDER_QUEUED_FDS = 768 while staying gentle on sandbox NOFILE.
        const PRESEED: usize = MAX_TRANSACT_BINDER_QUEUED_FDS - 192;
        shared_budget.store(PRESEED, Ordering::Release);

        let (hw_mgr, _) = b_hw.open_client(BinderDomain::HwBinder, 20).unwrap();
        b_hw.set_context_mgr_client(BinderDomain::HwBinder, hw_mgr, 20)
            .unwrap();
        let (hw_snd, _) = b_hw.open_client(BinderDomain::HwBinder, 21).unwrap();
        let (vnd_mgr, _) = b_vnd.open_client(BinderDomain::VndBinder, 30).unwrap();
        b_vnd
            .set_context_mgr_client(BinderDomain::VndBinder, vnd_mgr, 30)
            .unwrap();
        let (vnd_snd, _) = b_vnd.open_client(BinderDomain::VndBinder, 31).unwrap();
        let (main_snd, _) = b_main.open_client(BinderDomain::Binder, 12).unwrap();

        let (pm, om, fm) = make_fd_parcel(64);
        b_main
            .transact_v2(
                BinderDomain::Binder,
                main_snd,
                12,
                120,
                1000,
                0,
                1,
                TF_ONE_WAY,
                pm,
                om,
                Vec::new(),
                fm,
            )
            .unwrap();
        let (ph, oh, fh) = make_fd_parcel(64);
        b_hw.transact_v2(
            BinderDomain::HwBinder,
            hw_snd,
            21,
            210,
            1000,
            0,
            1,
            TF_ONE_WAY,
            ph,
            oh,
            Vec::new(),
            fh,
        )
        .unwrap();
        let (pv, ov, fv) = make_fd_parcel(64);
        b_vnd
            .transact_v2(
                BinderDomain::VndBinder,
                vnd_snd,
                31,
                310,
                1000,
                0,
                1,
                TF_ONE_WAY,
                pv,
                ov,
                Vec::new(),
                fv,
            )
            .unwrap();
        assert_eq!(
            shared_budget.load(Ordering::Acquire),
            MAX_TRANSACT_BINDER_QUEUED_FDS
        );

        // Fresh sender attempting even 1 more TF_ONE_WAY FD must be rejected with -EAGAIN!
        let (extra_snd, _) = b_main.open_client(BinderDomain::Binder, 999).unwrap();
        let (p1, o1, f1) = make_fd_parcel(1);
        assert_eq!(
            b_main.transact_v2(
                BinderDomain::Binder,
                extra_snd,
                999,
                9990,
                1000,
                0,
                88,
                TF_ONE_WAY,
                p1,
                o1,
                Vec::new(),
                f1,
            ),
            Err(-libc::EAGAIN)
        );
        assert_eq!(
            shared_budget.load(Ordering::Acquire),
            MAX_TRANSACT_BINDER_QUEUED_FDS
        );

        // Synchronous reply_v2 carrying 64 FDs MUST SUCCEED using the reserved top 25% headroom!
        let (rp, ro, rf) = make_fd_parcel(64);
        assert_eq!(
            b_main.reply_v2(
                BinderDomain::Binder,
                sync_srv,
                10,
                100,
                0,
                0,
                0,
                rp,
                ro,
                Vec::new(),
                rf,
            ),
            Ok(11)
        );
        assert_eq!(
            shared_budget.load(Ordering::Acquire),
            MAX_TRANSACT_BINDER_QUEUED_FDS + 64
        );

        // Receiving the reply immediately releases its 64 FDs from the global budget.
        let rep = b_main
            .recv_v2(BinderDomain::Binder, sync_cli, 11, 110)
            .unwrap()
            .expect("sync_cli receives reply with 64 FDs");
        assert_eq!(rep.fds.len(), 64);
        assert_eq!(
            shared_budget.load(Ordering::Acquire),
            MAX_TRANSACT_BINDER_QUEUED_FDS
        );

        // Closing all three unread servers immediately reclaims all 192 queued FDs via RAII drop!
        b_main.close_client(BinderDomain::Binder, sync_srv);
        b_hw.close_client(BinderDomain::HwBinder, hw_mgr);
        b_vnd.close_client(BinderDomain::VndBinder, vnd_mgr);
        assert_eq!(shared_budget.load(Ordering::Acquire), PRESEED);
        shared_budget.store(0, Ordering::Release);
        assert_eq!(b_main.total_queued_fds(), 0);
        assert_eq!(b_hw.total_queued_fds(), 0);
        assert_eq!(b_vnd.total_queued_fds(), 0);
    }

    #[test]
    fn per_node_oneway_fifo_serialization_auth_and_death_fd_reclaim() {
        let mut b = BinderBroker::default();
        let (mgr_cid, _mgr_wake) = b.open_client(BinderDomain::Binder, 10).unwrap();
        b.set_context_mgr_client(BinderDomain::Binder, mgr_cid, 10)
            .unwrap();
        let (srv_cid, srv_wake) = b.open_client(BinderDomain::Binder, 20).unwrap();
        let (cli_cid, _cli_wake) = b.open_client(BinderDomain::Binder, 30).unwrap();

        // Register 2 idle looper threads on srv (vtid=1 and vtid=2).
        b.looper_ctl(BinderDomain::Binder, srv_cid, 20, 1, BinderLooperOp::Enter)
            .unwrap();
        b.looper_ctl(BinderDomain::Binder, srv_cid, 20, 2, BinderLooperOp::Enter)
            .unwrap();

        // Export two distinct nodes (A and B) from srv to cli via a sync call to mgr/cli.
        let mut export_payload = Vec::new();
        export_payload.extend_from_slice(&make_binder_obj(BINDER_TYPE_BINDER, 0xA000, 0xA1));
        export_payload.extend_from_slice(&make_binder_obj(BINDER_TYPE_BINDER, 0xB000, 0xB1));
        b.transact_v2(
            BinderDomain::Binder,
            srv_cid,
            20,
            3,
            1000,
            0,
            10,
            0,
            export_payload,
            vec![0, FLAT_BINDER_OBJ_SIZE as u64],
            Vec::new(),
            Vec::new(),
        )
        .unwrap();
        let reg = b.recv_v2(BinderDomain::Binder, mgr_cid, 10, 101).unwrap().unwrap();
        let mgr_ha = u64::from_le_bytes(reg.payload[8..16].try_into().unwrap()) as u32;
        let mgr_hb = u64::from_le_bytes(
            reg.payload[FLAT_BINDER_OBJ_SIZE + 8..FLAT_BINDER_OBJ_SIZE + 16]
                .try_into()
                .unwrap(),
        ) as u32;
        b.reply_v2(
            BinderDomain::Binder,
            mgr_cid,
            10,
            101,
            0,
            0,
            0,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )
        .unwrap();
        let _ = b.recv_v2(BinderDomain::Binder, srv_cid, 20, 3).unwrap();

        // Client fetches both handles from mgr.
        b.transact_v2(
            BinderDomain::Binder,
            cli_cid,
            30,
            301,
            1000,
            0,
            11,
            0,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )
        .unwrap();
        let _ = b.recv_v2(BinderDomain::Binder, mgr_cid, 10, 101).unwrap().unwrap();
        let mut hand_pl = Vec::new();
        hand_pl.extend_from_slice(&make_binder_obj(BINDER_TYPE_HANDLE, mgr_ha as u64, 0));
        hand_pl.extend_from_slice(&make_binder_obj(BINDER_TYPE_HANDLE, mgr_hb as u64, 0));
        b.reply_v2(
            BinderDomain::Binder,
            mgr_cid,
            10,
            101,
            0,
            0,
            0,
            hand_pl,
            vec![0, FLAT_BINDER_OBJ_SIZE as u64],
            Vec::new(),
            Vec::new(),
        )
        .unwrap();
        let cli_rep = b.recv_v2(BinderDomain::Binder, cli_cid, 30, 301).unwrap().unwrap();
        let cli_ha = u64::from_le_bytes(cli_rep.payload[8..16].try_into().unwrap()) as u32;
        let cli_hb = u64::from_le_bytes(
            cli_rep.payload[FLAT_BINDER_OBJ_SIZE + 8..FLAT_BINDER_OBJ_SIZE + 16]
                .try_into()
                .unwrap(),
        ) as u32;

        // Send 3 TF_ONE_WAY transactions to node A (scheduleCreateService, scheduleBindService, txn3)
        // and 1 TF_ONE_WAY transaction to node B concurrently.
        for code in [1u32, 2, 3] {
            b.transact_v2(
                BinderDomain::Binder,
                cli_cid,
                30,
                301,
                1000,
                cli_ha,
                code,
                TF_ONE_WAY,
                format!("nodeA-{code}").into_bytes(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
            )
            .unwrap();
        }
        b.transact_v2(
            BinderDomain::Binder,
            cli_cid,
            30,
            301,
            1000,
            cli_hb,
            99,
            TF_ONE_WAY,
            b"nodeB-concurrent".to_vec(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )
        .unwrap();

        // Looper 1 receives nodeA txn1 with non-zero async_token.
        let m1 = b.recv_v2(BinderDomain::Binder, srv_cid, 20, 1).unwrap().unwrap();
        assert_eq!(m1.target_ptr, 0xA000);
        assert_eq!(m1.code, 1);
        assert_ne!(m1.async_token, 0);

        // Looper 2 MUST NOT receive nodeA txn2 yet — it immediately receives nodeB's concurrent oneway!
        let mb = b.recv_v2(BinderDomain::Binder, srv_cid, 20, 2).unwrap().unwrap();
        assert_eq!(mb.target_ptr, 0xB000);
        assert_eq!(mb.code, 99);
        assert_ne!(mb.async_token, 0);
        assert_ne!(mb.async_token, m1.async_token);

        // Looper 2 polling again MUST get Ok(None) while nodeA txn1 is still active.
        assert!(b.recv_v2(BinderDomain::Binder, srv_cid, 20, 2).unwrap().is_none());

        // Spoofed complete_async from non-owner (cli_cid) MUST fail with -EPERM and leave txn2 blocked!
        assert_eq!(
            b.complete_async(BinderDomain::Binder, cli_cid, m1.async_token),
            Err(-libc::EPERM)
        );
        assert!(b.recv_v2(BinderDomain::Binder, srv_cid, 20, 2).unwrap().is_none());

        // Invalid token 0 -> -EINVAL; unknown token -> -ENOENT.
        assert_eq!(
            b.complete_async(BinderDomain::Binder, srv_cid, 0),
            Err(-libc::EINVAL)
        );
        assert_eq!(
            b.complete_async(BinderDomain::Binder, srv_cid, 0xDEAD_BEEF),
            Err(-libc::ENOENT)
        );

        // Owner completes txn1 -> signals wake_fd and promotes ONLY txn2 (FIFO).
        b.complete_async(BinderDomain::Binder, srv_cid, m1.async_token)
            .unwrap();
        let mut pfd = [wc_unix_ipc::PollEntry::new(srv_wake.as_fd(), libc::POLLIN)];
        assert_eq!(wc_unix_ipc::poll_fds(&mut pfd, 50).unwrap(), 1);
        let m2 = b.recv_v2(BinderDomain::Binder, srv_cid, 20, 2).unwrap().unwrap();
        assert_eq!(m2.target_ptr, 0xA000);
        assert_eq!(m2.code, 2);
        assert_ne!(m2.async_token, 0);
        assert_ne!(m2.async_token, m1.async_token);
        // txn3 is still held in nodeA.async_todo until txn2 completes.
        assert!(b.recv_v2(BinderDomain::Binder, srv_cid, 20, 1).unwrap().is_none());

        // Enqueue a 4th oneway carrying 4 real pipe FDs into nodeA.async_todo while txn2 is active.
        let mut fd_payload = Vec::new();
        let mut fd_offsets = Vec::new();
        let mut send_fds = Vec::new();
        let mut writers = Vec::new();
        for _ in 0..4 {
            let (r, w) = make_nonblock_pipe().unwrap();
            fd_offsets.push(fd_payload.len() as u64);
            fd_payload.extend_from_slice(&make_binder_obj(BINDER_TYPE_FD, 0, 0));
            send_fds.push(r);
            writers.push(w);
        }
        b.transact_v2(
            BinderDomain::Binder,
            cli_cid,
            30,
            301,
            1000,
            cli_ha,
            4,
            TF_ONE_WAY | TF_ACCEPT_FDS,
            fd_payload,
            fd_offsets,
            Vec::new(),
            send_fds,
        )
        .unwrap();
        assert_eq!(b.total_queued_fds(), 4);

        // Complete txn2 -> releases txn3 (code=3), while txn4 with its 4 FDs remains in async_todo.
        b.complete_async(BinderDomain::Binder, srv_cid, m2.async_token)
            .unwrap();
        let m3 = b.recv_v2(BinderDomain::Binder, srv_cid, 20, 1).unwrap().unwrap();
        assert_eq!(m3.code, 3);
        assert_eq!(b.total_queued_fds(), 4);

        // Server death MUST drain nodeA.async_todo and reclaim all 4 inflight FDs immediately!
        b.close_client(BinderDomain::Binder, srv_cid);
        assert_eq!(b.total_queued_fds(), 0);
        drop(writers);
    }

    #[test]
    fn bc_release_decrefs_handle_cleanup_dead_node_gc_and_abort_txn() {
        let mut b = BinderBroker::default();
        let (mgr_cid, _mgr_wake) = b.open_client(BinderDomain::Binder, 10).unwrap();
        b.set_context_mgr_client(BinderDomain::Binder, mgr_cid, 10)
            .unwrap();
        let (svc_cid, _svc_wake) = b.open_client(BinderDomain::Binder, 20).unwrap();
        let (cli_cid, _cli_wake) = b.open_client(BinderDomain::Binder, 30).unwrap();

        // Export a node from svc -> mgr -> cli.
        let obj = make_binder_obj(BINDER_TYPE_BINDER, 0xCAFE, 0xBEEF);
        b.transact_v2(
            BinderDomain::Binder,
            svc_cid,
            20,
            201,
            1000,
            0,
            1,
            TF_ONE_WAY,
            obj.to_vec(),
            vec![0],
            Vec::new(),
            Vec::new(),
        )
        .unwrap();
        let reg = b.recv_v2(BinderDomain::Binder, mgr_cid, 10, 101).unwrap().unwrap();
        let mgr_h = u64::from_le_bytes(reg.payload[8..16].try_into().unwrap()) as u32;
        b.complete_async(BinderDomain::Binder, mgr_cid, reg.async_token)
            .unwrap();
        // Drain svc_cid's self-exported BR_INCREFS / BR_ACQUIRE on vtid=201 so
        // skip_proc_work_once is cleared before receiving the sync request below.
        let _ = b.recv_v2(BinderDomain::Binder, svc_cid, 20, 201).unwrap();

        // Forward handle to cli via reply.
        b.transact_v2(
            BinderDomain::Binder,
            cli_cid,
            30,
            301,
            1000,
            0,
            2,
            0,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )
        .unwrap();
        let _ = b.recv_v2(BinderDomain::Binder, mgr_cid, 10, 101).unwrap().unwrap();
        let h_obj = make_binder_obj(BINDER_TYPE_HANDLE, mgr_h as u64, 0);
        b.reply_v2(
            BinderDomain::Binder,
            mgr_cid,
            10,
            101,
            0,
            0,
            0,
            h_obj.to_vec(),
            vec![0],
            Vec::new(),
            Vec::new(),
        )
        .unwrap();
        let cli_rep = b.recv_v2(BinderDomain::Binder, cli_cid, 30, 301).unwrap().unwrap();
        let cli_h = u64::from_le_bytes(cli_rep.payload[8..16].try_into().unwrap()) as u32;

        // Simulate Android libbinder BpBinder acquisition:
        // parcel translation gave strong=1; BpBinder sends BC_INCREFS (+1w), BC_ACQUIRE (+1s),
        // then Parcel::readStrongBinder drops kernel implicit ref with BC_RELEASE (-1s).
        b.update_handle_ref(BinderDomain::Binder, cli_cid, 30, cli_h, 0, 1)
            .unwrap();
        b.update_handle_ref(BinderDomain::Binder, cli_cid, 30, cli_h, 1, 0)
            .unwrap();
        b.update_handle_ref(BinderDomain::Binder, cli_cid, 30, cli_h, -1, 0)
            .unwrap();

        // Handle MUST still be alive (strong=1, weak=1): sync txn succeeds and abort_txn sends BR_FAILED_REPLY!
        b.transact_v2(
            BinderDomain::Binder,
            cli_cid,
            30,
            301,
            1000,
            cli_h,
            77,
            0,
            b"hello".to_vec(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )
        .unwrap();
        let svc_req = b.recv_v2(BinderDomain::Binder, svc_cid, 20, 201).unwrap().unwrap();
        assert_eq!(svc_req.code, 77);
        b.abort_txn(BinderDomain::Binder, svc_cid, 20, 201).unwrap();
        let abort_rep = b.recv_v2(BinderDomain::Binder, cli_cid, 30, 301).unwrap().unwrap();
        assert_eq!(abort_rep.kind, BinderMsgKind::DeadReply);
        assert_eq!(abort_rep.code, 1); // BR_FAILED_REPLY sentinel

        // Release mgr's ref so only cli holds a handle, then kill svc -> dead node stays while cli holds weak ref.
        b.update_handle_ref(BinderDomain::Binder, mgr_cid, 10, mgr_h, -1, 0)
            .unwrap();
        b.update_handle_ref(BinderDomain::Binder, cli_cid, 30, cli_h, -1, 0)
            .unwrap(); // strong=0, weak=1 -> handle retained
        b.close_client(BinderDomain::Binder, svc_cid);
        {
            let dom = b.domains.get(&BinderDomain::Binder).unwrap();
            assert!(dom.clients[&cli_cid].handle_to_node.contains_key(&cli_h));
            assert_eq!(dom.nodes.len(), 1);
        }

        // Final BC_DECREFS brings (strong=0, weak=0) -> removes handle AND GCs dead node immediately!
        b.update_handle_ref(BinderDomain::Binder, cli_cid, 30, cli_h, 0, -1)
            .unwrap();
        {
            let dom = b.domains.get(&BinderDomain::Binder).unwrap();
            assert!(!dom.clients[&cli_cid].handle_to_node.contains_key(&cli_h));
            assert!(dom.nodes.is_empty(), "dead unreferenced node must be GC'd");
        }
    }

    #[test]
    fn round19_defect4_binder_client_budget_reserves_root_slots_and_caps_per_uid() {
        let fd_budget = Arc::new(AtomicUsize::new(0));
        let client_budget = Arc::new(Mutex::new(BinderClientBudget::default()));
        let mut b_main = BinderBroker::with_budgets(Arc::clone(&fd_budget), Arc::clone(&client_budget));
        let mut b_hw = BinderBroker::with_budgets(Arc::clone(&fd_budget), Arc::clone(&client_budget));

        // 1. Single unprivileged UID hits MAX_UNPRIV_BINDER_CLIENTS_PER_OWNER (256) across domains.
        // Open real clients on both domains + fill remaining per-owner budget to keep test FD usage low.
        let (c_main, _w1) = b_main
            .open_client_with_owner(BinderDomain::Binder, 1000, BinderQuotaOwner::Uid(1000))
            .unwrap();
        let (c_hw, _w2) = b_hw
            .open_client_with_owner(BinderDomain::HwBinder, 1001, BinderQuotaOwner::Uid(1000))
            .unwrap();
        {
            let mut b = client_budget.lock().unwrap();
            for _ in 2..MAX_UNPRIV_BINDER_CLIENTS_PER_OWNER {
                b.try_reserve(BinderQuotaOwner::Uid(1000)).unwrap();
            }
        }
        assert_eq!(
            b_main
                .open_client_with_owner(BinderDomain::Binder, 9001, BinderQuotaOwner::Uid(1000))
                .err(),
            Some(-libc::EMFILE)
        );
        assert_eq!(
            b_hw
                .open_client_with_owner(BinderDomain::HwBinder, 9002, BinderQuotaOwner::Uid(1000))
                .err(),
            Some(-libc::EMFILE)
        );

        // 2. Multiple unprivileged UIDs combined stop at MAX_BINDER_CLIENTS_TOTAL - ROOT_RESERVED_BINDER_CLIENTS (960).
        let unpriv_total_cap = MAX_BINDER_CLIENTS_TOTAL - ROOT_RESERVED_BINDER_CLIENTS;
        let mut synthetic_owners = Vec::new();
        {
            let mut b = client_budget.lock().unwrap();
            let mut uid = 1001u32;
            while b.total < unpriv_total_cap {
                for _ in 0..MAX_UNPRIV_BINDER_CLIENTS_PER_OWNER {
                    if b.total >= unpriv_total_cap {
                        break;
                    }
                    b.try_reserve(BinderQuotaOwner::Uid(uid)).unwrap();
                    synthetic_owners.push(BinderQuotaOwner::Uid(uid));
                }
                uid += 1;
            }
        }
        assert_eq!(
            b_main
                .open_client_with_owner(BinderDomain::Binder, 9999, BinderQuotaOwner::Uid(9999))
                .err(),
            Some(-libc::EMFILE)
        );

        // 3. All ROOT_RESERVED_BINDER_CLIENTS (64) reserved slots succeed for Privileged callers!
        let (root_cid, _rw) = b_hw
            .open_client_with_owner(BinderDomain::HwBinder, 5000, BinderQuotaOwner::Privileged)
            .unwrap();
        {
            let mut b = client_budget.lock().unwrap();
            for _ in 1..ROOT_RESERVED_BINDER_CLIENTS {
                b.try_reserve(BinderQuotaOwner::Privileged).unwrap();
            }
        }
        // Global hard cap (1024) enforced even for Privileged.
        assert_eq!(
            b_hw
                .open_client_with_owner(BinderDomain::HwBinder, 6000, BinderQuotaOwner::Privileged)
                .err(),
            Some(-libc::EMFILE)
        );

        // Closing frees slots accurately back to zero.
        b_main.close_client(BinderDomain::Binder, c_main);
        b_hw.close_client(BinderDomain::HwBinder, c_hw);
        b_hw.close_client(BinderDomain::HwBinder, root_cid);
        {
            let mut b = client_budget.lock().unwrap();
            for _ in 2..MAX_UNPRIV_BINDER_CLIENTS_PER_OWNER {
                b.release(BinderQuotaOwner::Uid(1000));
            }
            for owner in synthetic_owners {
                b.release(owner);
            }
            for _ in 1..ROOT_RESERVED_BINDER_CLIENTS {
                b.release(BinderQuotaOwner::Privileged);
            }
        }
        assert_eq!(client_budget.lock().unwrap().total, 0);
        assert!(client_budget.lock().unwrap().per_owner.is_empty());
    }
}
