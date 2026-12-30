//! High-level POSIX VFS client (`FuseVfs`) and multi-process mount broker
//! (`FuseMountTable` / `FuseBroker`).
//!
//! Automatically layers zero-roundtrip fast paths on top of [`FuseTransport`]:
//! 1. Dentry, inode attribute, and symlink target caches (`FuseCache`).
//! 2. `FUSE_PASSTHROUGH` (7.40) and `FUSE_PASSTHROUGH_V2` (7.47) direct backing I/O.
//! 3. `FUSE_NO_OPEN_SUPPORT`, `FUSE_NO_OPENDIR_SUPPORT`, and 7.48 `FUSE_PER_INODE_NO_OPEN`.
//! 4. 7.48 `FUSE_OPEN_ATOMIC` single-roundtrip lookup+open/create.
//! 5. `FUSE_READDIRPLUS_AUTO` batch directory + child dentry/attr cache population.
//! 6. `FUSE_WRITEBACK_CACHE` dirty extent coalescing.
//! 7. `FUSE_OVER_IO_URING` (`COMMIT_AND_FETCH` + `FUSE_URING_ZERO_COPY`) when registered,
//!    with transparent fallback to classic `/dev/fuse`.

use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::{Duration, Instant};

use crate::abi::{
    decode_dirent_records, decode_direntplus_records, FuseAttr, FuseAttrOut, FuseCapabilities,
    FuseCreateIn, FuseEntryOut, FuseFlushIn, FuseForgetIn, FuseFsyncIn, FuseGetattrIn,
    FuseGetxattrIn, FuseGetxattrOut, FuseInitIn,
    FuseInitOut, FuseLseekIn, FuseLseekOut, FuseMkdirIn, FuseOpcode, FuseOpenAtomicIn,
    FuseOpenAtomicOut, FuseOpenIn, FuseOpenOut, FuseReadIn, FuseReleaseIn, FuseRename2In,
    FuseRenameIn, FuseSetattrIn, FuseStatfsOut, FuseSyncfsIn, FuseWriteIn, FuseWriteOut,
    FATTR_MTIME, FATTR_MTIME_NOW, FATTR_SIZE, FOPEN_DIRECT_IO, FOPEN_IO_URING_ZERO_COPY,
    FOPEN_KEEP_CACHE, FOPEN_NOFLUSH, FOPEN_PASSTHROUGH,
    FUSE_ABORT_ERROR, FUSE_CACHE_SYMLINKS, FUSE_DO_READDIRPLUS, FUSE_FSYNC_FDATASYNC,
    FUSE_GETATTR_FH, FUSE_HAS_IO_URING_BUFPOOL, FUSE_HAS_SYNCFS, FUSE_KERNEL_MINOR_VERSION,
    FUSE_KERNEL_VERSION, FUSE_NO_OPENDIR_SUPPORT, FUSE_NO_OPEN_SUPPORT, FUSE_OVER_IO_URING,
    FUSE_PASSTHROUGH, FUSE_PASSTHROUGH_V2, FUSE_PER_INODE_NO_OPEN, FUSE_READDIRPLUS_AUTO,
    FUSE_RELEASE_FLUSH, FUSE_REQUEST_TIMEOUT, FUSE_ROOT_ID, FUSE_URING_ZERO_COPY,
    FUSE_WRITEBACK_CACHE, FUSE_WRITE_CACHE,
};
use crate::cache::{DentryLookup, FuseCache};
use crate::passthrough::{BackingFile, PassthroughTable, StdBackingFile};
use crate::transport::{FuseTransport, RemoteFuseClient, ReplyData, RoundTripSnapshot};
use crate::{errno, FuseError, FuseResult};

/// Linux `O_CREAT` flag (used for `open_atomic` fallback when daemon < 7.48 or returns `ENOSYS`).
pub const O_CREAT: u32 = 0o100;
/// Linux `O_EXCL` flag (used for `open_atomic` fallback disambiguation when `O_CREAT` is set).
pub const O_EXCL: u32 = 0o200;
/// Linux x86_64 `O_DIRECT` flag (bypasses in-VMM read page cache when `FUSE_NO_OPEN_SUPPORT` is active).
pub const O_DIRECT: u32 = 0o40000;
/// Maximum symlink traversal depth (`MAXSYMLINKS` on Linux) before returning `ELOOP`.
pub const MAXSYMLINKS: usize = 40;

const S_IFMT: u32 = 0o170000;
const S_IFDIR: u32 = 0o040000;
const S_IFLNK: u32 = 0o120000;

/// Outcome of stepping path resolution inside a single [`FuseVfs`] mount.
#[derive(Debug, Clone)]
pub enum LookupOutcome {
    /// Path resolved to a concrete entry inside this mount.
    Found(FuseEntryOut),
    /// Traversal encountered an absolute symlink (`target` starts with `'/'`) while
    /// running in cross-mount mode ([`FuseVfs::lookup_path_step`]).
    /// Callers with a mount table should combine `target`, `remaining`, and
    /// `trailing_slash` via [`compose_symlink_path`], re-resolve the mountpoint,
    /// and continue with `hops_used`.
    AbsoluteSymlink {
        target: String,
        remaining: Vec<String>,
        trailing_slash: bool,
        hops_used: usize,
    },
}

/// Compose a full guest path after encountering an absolute symlink target,
/// preserving any unconsumed `remaining` components and `trailing_slash`.
pub fn compose_symlink_path(target: &str, remaining: &[String], trailing_slash: bool) -> String {
    let mut out = target.trim_end_matches('/').to_owned();
    if out.is_empty() {
        out.push('/');
    }
    for seg in remaining {
        if !out.ends_with('/') {
            out.push('/');
        }
        out.push_str(seg);
    }
    if trailing_slash && !out.ends_with('/') {
        out.push('/');
    }
    out
}

/// Configuration for a [`FuseVfs`] session.
#[derive(Debug, Clone)]
pub struct FuseVfsConfig {
    pub max_minor_version: u32,
    pub max_readahead: u32,
    pub max_write: u32,
    pub max_pages: u16,
    pub max_stack_depth: u32,
    pub desired_capabilities: FuseCapabilities,
    pub default_uid: u32,
    pub default_gid: u32,
    pub default_pid: u32,
    /// Optional negative dentry cache TTL when a daemon returns `ENOENT` directly.
    pub default_negative_ttl: Duration,
}

impl Default for FuseVfsConfig {
    fn default() -> Self {
        Self {
            max_minor_version: FUSE_KERNEL_MINOR_VERSION,
            max_readahead: 128 * 1024,
            max_write: 128 * 1024,
            max_pages: 32,
            max_stack_depth: 2,
            desired_capabilities: FuseCapabilities::full_748(),
            default_uid: 0,
            default_gid: 0,
            default_pid: 1,
            default_negative_ttl: Duration::ZERO,
        }
    }
}

/// Negotiated FUSE session parameters established by `FUSE_INIT`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NegotiatedSession {
    pub major: u32,
    pub minor: u32,
    pub capabilities: FuseCapabilities,
    pub max_readahead: u32,
    pub max_write: u32,
    pub max_pages: u16,
    pub time_gran: u32,
    pub max_stack_depth: u32,
    pub request_timeout: u16,
    pub no_open_support: bool,
    pub no_opendir_support: bool,
    pub writeback_cache: bool,
    pub cache_symlinks: bool,
    pub do_readdirplus: bool,
    pub readdirplus_auto: bool,
    pub passthrough: bool,
    pub passthrough_v2: bool,
    pub over_io_uring: bool,
    pub uring_bufpool: bool,
    pub uring_zero_copy: bool,
    pub has_syncfs: bool,
    pub per_inode_no_open: bool,
    pub open_atomic: bool,
}

/// Handle returned by [`FuseVfs::open`], [`FuseVfs::create`], or [`FuseVfs::open_atomic`].
#[derive(Clone)]
pub struct OpenFileHandle {
    pub fh: u64,
    pub ino: u64,
    pub flags: u32,
    pub open_flags: u32,
    pub synthetic_no_open: bool,
    /// Set when `FOPEN_PASSTHROUGH` was handed off ephemerally directly to the client
    /// (zero backing FDs retained in [`FuseVfs`] or [`PassthroughTable`]).
    pub client_passthrough_only: bool,
    client_backing_id: Option<i32>,
    passthrough_in_table: bool,
    passthrough: Option<(i32, Arc<dyn BackingFile>)>,
}

impl std::fmt::Debug for OpenFileHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenFileHandle")
            .field("fh", &self.fh)
            .field("ino", &self.ino)
            .field("flags", &self.flags)
            .field("open_flags", &self.open_flags)
            .field("synthetic_no_open", &self.synthetic_no_open)
            .field("client_passthrough_only", &self.client_passthrough_only)
            .field("passthrough_backing_id", &self.backing_id())
            .finish()
    }
}

impl OpenFileHandle {
    pub fn is_passthrough(&self) -> bool {
        self.passthrough.is_some() || self.client_passthrough_only
    }

    /// Returns `true` when this handle holds an in-process [`BackingFile`] directly
    /// (as opposed to `client_passthrough_only`, where only the client holds the host FD).
    pub fn has_local_backing(&self) -> bool {
        self.passthrough.is_some()
    }

    pub fn backing_id(&self) -> Option<i32> {
        self.passthrough
            .as_ref()
            .map(|(id, _)| *id)
            .or(self.client_backing_id)
    }

    /// Clone the underlying host `std::fs::File` for an in-process passthrough handle.
    pub fn dup_backing_file(&self) -> Option<std::fs::File> {
        self.passthrough
            .as_ref()
            .and_then(|(_, backing)| backing.dup_backing_file())
    }

    pub fn is_direct_io(&self) -> bool {
        (self.open_flags & FOPEN_DIRECT_IO) != 0
    }

    pub fn is_uring_zero_copy(&self) -> bool {
        (self.open_flags & FOPEN_IO_URING_ZERO_COPY) != 0
    }
}

/// Handle returned by [`FuseVfs::opendir`].
#[derive(Debug, Clone)]
pub struct OpenDirHandle {
    pub fh: u64,
    pub ino: u64,
    pub flags: u32,
    pub open_flags: u32,
    pub synthetic_no_opendir: bool,
}

/// Directory entry returned by [`FuseVfs::readdir`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEntry {
    pub ino: u64,
    pub off: u64,
    pub entry_type: u32,
    pub name: String,
    pub attr: Option<FuseAttr>,
}

/// High-level VFS-side FUSE mount session.
pub struct FuseVfs {
    transport: Arc<FuseTransport>,
    remote_client: Option<Arc<RemoteFuseClient>>,
    passthrough: Arc<PassthroughTable>,
    cache: Arc<FuseCache>,
    config: FuseVfsConfig,
    session: RwLock<Option<NegotiatedSession>>,
    raw_init_reply: RwLock<Option<Vec<u8>>>,
    open_atomic_disabled: AtomicBool,
    init_done: Mutex<bool>,
    init_cv: Condvar,
}

impl std::fmt::Debug for FuseVfs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FuseVfs")
            .field("session", &*self.session.read().unwrap())
            .field("remote", &self.remote_client.is_some())
            .field("aborted", &self.is_aborted())
            .field("uring_queues", &self.transport.uring_queue_count())
            .finish()
    }
}

impl FuseVfs {
    /// Create a new `FuseVfs` bound to the given transport, passthrough table, and config.
    pub fn new(
        transport: Arc<FuseTransport>,
        passthrough: Arc<PassthroughTable>,
        config: FuseVfsConfig,
    ) -> Self {
        Self {
            transport,
            remote_client: None,
            passthrough,
            cache: Arc::new(FuseCache::new()),
            config,
            session: RwLock::new(None),
            raw_init_reply: RwLock::new(None),
            open_atomic_disabled: AtomicBool::new(false),
            init_done: Mutex::new(false),
            init_cv: Condvar::new(),
        }
    }

    /// Create a `FuseVfs` targeting a remote per-mount daemon `AF_UNIX` socket via
    /// [`RemoteFuseClient`]. Holds zero central-broker backing FDs; `FOPEN_PASSTHROUGH`
    /// replies deliver direct `SCM_RIGHTS` backing files into each client [`OpenFileHandle`].
    pub fn from_remote_client(client: Arc<RemoteFuseClient>, config: FuseVfsConfig) -> Self {
        let transport = Arc::new(FuseTransport::new());
        let passthrough = Arc::new(PassthroughTable::with_max_backing_ids(
            config.max_stack_depth,
            0,
        ));
        Self {
            transport,
            remote_client: Some(client),
            passthrough,
            cache: Arc::new(FuseCache::new()),
            config,
            session: RwLock::new(None),
            raw_init_reply: RwLock::new(None),
            open_atomic_disabled: AtomicBool::new(false),
            init_done: Mutex::new(false),
            init_cv: Condvar::new(),
        }
    }

    /// Create a new `FuseVfs` with default config and a fresh [`PassthroughTable`].
    pub fn with_defaults(transport: Arc<FuseTransport>) -> Self {
        let config = FuseVfsConfig::default();
        let passthrough = Arc::new(PassthroughTable::new(config.max_stack_depth));
        Self::new(transport, passthrough, config)
    }

    pub fn transport(&self) -> &Arc<FuseTransport> {
        &self.transport
    }

    /// Returns `true` when this `FuseVfs` routes requests over a cross-process
    /// [`RemoteFuseClient`] (`DaemonSocket`) rather than an in-process [`FuseTransport`].
    pub fn is_remote(&self) -> bool {
        self.remote_client.is_some()
    }

    /// Access the underlying [`RemoteFuseClient`], if this is a `DaemonSocket` session.
    pub fn remote_client(&self) -> Option<&Arc<RemoteFuseClient>> {
        self.remote_client.as_ref()
    }

    /// Raw `FuseInitOut` reply bytes recorded during [`Self::init`], if completed.
    pub fn raw_init_reply(&self) -> Option<Vec<u8>> {
        self.raw_init_reply.read().unwrap().clone()
    }

    pub fn passthrough(&self) -> &Arc<PassthroughTable> {
        &self.passthrough
    }

    pub fn cache(&self) -> &Arc<FuseCache> {
        &self.cache
    }

    pub fn metrics_snapshot(&self) -> RoundTripSnapshot {
        let mut snap = self.transport.metrics_snapshot();
        if let Some(ref remote) = self.remote_client {
            let r = remote.metrics_snapshot();
            snap.total_daemon_requests = snap
                .total_daemon_requests
                .saturating_add(r.total_daemon_requests);
            snap.classic_requests = snap.classic_requests.saturating_add(r.classic_requests);
        }
        snap
    }

    pub fn negotiated_session(&self) -> Option<NegotiatedSession> {
        *self.session.read().unwrap()
    }

    /// Returns `true` once a daemon has returned `ENOSYS` for `FUSE_OPEN_ATOMIC` on this mount.
    pub fn is_open_atomic_disabled(&self) -> bool {
        self.open_atomic_disabled.load(Ordering::Acquire)
    }

    /// Returns `true` when the underlying FUSE transport or remote daemon client has aborted.
    pub fn is_aborted(&self) -> bool {
        self.transport.is_aborted()
            || self
                .remote_client
                .as_ref()
                .is_some_and(|r| r.is_aborted())
    }

    /// Block until `FUSE_INIT` completes, the transport aborts, or `timeout` elapses.
    pub fn wait_for_session(&self, timeout: Duration) -> FuseResult<NegotiatedSession> {
        if self.is_aborted() {
            return Err(FuseError::Aborted);
        }
        if let Some(s) = *self.session.read().unwrap() {
            return Ok(s);
        }
        if self.remote_client.is_some() {
            return self.init();
        }
        let deadline = Instant::now().checked_add(timeout);
        let mut guard = self.init_done.lock().unwrap();
        loop {
            if self.is_aborted() {
                return Err(FuseError::Aborted);
            }
            if let Some(s) = *self.session.read().unwrap() {
                return Ok(s);
            }
            let wait_dur = match deadline {
                Some(dl) => {
                    let now = Instant::now();
                    if now >= dl {
                        return Err(FuseError::TimedOut);
                    }
                    (dl - now).min(Duration::from_millis(10))
                }
                None => Duration::from_millis(10),
            };
            let (g, _) = self.init_cv.wait_timeout(guard, wait_dur).unwrap();
            guard = g;
        }
    }

    fn require_session(&self) -> FuseResult<NegotiatedSession> {
        if self.is_aborted() {
            return Err(FuseError::Aborted);
        }
        self.session
            .read()
            .unwrap()
            .ok_or(FuseError::Errno(errno::ENOTCONN))
    }

    fn submit_raw(&self, opcode: FuseOpcode, nodeid: u64, payload: Vec<u8>) -> FuseResult<Vec<u8>> {
        if let Some(ref remote) = self.remote_client {
            return remote.submit(
                opcode,
                nodeid,
                self.config.default_uid,
                self.config.default_gid,
                self.config.default_pid,
                payload,
            );
        }
        self.transport.submit(
            opcode,
            nodeid,
            self.config.default_uid,
            self.config.default_gid,
            self.config.default_pid,
            payload,
        )
    }

    fn submit_raw_with_backing(
        &self,
        opcode: FuseOpcode,
        nodeid: u64,
        payload: Vec<u8>,
    ) -> FuseResult<ReplyData> {
        if let Some(ref remote) = self.remote_client {
            return remote.submit_with_backing(
                opcode,
                nodeid,
                self.config.default_uid,
                self.config.default_gid,
                self.config.default_pid,
                payload,
            );
        }
        self.transport.submit_with_backing(
            opcode,
            nodeid,
            self.config.default_uid,
            self.config.default_gid,
            self.config.default_pid,
            payload,
        )
    }

    /// Perform the `FUSE_INIT` version and 64-bit capability handshake (7.31-7.45-7.48).
    pub fn init(&self) -> FuseResult<NegotiatedSession> {
        // Wire daemon-initiated notifications straight into the VFS cache.
        let cache_for_notify = Arc::clone(&self.cache);
        self.transport.set_notify_handler(Arc::new(move |notif| {
            cache_for_notify.apply_notification(&notif);
        }));

        let (flags, flags2) = self.config.desired_capabilities.to_wire();
        let init_in = FuseInitIn {
            major: FUSE_KERNEL_VERSION,
            minor: self.config.max_minor_version,
            max_readahead: self.config.max_readahead,
            flags,
            flags2,
            unused: [0; 11],
        };

        let reply_bytes = self.submit_raw(FuseOpcode::Init, 0, init_in.to_bytes())?;
        let init_out = FuseInitOut::decode(&reply_bytes)?;

        if init_out.major != FUSE_KERNEL_VERSION {
            return Err(FuseError::ProtocolMismatch(format!(
                "unsupported FUSE major version {} (expected {})",
                init_out.major, FUSE_KERNEL_VERSION
            )));
        }

        let effective_minor = self.config.max_minor_version.min(init_out.minor);
        let daemon_caps = FuseCapabilities::from_wire(init_out.flags, init_out.flags2);
        let negotiated_caps = self.config.desired_capabilities.intersect(daemon_caps);

        let max_readahead = if init_out.max_readahead > 0 {
            self.config.max_readahead.min(init_out.max_readahead)
        } else {
            self.config.max_readahead
        };
        let max_write = if init_out.max_write > 0 {
            init_out.max_write.max(4096)
        } else {
            self.config.max_write
        };
        let max_pages = if init_out.max_pages > 0 {
            init_out.max_pages
        } else {
            self.config.max_pages
        };
        let max_stack_depth = if init_out.max_stack_depth > 0 {
            init_out.max_stack_depth.min(self.config.max_stack_depth)
        } else {
            self.config.max_stack_depth
        };

        let session = NegotiatedSession {
            major: FUSE_KERNEL_VERSION,
            minor: effective_minor,
            capabilities: negotiated_caps,
            max_readahead,
            max_write,
            max_pages,
            time_gran: if init_out.time_gran > 0 {
                init_out.time_gran
            } else {
                1
            },
            max_stack_depth,
            request_timeout: init_out.request_timeout,
            no_open_support: negotiated_caps.contains(FUSE_NO_OPEN_SUPPORT),
            no_opendir_support: negotiated_caps.contains(FUSE_NO_OPENDIR_SUPPORT),
            writeback_cache: negotiated_caps.contains(FUSE_WRITEBACK_CACHE),
            cache_symlinks: negotiated_caps.contains(FUSE_CACHE_SYMLINKS),
            do_readdirplus: negotiated_caps.contains(FUSE_DO_READDIRPLUS),
            readdirplus_auto: negotiated_caps.contains(FUSE_READDIRPLUS_AUTO),
            passthrough: negotiated_caps.contains(FUSE_PASSTHROUGH),
            passthrough_v2: effective_minor >= 47 && negotiated_caps.contains(FUSE_PASSTHROUGH_V2),
            over_io_uring: negotiated_caps.contains(FUSE_OVER_IO_URING),
            uring_bufpool: effective_minor >= 46
                && negotiated_caps.contains(FUSE_HAS_IO_URING_BUFPOOL),
            uring_zero_copy: effective_minor >= 46
                && negotiated_caps.contains(FUSE_URING_ZERO_COPY),
            has_syncfs: effective_minor >= 34 || negotiated_caps.contains(FUSE_HAS_SYNCFS),
            per_inode_no_open: effective_minor >= 48
                && negotiated_caps.contains(FUSE_PER_INODE_NO_OPEN),
            open_atomic: effective_minor >= 48,
        };

        self.cache.set_symlink_caching(session.cache_symlinks);
        self.passthrough.set_max_stack_depth(session.max_stack_depth);
        self.transport
            .set_abort_error_mode(negotiated_caps.contains(FUSE_ABORT_ERROR));
        if negotiated_caps.contains(FUSE_REQUEST_TIMEOUT) && session.request_timeout > 0 {
            self.transport
                .set_request_timeout(Some(Duration::from_secs(session.request_timeout as u64)));
        }

        self.open_atomic_disabled.store(false, Ordering::Release);
        *self.raw_init_reply.write().unwrap() = Some(reply_bytes);
        *self.session.write().unwrap() = Some(session);
        *self.init_done.lock().unwrap() = true;
        self.init_cv.notify_all();
        Ok(session)
    }

    // -----------------------------------------------------------------------
    // Lookup & Path Resolution (zero-roundtrip on dentry+attr cache hit)
    // -----------------------------------------------------------------------

    /// Look up a single child name under `parent` inode.
    pub fn lookup(&self, parent: u64, name: &str) -> FuseResult<FuseEntryOut> {
        let _ = self.require_session()?;

        // Zero-roundtrip fast path: positive or negative dentry cache hit.
        match self.cache.lookup_dentry(parent, name) {
            DentryLookup::Positive { nodeid, generation } => {
                if let Some((attr, attr_gen)) = self.cache.get_attr(nodeid) {
                    if attr_gen == generation {
                        self.transport
                            .metrics()
                            .cache_hits
                            .fetch_add(1, Ordering::Relaxed);
                        return Ok(FuseEntryOut {
                            nodeid,
                            generation,
                            entry_valid: 0,
                            attr_valid: 0,
                            entry_valid_nsec: 0,
                            attr_valid_nsec: 0,
                            attr,
                        });
                    }
                }
            }
            DentryLookup::Negative => {
                self.transport
                    .metrics()
                    .cache_hits
                    .fetch_add(1, Ordering::Relaxed);
                return Err(FuseError::Errno(errno::ENOENT));
            }
            DentryLookup::Miss => {}
        }

        let mut payload = Vec::with_capacity(name.len() + 1);
        payload.extend_from_slice(name.as_bytes());
        payload.push(0);

        match self.submit_raw(FuseOpcode::Lookup, parent, payload) {
            Ok(reply) => {
                let entry = FuseEntryOut::decode(&reply)?;
                self.cache.insert_entry(parent, name, &entry);
                if entry.nodeid == 0 {
                    return Err(FuseError::Errno(errno::ENOENT));
                }
                Ok(entry)
            }
            Err(FuseError::Errno(errno::ENOENT)) => {
                if !self.config.default_negative_ttl.is_zero() {
                    self.cache
                        .insert_negative_dentry(parent, name, self.config.default_negative_ttl);
                }
                Err(FuseError::Errno(errno::ENOENT))
            }
            Err(e) => Err(e),
        }
    }

    fn root_entry(&self) -> FuseResult<FuseEntryOut> {
        let attr = self.getattr(FUSE_ROOT_ID, None)?;
        Ok(FuseEntryOut {
            nodeid: FUSE_ROOT_ID,
            generation: 0,
            entry_valid: 0,
            attr_valid: 0,
            entry_valid_nsec: 0,
            attr_valid_nsec: 0,
            attr,
        })
    }

    fn lookup_path_inner(
        &self,
        path: &str,
        follow_final: bool,
        cross_mount_abs: bool,
        hops_in: usize,
    ) -> FuseResult<LookupOutcome> {
        let mut require_dir = path.len() > 1 && path.ends_with('/');
        let mut queue: VecDeque<String> = path
            .split('/')
            .filter(|c| !c.is_empty() && *c != ".")
            .map(str::to_owned)
            .collect();

        if queue.is_empty() {
            return Ok(LookupOutcome::Found(self.root_entry()?));
        }

        let mut current_ino = FUSE_ROOT_ID;
        let mut parents: Vec<(u64, FuseEntryOut)> = Vec::new();
        let mut last_entry: Option<FuseEntryOut> = None;
        let mut symlink_hops: usize = hops_in;

        while let Some(component) = queue.pop_front() {
            if component == ".." {
                if let Some((parent_ino, _)) = parents.pop() {
                    current_ino = parent_ino;
                    last_entry = parents.last().map(|(_, e)| *e);
                } else {
                    current_ino = FUSE_ROOT_ID;
                    last_entry = None;
                }
                continue;
            }

            let entry = self.lookup(current_ino, &component)?;
            let is_final = queue.is_empty();
            let file_type = entry.attr.mode & S_IFMT;

            if file_type == S_IFLNK && (!is_final || follow_final || require_dir) {
                symlink_hops += 1;
                if symlink_hops > MAXSYMLINKS {
                    return Err(FuseError::Errno(errno::ELOOP));
                }
                let target = self.readlink(entry.nodeid)?;
                if target.is_empty() {
                    return Err(FuseError::Errno(errno::ENOENT));
                }
                if is_final && target.len() > 1 && target.ends_with('/') {
                    require_dir = true;
                }
                if target.starts_with('/') {
                    if cross_mount_abs {
                        return Ok(LookupOutcome::AbsoluteSymlink {
                            target,
                            remaining: queue.into_iter().collect(),
                            trailing_slash: require_dir,
                            hops_used: symlink_hops,
                        });
                    }
                    current_ino = FUSE_ROOT_ID;
                    parents.clear();
                    last_entry = None;
                }
                let target_comps: Vec<String> = target
                    .split('/')
                    .filter(|c| !c.is_empty() && *c != ".")
                    .map(str::to_owned)
                    .collect();
                for seg in target_comps.into_iter().rev() {
                    queue.push_front(seg);
                }
                continue;
            }

            if (!is_final || require_dir) && file_type != S_IFDIR {
                return Err(FuseError::Errno(errno::ENOTDIR));
            }

            parents.push((current_ino, entry));
            current_ino = entry.nodeid;
            last_entry = Some(entry);
        }

        let resolved = match last_entry {
            Some(entry) => entry,
            None => self.root_entry()?,
        };
        Ok(LookupOutcome::Found(resolved))
    }

    /// Resolve a path relative to `FUSE_ROOT_ID` in cross-mount mode, yielding
    /// [`LookupOutcome::AbsoluteSymlink`] whenever an absolute symlink target is
    /// encountered so a multi-mount broker can re-resolve the mountpoint cleanly.
    pub fn lookup_path_step(
        &self,
        path: &str,
        follow_final: bool,
        hops_in: usize,
    ) -> FuseResult<LookupOutcome> {
        self.lookup_path_inner(path, follow_final, true, hops_in)
    }

    /// Resolve a path from `FUSE_ROOT_ID`, traversing intermediate symlinks and
    /// optionally following a final symlink (`follow_final`) with a [`MAXSYMLINKS`]
    /// (`40`) loop guard.
    pub fn lookup_path_opts(&self, path: &str, follow_final: bool) -> FuseResult<FuseEntryOut> {
        match self.lookup_path_inner(path, follow_final, false, 0)? {
            LookupOutcome::Found(entry) => Ok(entry),
            LookupOutcome::AbsoluteSymlink { .. } => Err(FuseError::Errno(errno::ELOOP)),
        }
    }

    /// Resolve an absolute or relative path from `FUSE_ROOT_ID`, following symlinks.
    pub fn lookup_path(&self, path: &str) -> FuseResult<FuseEntryOut> {
        self.lookup_path_opts(path, true)
    }

    // -----------------------------------------------------------------------
    // Attributes (`GETATTR` / `SETATTR`)
    // -----------------------------------------------------------------------

    /// Fetch inode attributes (0 round-trips on valid attribute cache hit).
    pub fn getattr(&self, ino: u64, fh: Option<u64>) -> FuseResult<FuseAttr> {
        let _ = self.require_session()?;

        if let Some((attr, _)) = self.cache.get_attr(ino) {
            self.transport
                .metrics()
                .cache_hits
                .fetch_add(1, Ordering::Relaxed);
            return Ok(attr);
        }

        let req = FuseGetattrIn {
            getattr_flags: if fh.is_some() { FUSE_GETATTR_FH } else { 0 },
            dummy: 0,
            fh: fh.unwrap_or(0),
        };
        let reply = self.submit_raw(FuseOpcode::Getattr, ino, req.to_bytes())?;
        let out = FuseAttrOut::decode(&reply)?;
        self.cache
            .insert_attr_preserving_gen(ino, out.attr, out.attr_valid, out.attr_valid_nsec);
        Ok(out.attr)
    }

    /// Modify inode attributes via `FUSE_SETATTR`, flushing writeback data if truncating.
    pub fn setattr(&self, ino: u64, req: FuseSetattrIn) -> FuseResult<FuseAttr> {
        let session = self.require_session()?;
        if (req.valid & FATTR_SIZE) != 0 && self.cache.has_dirty_data(ino) {
            self.flush_writeback_for_inode(ino, req.fh, session.max_write)?;
        }
        let prev_attr = self.cache.get_attr(ino).map(|(a, _)| a);
        let reply = self.submit_raw(FuseOpcode::Setattr, ino, req.to_bytes())?;
        let out = FuseAttrOut::decode(&reply)?;
        if (req.valid & FATTR_SIZE) != 0 {
            self.cache.invalidate_inode(ino, req.size as i64, 0);
        } else if (req.valid & (FATTR_MTIME | FATTR_MTIME_NOW)) != 0
            || prev_attr.is_some_and(|p| {
                p.size != out.attr.size
                    || p.mtime != out.attr.mtime
                    || p.mtimensec != out.attr.mtimensec
            })
        {
            self.cache.invalidate_read_cache(ino);
        }
        self.cache
            .insert_attr_preserving_gen(ino, out.attr, out.attr_valid, out.attr_valid_nsec);
        Ok(out.attr)
    }

    // -----------------------------------------------------------------------
    // File Open / Create / 7.48 OpenAtomic
    // -----------------------------------------------------------------------

    fn build_open_handle_with_backing(
        &self,
        session: &NegotiatedSession,
        ino: u64,
        flags: u32,
        open_out: FuseOpenOut,
        backing_file: Option<File>,
    ) -> FuseResult<(OpenFileHandle, Option<File>)> {
        // Per Linux FUSE semantics, opening an inode without `FOPEN_KEEP_CACHE` invalidates
        // previously cached read pages for that inode.
        if (open_out.open_flags & (FOPEN_KEEP_CACHE | FOPEN_DIRECT_IO)) == 0
            && !session.writeback_cache
        {
            self.cache.invalidate_read_cache(ino);
        }

        if (open_out.open_flags & FOPEN_PASSTHROUGH) != 0
            && open_out.backing_id > 0
            && (session.passthrough || session.passthrough_v2)
        {
            if let Some(file) = backing_file {
                if self.remote_client.is_some() {
                    // Direct daemon-to-client `SCM_RIGHTS` passthrough handoff: bind the
                    // received host `File` directly to this client's `OpenFileHandle` with
                    // ZERO FDs stored in any central broker or `PassthroughTable`.
                    let backing: Arc<dyn BackingFile> = Arc::new(StdBackingFile::new(file));
                    return Ok((
                        OpenFileHandle {
                            fh: open_out.fh,
                            ino,
                            flags,
                            open_flags: open_out.open_flags,
                            synthetic_no_open: false,
                            client_passthrough_only: false,
                            client_backing_id: Some(open_out.backing_id),
                            passthrough_in_table: false,
                            passthrough: Some((open_out.backing_id, backing)),
                        },
                        None,
                    ));
                }
                if !self.passthrough.is_registered(open_out.backing_id) {
                    drop(file);
                    return Err(FuseError::Errno(errno::ENOENT));
                }
                return Ok((
                    OpenFileHandle {
                        fh: open_out.fh,
                        ino,
                        flags,
                        open_flags: open_out.open_flags,
                        synthetic_no_open: false,
                        client_passthrough_only: true,
                        client_backing_id: Some(open_out.backing_id),
                        passthrough_in_table: false,
                        passthrough: None,
                    },
                    Some(file),
                ));
            }
            let file = self.passthrough.attach_open_file(open_out.backing_id)?;
            return Ok((
                OpenFileHandle {
                    fh: open_out.fh,
                    ino,
                    flags,
                    open_flags: open_out.open_flags,
                    synthetic_no_open: false,
                    client_passthrough_only: false,
                    client_backing_id: None,
                    passthrough_in_table: true,
                    passthrough: Some((open_out.backing_id, file)),
                },
                None,
            ));
        }

        drop(backing_file);
        Ok((
            OpenFileHandle {
                fh: open_out.fh,
                ino,
                flags,
                open_flags: open_out.open_flags,
                synthetic_no_open: false,
                client_passthrough_only: false,
                client_backing_id: None,
                passthrough_in_table: false,
                passthrough: None,
            },
            None,
        ))
    }

    /// Open an existing inode.
    ///
    /// Executes with **0 round-trips** when `FUSE_NO_OPEN_SUPPORT` is active or when
    /// 7.48 `FUSE_PER_INODE_NO_OPEN` is negotiated and the inode advertises `FUSE_ATTR_NO_OPEN`.
    pub fn open(&self, ino: u64, flags: u32) -> FuseResult<OpenFileHandle> {
        self.open_with_backing_fd(ino, flags).map(|(h, _)| h)
    }

    /// Open an existing inode, returning any ephemeral host passthrough backing [`File`]
    /// attached by the FUSE daemon without storing it in [`FuseVfs`] or [`PassthroughTable`].
    pub fn open_with_backing_fd(
        &self,
        ino: u64,
        flags: u32,
    ) -> FuseResult<(OpenFileHandle, Option<File>)> {
        let session = self.require_session()?;

        if session.no_open_support
            || (session.per_inode_no_open && self.cache.has_per_inode_no_open(ino))
        {
            self.transport
                .metrics()
                .no_open_skips
                .fetch_add(1, Ordering::Relaxed);
            // Match Linux kernel FUSE semantics (`fs/fuse/file.c`): when `FUSE_NO_OPEN_SUPPORT`
            // (or per-inode no-open) skips `FUSE_OPEN`, enable read page caching by default via
            // `FOPEN_KEEP_CACHE` unless direct I/O (`O_DIRECT`) is requested.
            let synthetic_open_flags = if (flags & O_DIRECT) != 0 {
                FOPEN_DIRECT_IO
            } else {
                FOPEN_KEEP_CACHE
            };
            return Ok((
                OpenFileHandle {
                    fh: 0,
                    ino,
                    flags,
                    open_flags: synthetic_open_flags,
                    synthetic_no_open: true,
                    client_passthrough_only: false,
                    client_backing_id: None,
                    passthrough_in_table: false,
                    passthrough: None,
                },
                None,
            ));
        }

        let req = FuseOpenIn {
            flags,
            open_flags: 0,
        };
        match self.submit_raw_with_backing(FuseOpcode::Open, ino, req.to_bytes()) {
            Ok(reply) => {
                let open_out = FuseOpenOut::decode(&reply.bytes)?;
                self.build_open_handle_with_backing(
                    &session,
                    ino,
                    flags,
                    open_out,
                    reply.backing_file,
                )
            }
            Err(FuseError::Errno(errno::ENOSYS))
                if self
                    .config
                    .desired_capabilities
                    .contains(FUSE_NO_OPEN_SUPPORT) =>
            {
                if let Some(ref mut s) = *self.session.write().unwrap() {
                    s.no_open_support = true;
                }
                self.transport
                    .metrics()
                    .no_open_skips
                    .fetch_add(1, Ordering::Relaxed);
                let synthetic_open_flags = if (flags & O_DIRECT) != 0 {
                    FOPEN_DIRECT_IO
                } else {
                    FOPEN_KEEP_CACHE
                };
                Ok((
                    OpenFileHandle {
                        fh: 0,
                        ino,
                        flags,
                        open_flags: synthetic_open_flags,
                        synthetic_no_open: true,
                        client_passthrough_only: false,
                        client_backing_id: None,
                        passthrough_in_table: false,
                        passthrough: None,
                    },
                    None,
                ))
            }
            Err(e) => Err(e),
        }
    }

    /// Create and open a file atomically via `FUSE_CREATE` (1 round-trip).
    pub fn create(
        &self,
        parent: u64,
        name: &str,
        flags: u32,
        mode: u32,
        umask: u32,
    ) -> FuseResult<(FuseEntryOut, OpenFileHandle)> {
        self.create_with_backing_fd(parent, name, flags, mode, umask)
            .map(|(e, h, _)| (e, h))
    }

    /// Create and open a file atomically via `FUSE_CREATE`, returning any ephemeral host
    /// passthrough backing [`File`] without storing it in [`FuseVfs`] or [`PassthroughTable`].
    pub fn create_with_backing_fd(
        &self,
        parent: u64,
        name: &str,
        flags: u32,
        mode: u32,
        umask: u32,
    ) -> FuseResult<(FuseEntryOut, OpenFileHandle, Option<File>)> {
        let session = self.require_session()?;
        let req = FuseCreateIn {
            flags,
            mode,
            umask,
            open_flags: 0,
        };
        let mut payload = Vec::with_capacity(FuseCreateIn::SIZE + name.len() + 1);
        req.encode_into(&mut payload);
        payload.extend_from_slice(name.as_bytes());
        payload.push(0);

        let reply = self.submit_raw_with_backing(FuseOpcode::Create, parent, payload)?;
        if reply.bytes.len() < FuseEntryOut::SIZE + FuseOpenOut::SIZE {
            return Err(FuseError::InvalidWire("truncated FUSE_CREATE reply"));
        }
        let entry = FuseEntryOut::decode(&reply.bytes[..FuseEntryOut::SIZE])?;
        let open_out = FuseOpenOut::decode(
            &reply.bytes[FuseEntryOut::SIZE..FuseEntryOut::SIZE + FuseOpenOut::SIZE],
        )?;

        self.cache.insert_entry(parent, name, &entry);
        let (handle, backing) = self.build_open_handle_with_backing(
            &session,
            entry.nodeid,
            flags,
            open_out,
            reply.backing_file,
        )?;
        Ok((entry, handle, backing))
    }

    fn open_atomic_fallback_with_backing(
        &self,
        parent: u64,
        name: &str,
        flags: u32,
        mode: u32,
        umask: u32,
    ) -> FuseResult<(FuseEntryOut, OpenFileHandle, Option<File>)> {
        if (flags & O_CREAT) != 0 {
            match self.lookup(parent, name) {
                Ok(existing) => {
                    if (flags & O_EXCL) != 0 {
                        return Err(FuseError::Errno(errno::EEXIST));
                    }
                    let (handle, backing) = self.open_with_backing_fd(existing.nodeid, flags)?;
                    return Ok((existing, handle, backing));
                }
                Err(FuseError::Errno(errno::ENOENT)) => {
                    return self.create_with_backing_fd(parent, name, flags, mode, umask);
                }
                Err(e) => return Err(e),
            }
        }
        let entry = self.lookup(parent, name)?;
        let (handle, backing) = self.open_with_backing_fd(entry.nodeid, flags)?;
        Ok((entry, handle, backing))
    }

    /// 7.48 `FUSE_OPEN_ATOMIC`: perform lookup + open (or create) in **1 single round-trip**.
    ///
    /// Automatically falls back to `create` / `lookup` + `open` when talking to a pre-7.48 daemon
    /// or when a 7.48+ daemon returns `-ENOSYS` (latching `open_atomic_disabled` permanently for
    /// this mount so `FUSE_OPEN_ATOMIC` is never sent again).
    pub fn open_atomic(
        &self,
        parent: u64,
        name: &str,
        flags: u32,
        mode: u32,
        umask: u32,
    ) -> FuseResult<(FuseEntryOut, OpenFileHandle)> {
        self.open_atomic_with_backing_fd(parent, name, flags, mode, umask)
            .map(|(e, h, _)| (e, h))
    }

    /// 7.48 `FUSE_OPEN_ATOMIC`, returning any ephemeral host passthrough backing [`File`]
    /// without storing it in [`FuseVfs`] or [`PassthroughTable`].
    pub fn open_atomic_with_backing_fd(
        &self,
        parent: u64,
        name: &str,
        flags: u32,
        mode: u32,
        umask: u32,
    ) -> FuseResult<(FuseEntryOut, OpenFileHandle, Option<File>)> {
        let session = self.require_session()?;
        if !session.open_atomic || self.open_atomic_disabled.load(Ordering::Acquire) {
            return self.open_atomic_fallback_with_backing(parent, name, flags, mode, umask);
        }

        let req = FuseOpenAtomicIn {
            flags,
            mode,
            umask,
            open_flags: 0,
            backing_flags: 0,
            padding: 0,
        };
        let mut payload = Vec::with_capacity(FuseOpenAtomicIn::SIZE + name.len() + 1);
        req.encode_into(&mut payload);
        payload.extend_from_slice(name.as_bytes());
        payload.push(0);

        self.transport
            .metrics()
            .open_atomic_calls
            .fetch_add(1, Ordering::Relaxed);
        match self.submit_raw_with_backing(FuseOpcode::OpenAtomic, parent, payload) {
            Ok(reply) => {
                let out = FuseOpenAtomicOut::decode(&reply.bytes)?;
                self.cache.insert_entry(parent, name, &out.entry);
                let (handle, backing) = self.build_open_handle_with_backing(
                    &session,
                    out.entry.nodeid,
                    flags,
                    out.open,
                    reply.backing_file,
                )?;
                Ok((out.entry, handle, backing))
            }
            Err(FuseError::Errno(errno::ENOSYS)) => {
                self.open_atomic_disabled.store(true, Ordering::Release);
                if let Some(ref mut s) = *self.session.write().unwrap() {
                    s.open_atomic = false;
                }
                self.open_atomic_fallback_with_backing(parent, name, flags, mode, umask)
            }
            Err(e) => Err(e),
        }
    }

    // -----------------------------------------------------------------------
    // File Data I/O (`READ`, `WRITE`, `LSEEK`, `FLUSH`, `FSYNC`, `RELEASE`)
    // -----------------------------------------------------------------------

    /// Read up to `size` bytes at `offset`.
    ///
    /// - `FUSE_PASSTHROUGH`: reads directly from backing file (**0 daemon round-trips**).
    /// - Writeback / `NOTIFY_STORE` cache: returns cached data directly (**0 round-trips**).
    /// - Otherwise sends `FUSE_READ` (via `FUSE_OVER_IO_URING` if registered, else `/dev/fuse`).
    pub fn read(&self, handle: &OpenFileHandle, offset: u64, size: u32) -> FuseResult<Vec<u8>> {
        let _ = self.require_session()?;

        // Fast path 1: FUSE_PASSTHROUGH direct backing read (0 daemon round-trips).
        const MAX_PASSTHROUGH_READ: usize = 16 * 1024 * 1024;
        if let Some((_, ref backing)) = handle.passthrough {
            let clamped = (size as usize).min(MAX_PASSTHROUGH_READ);
            let mut buf = vec![0u8; clamped];
            let n = backing.read_at(offset, &mut buf)?;
            buf.truncate(n);
            self.transport
                .metrics()
                .passthrough_ops
                .fetch_add(1, Ordering::Relaxed);
            return Ok(buf);
        }

        // Fast path 2: Coherent writeback / stored / `FOPEN_KEEP_CACHE` page cache hit (0 round-trips).
        if !handle.is_direct_io() {
            if let Some(cached) = self
                .cache
                .read_cached_for_read(handle.ino, offset, size as usize)
            {
                self.transport
                    .metrics()
                    .cache_hits
                    .fetch_add(1, Ordering::Relaxed);
                return Ok(cached);
            }
        }

        let req = FuseReadIn {
            fh: handle.fh,
            offset,
            size,
            read_flags: 0,
            lock_owner: 0,
            flags: handle.flags,
            padding: 0,
        };
        let mut data = self.submit_raw(FuseOpcode::Read, handle.ino, req.to_bytes())?;
        if !handle.is_direct_io() {
            if (handle.open_flags & FOPEN_KEEP_CACHE) != 0 || handle.synthetic_no_open {
                self.cache
                    .store_read_data(handle.ino, offset, size as usize, &data);
            }
            self.cache
                .overlay_writeback(handle.ino, offset, &mut data, size as usize);
        }
        Ok(data)
    }

    /// Write `data` at `offset`, returning bytes written.
    ///
    /// - `FUSE_PASSTHROUGH`: writes directly to backing file (**0 daemon round-trips**).
    /// - `FUSE_WRITEBACK_CACHE`: buffers and coalesces dirty writes (**0 immediate round-trips**).
    /// - Otherwise sends `FUSE_WRITE` chunked by negotiated `max_write`.
    pub fn write(&self, handle: &OpenFileHandle, offset: u64, data: &[u8]) -> FuseResult<usize> {
        let session = self.require_session()?;
        if data.is_empty() {
            return Ok(0);
        }

        // Fast path 1: FUSE_PASSTHROUGH direct backing write (0 daemon round-trips).
        if let Some((_, ref backing)) = handle.passthrough {
            let n = backing.write_at(offset, data)?;
            if n > 0 {
                self.cache
                    .invalidate_inode(handle.ino, offset as i64, n as i64);
            } else {
                self.cache.invalidate_inode(handle.ino, -1, 0);
            }
            self.transport
                .metrics()
                .passthrough_ops
                .fetch_add(1, Ordering::Relaxed);
            return Ok(n);
        }

        // Fast path 2: FUSE_WRITEBACK_CACHE coalescing (0 immediate round-trips).
        if session.writeback_cache && !handle.is_direct_io() {
            self.cache.try_writeback_write(handle.ino, offset, data)?;
            self.transport
                .metrics()
                .writeback_buffered_writes
                .fetch_add(1, Ordering::Relaxed);
            return Ok(data.len());
        }

        self.send_write_chunks(handle.ino, handle.fh, handle.flags, 0, offset, data, session.max_write)
    }

    #[allow(clippy::too_many_arguments)]
    fn send_write_chunks(
        &self,
        ino: u64,
        fh: u64,
        flags: u32,
        write_flags: u32,
        mut offset: u64,
        mut remaining: &[u8],
        max_write: u32,
    ) -> FuseResult<usize> {
        let chunk_limit = (max_write as usize).max(4096);
        let mut total_written = 0usize;

        let orig_offset = offset;
        while !remaining.is_empty() {
            let chunk_len = remaining.len().min(chunk_limit);
            let chunk = &remaining[..chunk_len];
            let req = FuseWriteIn {
                fh,
                offset,
                size: chunk_len as u32,
                write_flags,
                lock_owner: 0,
                flags,
                padding: 0,
            };
            let mut payload = Vec::with_capacity(FuseWriteIn::SIZE + chunk_len);
            req.encode_into(&mut payload);
            payload.extend_from_slice(chunk);

            let reply = self.submit_raw(FuseOpcode::Write, ino, payload)?;
            let out = FuseWriteOut::decode(&reply)?;
            let written = (out.size as usize).min(chunk_len);
            total_written += written;
            offset = offset.saturating_add(written as u64);
            remaining = &remaining[written..];
            if written < chunk_len {
                break;
            }
        }
        // Invalidate stale cached attr size and written data pages after unbuffered daemon write.
        if total_written > 0 {
            self.cache
                .invalidate_inode(ino, orig_offset as i64, total_written as i64);
        } else {
            self.cache.invalidate_inode(ino, -1, 0);
        }
        Ok(total_written)
    }

    fn flush_writeback_for_inode(&self, ino: u64, fh: u64, max_write: u32) -> FuseResult<()> {
        let chunks = self.cache.take_dirty_chunks(ino);
        for (off, bytes) in chunks {
            self.send_write_chunks(ino, fh, 0, FUSE_WRITE_CACHE, off, &bytes, max_write)?;
        }
        Ok(())
    }

    /// Seek on an open file (`FUSE_PASSTHROUGH` executes directly with 0 round-trips).
    pub fn lseek(&self, handle: &OpenFileHandle, offset: i64, whence: u32) -> FuseResult<u64> {
        let _ = self.require_session()?;
        if let Some((_, ref backing)) = handle.passthrough {
            let pos = backing.lseek(offset, whence)?;
            self.transport
                .metrics()
                .passthrough_ops
                .fetch_add(1, Ordering::Relaxed);
            return Ok(pos);
        }
        let req = FuseLseekIn {
            fh: handle.fh,
            offset: offset as u64,
            whence,
            padding: 0,
        };
        let reply = self.submit_raw(FuseOpcode::Lseek, handle.ino, req.to_bytes())?;
        Ok(FuseLseekOut::decode(&reply)?.offset)
    }

    /// Flush dirty writeback buffers and send `FUSE_FLUSH` (unless skipped by `FOPEN_NOFLUSH`
    /// or `FUSE_NO_OPEN_SUPPORT`).
    pub fn flush(&self, handle: &OpenFileHandle) -> FuseResult<()> {
        let session = self.require_session()?;
        if self.cache.has_dirty_data(handle.ino) {
            self.flush_writeback_for_inode(handle.ino, handle.fh, session.max_write)?;
        }
        if handle.synthetic_no_open {
            return Ok(());
        }
        if (handle.open_flags & FOPEN_NOFLUSH) != 0 && !session.writeback_cache {
            return Ok(());
        }
        let req = FuseFlushIn {
            fh: handle.fh,
            unused: 0,
            padding: 0,
            lock_owner: 0,
        };
        match self.submit_raw(FuseOpcode::Flush, handle.ino, req.to_bytes()) {
            Ok(_) | Err(FuseError::Errno(errno::ENOSYS)) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Synchronize file data (`FUSE_PASSTHROUGH` / `FUSE_PASSTHROUGH_V2` executes directly
    /// with 0 daemon round-trips).
    pub fn fsync(&self, handle: &OpenFileHandle, datasync: bool) -> FuseResult<()> {
        let session = self.require_session()?;
        if self.cache.has_dirty_data(handle.ino) {
            self.flush_writeback_for_inode(handle.ino, handle.fh, session.max_write)?;
        }
        if let Some((_, ref backing)) = handle.passthrough {
            backing.fsync(datasync)?;
            self.transport
                .metrics()
                .passthrough_ops
                .fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }
        let req = FuseFsyncIn {
            fh: handle.fh,
            fsync_flags: if datasync { FUSE_FSYNC_FDATASYNC } else { 0 },
            padding: 0,
        };
        self.submit_raw(FuseOpcode::Fsync, handle.ino, req.to_bytes())?;
        Ok(())
    }

    /// Close an open file handle: flushes dirty writeback data, detaches passthrough
    /// reference count, and sends `FUSE_RELEASE` (unless synthetic no-open).
    pub fn release(&self, handle: OpenFileHandle) -> FuseResult<()> {
        let passthrough_detach = handle
            .passthrough
            .as_ref()
            .filter(|_| handle.passthrough_in_table)
            .map(|(id, _)| *id);
        let session = match self.require_session() {
            Ok(s) => s,
            Err(e) => {
                if let Some(backing_id) = passthrough_detach {
                    self.passthrough.detach_open_file(backing_id);
                }
                return Err(e);
            }
        };
        if self.cache.has_dirty_data(handle.ino) {
            self.flush_writeback_for_inode(handle.ino, handle.fh, session.max_write)?;
        }
        if let Some((backing_id, _)) = handle.passthrough {
            if handle.passthrough_in_table {
                self.passthrough.detach_open_file(backing_id);
            }
        }
        if handle.synthetic_no_open {
            return Ok(());
        }
        let req = FuseReleaseIn {
            fh: handle.fh,
            flags: handle.flags,
            release_flags: FUSE_RELEASE_FLUSH,
            lock_owner: 0,
        };
        self.submit_raw(FuseOpcode::Release, handle.ino, req.to_bytes())?;
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Directory Operations (`OPENDIR`, `READDIR` / `READDIRPLUS`, `RELEASEDIR`)
    // -----------------------------------------------------------------------

    /// Open a directory (0 round-trips when `FUSE_NO_OPENDIR_SUPPORT` is negotiated).
    pub fn opendir(&self, ino: u64, flags: u32) -> FuseResult<OpenDirHandle> {
        let session = self.require_session()?;
        if session.no_opendir_support {
            self.transport
                .metrics()
                .no_open_skips
                .fetch_add(1, Ordering::Relaxed);
            return Ok(OpenDirHandle {
                fh: 0,
                ino,
                flags,
                open_flags: 0,
                synthetic_no_opendir: true,
            });
        }

        let req = FuseOpenIn {
            flags,
            open_flags: 0,
        };
        match self.submit_raw(FuseOpcode::Opendir, ino, req.to_bytes()) {
            Ok(reply) => {
                let open_out = FuseOpenOut::decode(&reply)?;
                Ok(OpenDirHandle {
                    fh: open_out.fh,
                    ino,
                    flags,
                    open_flags: open_out.open_flags,
                    synthetic_no_opendir: false,
                })
            }
            Err(FuseError::Errno(errno::ENOSYS))
                if self
                    .config
                    .desired_capabilities
                    .contains(FUSE_NO_OPENDIR_SUPPORT) =>
            {
                if let Some(ref mut s) = *self.session.write().unwrap() {
                    s.no_opendir_support = true;
                }
                self.transport
                    .metrics()
                    .no_open_skips
                    .fetch_add(1, Ordering::Relaxed);
                Ok(OpenDirHandle {
                    fh: 0,
                    ino,
                    flags,
                    open_flags: 0,
                    synthetic_no_opendir: true,
                })
            }
            Err(e) => Err(e),
        }
    }

    /// Read directory entries.
    ///
    /// Automatically uses `FUSE_READDIRPLUS` when `FUSE_DO_READDIRPLUS` or
    /// `FUSE_READDIRPLUS_AUTO` is negotiated, populating both dentry and attribute caches
    /// for every child in 1 single round-trip.
    pub fn readdir(
        &self,
        dir: &OpenDirHandle,
        offset: u64,
        max_bytes: u32,
    ) -> FuseResult<Vec<DirEntry>> {
        let session = self.require_session()?;
        let req = FuseReadIn {
            fh: dir.fh,
            offset,
            size: max_bytes,
            read_flags: 0,
            lock_owner: 0,
            flags: dir.flags,
            padding: 0,
        };

        if session.do_readdirplus || session.readdirplus_auto {
            match self.submit_raw(FuseOpcode::Readdirplus, dir.ino, req.to_bytes()) {
                Ok(reply) => {
                    let records = decode_direntplus_records(&reply)?;
                    self.cache.populate_from_readdirplus(dir.ino, &records);
                    return Ok(records
                        .into_iter()
                        .map(|(dp, name)| DirEntry {
                            ino: dp.dirent.ino,
                            off: dp.dirent.off,
                            entry_type: dp.dirent.entry_type,
                            name,
                            attr: Some(dp.entry_out.attr),
                        })
                        .collect());
                }
                Err(FuseError::Errno(errno::ENOSYS)) => {
                    if let Some(ref mut s) = *self.session.write().unwrap() {
                        s.do_readdirplus = false;
                        s.readdirplus_auto = false;
                    }
                }
                Err(e) => return Err(e),
            }
        }

        let reply = self.submit_raw(FuseOpcode::Readdir, dir.ino, req.to_bytes())?;
        let records = decode_dirent_records(&reply)?;
        Ok(records
            .into_iter()
            .map(|(d, name)| DirEntry {
                ino: d.ino,
                off: d.off,
                entry_type: d.entry_type,
                name,
                attr: None,
            })
            .collect())
    }

    /// Close an open directory handle (0 round-trips when `FUSE_NO_OPENDIR_SUPPORT`).
    pub fn releasedir(&self, dir: OpenDirHandle) -> FuseResult<()> {
        let _ = self.require_session()?;
        if dir.synthetic_no_opendir {
            return Ok(());
        }
        let req = FuseReleaseIn {
            fh: dir.fh,
            flags: dir.flags,
            release_flags: 0,
            lock_owner: 0,
        };
        self.submit_raw(FuseOpcode::Releasedir, dir.ino, req.to_bytes())?;
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Namespace Mutations & Symlinks & Filesystem Ops
    // -----------------------------------------------------------------------

    /// Create a directory (`FUSE_MKDIR`) and populate the dentry/attr cache.
    pub fn mkdir(&self, parent: u64, name: &str, mode: u32, umask: u32) -> FuseResult<FuseEntryOut> {
        let _ = self.require_session()?;
        let req = FuseMkdirIn { mode, umask };
        let mut payload = Vec::with_capacity(FuseMkdirIn::SIZE + name.len() + 1);
        req.encode_into(&mut payload);
        payload.extend_from_slice(name.as_bytes());
        payload.push(0);

        let reply = self.submit_raw(FuseOpcode::Mkdir, parent, payload)?;
        let entry = FuseEntryOut::decode(&reply)?;
        self.cache.insert_entry(parent, name, &entry);
        self.cache.invalidate_inode(parent, -1, 0);
        Ok(entry)
    }

    /// Remove a file (`FUSE_UNLINK`) and invalidate cached dentry/inode entries.
    pub fn unlink(&self, parent: u64, name: &str) -> FuseResult<()> {
        let _ = self.require_session()?;
        let cached_child = match self.cache.lookup_dentry(parent, name) {
            DentryLookup::Positive { nodeid, .. } => nodeid,
            _ => 0,
        };
        let mut payload = Vec::with_capacity(name.len() + 1);
        payload.extend_from_slice(name.as_bytes());
        payload.push(0);

        self.submit_raw(FuseOpcode::Unlink, parent, payload)?;
        self.cache.delete_entry(parent, cached_child, name);
        self.cache.invalidate_inode(parent, -1, 0);
        Ok(())
    }

    /// Remove an empty directory (`FUSE_RMDIR`) and invalidate cached dentry/inode entries.
    pub fn rmdir(&self, parent: u64, name: &str) -> FuseResult<()> {
        let _ = self.require_session()?;
        let cached_child = match self.cache.lookup_dentry(parent, name) {
            DentryLookup::Positive { nodeid, .. } => nodeid,
            _ => 0,
        };
        let mut payload = Vec::with_capacity(name.len() + 1);
        payload.extend_from_slice(name.as_bytes());
        payload.push(0);

        self.submit_raw(FuseOpcode::Rmdir, parent, payload)?;
        self.cache.delete_entry(parent, cached_child, name);
        self.cache.invalidate_inode(parent, -1, 0);
        Ok(())
    }

    /// Rename an entry (`FUSE_RENAME2` when `flags != 0` or minor >= 23, else `FUSE_RENAME`).
    pub fn rename(
        &self,
        old_parent: u64,
        old_name: &str,
        new_parent: u64,
        new_name: &str,
        flags: u32,
    ) -> FuseResult<()> {
        let session = self.require_session()?;
        let replaced_ino = match self.cache.lookup_dentry(new_parent, new_name) {
            DentryLookup::Positive { nodeid, .. } => nodeid,
            _ => 0,
        };
        let moved_ino = match self.cache.lookup_dentry(old_parent, old_name) {
            DentryLookup::Positive { nodeid, .. } => nodeid,
            _ => 0,
        };

        let send_rename_v1 = || -> FuseResult<()> {
            let mut payload = Vec::new();
            let req = FuseRenameIn { newdir: new_parent };
            req.encode_into(&mut payload);
            payload.extend_from_slice(old_name.as_bytes());
            payload.push(0);
            payload.extend_from_slice(new_name.as_bytes());
            payload.push(0);
            self.submit_raw(FuseOpcode::Rename, old_parent, payload)?;
            Ok(())
        };

        if flags != 0 || session.minor >= 23 {
            let mut payload = Vec::new();
            let req = FuseRename2In {
                newdir: new_parent,
                flags,
                padding: 0,
            };
            req.encode_into(&mut payload);
            payload.extend_from_slice(old_name.as_bytes());
            payload.push(0);
            payload.extend_from_slice(new_name.as_bytes());
            payload.push(0);
            match self.submit_raw(FuseOpcode::Rename2, old_parent, payload) {
                Ok(_) => {}
                Err(FuseError::Errno(errno::ENOSYS)) if flags == 0 => {
                    send_rename_v1()?;
                }
                Err(e) => return Err(e),
            }
        } else {
            send_rename_v1()?;
        }

        let is_exchange = (flags & (1 << 1)) != 0; // Linux RENAME_EXCHANGE
        self.cache
            .rename_entry(old_parent, old_name, new_parent, new_name, is_exchange);
        if replaced_ino != 0 {
            self.cache.invalidate_inode(replaced_ino, -1, 0);
            self.cache.invalidate_read_cache(replaced_ino);
        }
        if moved_ino != 0 {
            self.cache.invalidate_inode(moved_ino, -1, 0);
            self.cache.invalidate_read_cache(moved_ino);
        }
        self.cache.invalidate_inode(old_parent, -1, 0);
        self.cache.invalidate_inode(new_parent, -1, 0);
        Ok(())
    }

    /// Create a symbolic link (`FUSE_SYMLINK`) and cache its target if `FUSE_CACHE_SYMLINKS`.
    pub fn symlink(&self, parent: u64, name: &str, target: &str) -> FuseResult<FuseEntryOut> {
        let _ = self.require_session()?;
        let mut payload = Vec::with_capacity(name.len() + target.len() + 2);
        payload.extend_from_slice(name.as_bytes());
        payload.push(0);
        payload.extend_from_slice(target.as_bytes());
        payload.push(0);

        let reply = self.submit_raw(FuseOpcode::Symlink, parent, payload)?;
        let entry = FuseEntryOut::decode(&reply)?;
        self.cache.insert_entry(parent, name, &entry);
        self.cache.insert_symlink(entry.nodeid, target.to_owned());
        Ok(entry)
    }

    /// Read a symbolic link target (`FUSE_READLINK`, 0 round-trips on `FUSE_CACHE_SYMLINKS` hit).
    pub fn readlink(&self, ino: u64) -> FuseResult<String> {
        let _ = self.require_session()?;
        if let Some(target) = self.cache.get_symlink(ino) {
            self.transport
                .metrics()
                .cache_hits
                .fetch_add(1, Ordering::Relaxed);
            return Ok(target);
        }
        let reply = self.submit_raw(FuseOpcode::Readlink, ino, Vec::new())?;
        let target = String::from_utf8_lossy(&reply)
            .trim_end_matches('\0')
            .to_owned();
        self.cache.insert_symlink(ino, target.clone());
        Ok(target)
    }

    /// Read an extended attribute (`FUSE_GETXATTR`).
    ///
    /// When `size == 0`, returns `(required_len, Vec::new())`.
    /// When `size > 0`, returns `(bytes.len() as u32, bytes)` or `ERANGE` if the
    /// reply exceeds `size`.
    pub fn getxattr(&self, ino: u64, name: &str, size: u32) -> FuseResult<(u32, Vec<u8>)> {
        let _ = self.require_session()?;
        let req = FuseGetxattrIn { size, padding: 0 };
        let mut payload = Vec::with_capacity(FuseGetxattrIn::SIZE + name.len() + 1);
        req.encode_into(&mut payload);
        payload.extend_from_slice(name.as_bytes());
        payload.push(0);

        let reply = self.submit_raw(FuseOpcode::Getxattr, ino, payload)?;
        if size == 0 {
            let out = FuseGetxattrOut::decode(&reply)?;
            Ok((out.size, Vec::new()))
        } else if reply.len() > size as usize {
            Err(FuseError::Errno(errno::ERANGE))
        } else {
            Ok((reply.len() as u32, reply))
        }
    }

    /// List extended attribute names (`FUSE_LISTXATTR`).
    ///
    /// When `size == 0`, returns `(required_len, Vec::new())`.
    /// When `size > 0`, returns `(bytes.len() as u32, bytes)` (NUL-separated names)
    /// or `ERANGE` if the reply exceeds `size`.
    pub fn listxattr(&self, ino: u64, size: u32) -> FuseResult<(u32, Vec<u8>)> {
        let _ = self.require_session()?;
        let req = FuseGetxattrIn { size, padding: 0 };
        let mut payload = Vec::with_capacity(FuseGetxattrIn::SIZE);
        req.encode_into(&mut payload);

        let reply = self.submit_raw(FuseOpcode::Listxattr, ino, payload)?;
        if size == 0 {
            let out = FuseGetxattrOut::decode(&reply)?;
            Ok((out.size, Vec::new()))
        } else if reply.len() > size as usize {
            Err(FuseError::Errno(errno::ERANGE))
        } else {
            Ok((reply.len() as u32, reply))
        }
    }

    /// Query filesystem statistics (`FUSE_STATFS`).
    pub fn statfs(&self, ino: u64) -> FuseResult<FuseStatfsOut> {
        let _ = self.require_session()?;
        let reply = self.submit_raw(FuseOpcode::Statfs, ino, Vec::new())?;
        FuseStatfsOut::decode(&reply)
    }

    /// Synchronize the entire filesystem (`FUSE_SYNCFS`).
    pub fn syncfs(&self) -> FuseResult<()> {
        let session = self.require_session()?;
        if !session.has_syncfs {
            return Err(FuseError::Errno(errno::ENOSYS));
        }
        let req = FuseSyncfsIn { padding: 0 };
        self.submit_raw(FuseOpcode::Syncfs, FUSE_ROOT_ID, req.to_bytes())?;
        Ok(())
    }

    /// Send fire-and-forget `FUSE_FORGET` for `ino`.
    pub fn forget(&self, ino: u64, nlookup: u64) -> FuseResult<()> {
        let req = FuseForgetIn { nlookup };
        if let Some(ref remote) = self.remote_client {
            return remote.submit_noreply(
                FuseOpcode::Forget,
                ino,
                self.config.default_uid,
                self.config.default_gid,
                self.config.default_pid,
                req.to_bytes(),
            );
        }
        self.transport.submit_noreply(
            FuseOpcode::Forget,
            ino,
            self.config.default_uid,
            self.config.default_gid,
            self.config.default_pid,
            req.to_bytes(),
        )
    }

    /// Cleanly unmount by sending `FUSE_DESTROY` and aborting the transport.
    pub fn destroy(&self) -> FuseResult<()> {
        if let Some(ref remote) = self.remote_client {
            let res = self.submit_raw(FuseOpcode::Destroy, 0, Vec::new());
            remote.abort();
            self.transport.abort();
            return match res {
                Ok(_) | Err(FuseError::Aborted) => Ok(()),
                Err(e) => Err(e),
            };
        }
        let res = self.submit_raw(FuseOpcode::Destroy, 0, Vec::new());
        self.transport.abort();
        match res {
            Ok(_) | Err(FuseError::Aborted) => Ok(()),
            Err(e) => Err(e),
        }
    }
}

// ---------------------------------------------------------------------------
// Multi-process Mount Table & Broker (`FuseMountTable` / `FuseBroker`)
// ---------------------------------------------------------------------------

fn normalize_mount_path(path: &str) -> String {
    let trimmed = path.trim();
    if trimmed.is_empty() || trimmed == "/" {
        return "/".to_owned();
    }
    let mut parts = Vec::new();
    for seg in trimmed.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            _ => parts.push(seg),
        }
    }
    if parts.is_empty() {
        "/".to_owned()
    } else {
        format!("/{}", parts.join("/"))
    }
}

/// Serializable metadata describing a decentralized per-daemon FUSE `AF_UNIX` socket mount.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FuseDaemonMountMeta {
    pub mountpoint: String,
    pub socket_path: PathBuf,
    pub flags: u32,
}

/// Endpoint backing an entry in [`FuseMountTable`].
#[derive(Clone)]
pub enum FuseMountEndpoint {
    /// Local in-process [`FuseVfs`] session.
    InProcess(Arc<FuseVfs>),
    /// Cross-process decentralized daemon `AF_UNIX` endpoint (`RemoteFuseClient` + `SCM_RIGHTS`).
    DaemonSocket {
        socket_path: PathBuf,
        flags: u32,
        client: Arc<RemoteFuseClient>,
        vfs: Arc<FuseVfs>,
    },
}

impl std::fmt::Debug for FuseMountEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InProcess(vfs) => f.debug_tuple("InProcess").field(vfs).finish(),
            Self::DaemonSocket {
                socket_path,
                flags,
                client,
                ..
            } => f
                .debug_struct("DaemonSocket")
                .field("socket_path", socket_path)
                .field("flags", flags)
                .field("aborted", &client.is_aborted())
                .finish(),
        }
    }
}

impl FuseMountEndpoint {
    /// Access the [`FuseVfs`] facade for this endpoint (transparently works for both
    /// `InProcess` and `DaemonSocket` mounts).
    pub fn vfs(&self) -> &Arc<FuseVfs> {
        match self {
            Self::InProcess(vfs) => vfs,
            Self::DaemonSocket { vfs, .. } => vfs,
        }
    }

    /// Abort this endpoint immediately (waking in-flight callers with `ENOTCONN`).
    pub fn abort(&self) {
        match self {
            Self::InProcess(vfs) => vfs.transport().abort(),
            Self::DaemonSocket { client, vfs, .. } => {
                client.abort();
                vfs.transport().abort();
            }
        }
    }
}

/// Thread-safe FUSE mount table keyed by canonical mountpoint path.
pub struct FuseMountTable {
    mounts: RwLock<HashMap<String, FuseMountEndpoint>>,
}

impl Default for FuseMountTable {
    fn default() -> Self {
        Self::new()
    }
}

impl FuseMountTable {
    pub fn new() -> Self {
        Self {
            mounts: RwLock::new(HashMap::new()),
        }
    }

    /// Register a mounted [`FuseVfs`] at `mountpoint` (`InProcess` endpoint).
    pub fn mount(&self, mountpoint: &str, vfs: Arc<FuseVfs>) -> FuseResult<()> {
        self.mount_endpoint(mountpoint, FuseMountEndpoint::InProcess(vfs))
    }

    /// Register a general [`FuseMountEndpoint`] (`InProcess` or `DaemonSocket`) at `mountpoint`.
    pub fn mount_endpoint(&self, mountpoint: &str, endpoint: FuseMountEndpoint) -> FuseResult<()> {
        let key = normalize_mount_path(mountpoint);
        let mut mounts = self.mounts.write().unwrap();
        if mounts.contains_key(&key) {
            return Err(FuseError::Errno(errno::EBUSY));
        }
        mounts.insert(key, endpoint);
        Ok(())
    }

    /// Register a decentralized cross-process `DaemonSocket` mount backed by `client`.
    pub fn mount_daemon_socket(
        &self,
        mountpoint: &str,
        socket_path: PathBuf,
        flags: u32,
        client: Arc<RemoteFuseClient>,
        config: FuseVfsConfig,
    ) -> FuseResult<Arc<FuseVfs>> {
        let vfs = Arc::new(FuseVfs::from_remote_client(Arc::clone(&client), config));
        self.mount_endpoint(
            mountpoint,
            FuseMountEndpoint::DaemonSocket {
                socket_path,
                flags,
                client,
                vfs: Arc::clone(&vfs),
            },
        )?;
        Ok(vfs)
    }

    /// Unmount `mountpoint`, aborting its transport so any waiters wake immediately.
    pub fn unmount(&self, mountpoint: &str) -> FuseResult<Arc<FuseVfs>> {
        let key = normalize_mount_path(mountpoint);
        let ep = self
            .mounts
            .write()
            .unwrap()
            .remove(&key)
            .ok_or(FuseError::Errno(errno::ENOENT))?;
        ep.abort();
        Ok(Arc::clone(ep.vfs()))
    }

    /// Retrieve the mount [`FuseVfs`] directly by canonical mountpoint.
    pub fn get(&self, mountpoint: &str) -> Option<Arc<FuseVfs>> {
        let key = normalize_mount_path(mountpoint);
        self.mounts
            .read()
            .unwrap()
            .get(&key)
            .map(|ep| Arc::clone(ep.vfs()))
    }

    /// Retrieve the full [`FuseMountEndpoint`] by canonical mountpoint.
    pub fn get_endpoint(&self, mountpoint: &str) -> Option<FuseMountEndpoint> {
        let key = normalize_mount_path(mountpoint);
        self.mounts.read().unwrap().get(&key).cloned()
    }

    /// List all currently active mountpoints.
    pub fn mountpoints(&self) -> Vec<String> {
        let mut keys: Vec<String> = self.mounts.read().unwrap().keys().cloned().collect();
        keys.sort();
        keys
    }

    /// Return metadata for all mounted `DaemonSocket` endpoints.
    pub fn daemon_socket_mounts(&self) -> Vec<FuseDaemonMountMeta> {
        let mounts = self.mounts.read().unwrap();
        let mut out = Vec::new();
        for (mp, ep) in mounts.iter() {
            if let FuseMountEndpoint::DaemonSocket {
                socket_path, flags, ..
            } = ep
            {
                out.push(FuseDaemonMountMeta {
                    mountpoint: mp.clone(),
                    socket_path: socket_path.clone(),
                    flags: *flags,
                });
            }
        }
        out.sort_by(|a, b| a.mountpoint.cmp(&b.mountpoint));
        out
    }

    /// Resolve a full guest path (e.g. `"/mnt/app/dir/file.txt"`) to the longest-prefix
    /// matching `(Arc<FuseVfs>, relative_path)` pair.
    pub fn resolve(&self, full_path: &str) -> Option<(Arc<FuseVfs>, String)> {
        let norm = normalize_mount_path(full_path);
        let mounts = self.mounts.read().unwrap();
        let mut best: Option<(&str, &Arc<FuseVfs>, String)> = None;

        for (mp, ep) in mounts.iter() {
            let rel_opt = if mp == "/" {
                Some(norm.clone())
            } else if norm == *mp {
                Some("/".to_owned())
            } else if let Some(rest) = norm.strip_prefix(mp.as_str()) {
                if rest.starts_with('/') {
                    Some(rest.to_owned())
                } else {
                    None
                }
            } else {
                None
            };

            if let Some(rel) = rel_opt {
                let is_better = match best {
                    None => true,
                    Some((best_mp, _, _)) => mp.len() > best_mp.len(),
                };
                if is_better {
                    best = Some((mp.as_str(), ep.vfs(), rel));
                }
            }
        }

        best.map(|(_, vfs, rel)| (Arc::clone(vfs), rel))
    }

    /// Signal daemon crash/exit for a single mountpoint: wakes all in-flight guest callers
    /// immediately with [`FuseError::Aborted`] (`ENOTCONN`), with zero deadlock.
    pub fn abort_mount(&self, mountpoint: &str) -> bool {
        let key = normalize_mount_path(mountpoint);
        if let Some(ep) = self.mounts.read().unwrap().get(&key) {
            ep.abort();
            true
        } else {
            false
        }
    }

    /// Abort every active mount cleanly (e.g., container shutdown).
    pub fn abort_all(&self) {
        let mounts = self.mounts.read().unwrap();
        for ep in mounts.values() {
            ep.abort();
        }
    }
}

/// Multi-process VFS broker allowing any number of HyperLinux / HyperCage guest processes
/// to share mounted FUSE daemons cleanly through a unified [`FuseMountTable`].
pub struct FuseBroker {
    table: FuseMountTable,
    daemon_socket_dir: RwLock<Option<PathBuf>>,
    exported_daemon_mounts: RwLock<HashMap<String, FuseDaemonMountMeta>>,
}

impl Default for FuseBroker {
    fn default() -> Self {
        Self::new()
    }
}

impl FuseBroker {
    pub fn new() -> Self {
        Self {
            table: FuseMountTable::new(),
            daemon_socket_dir: RwLock::new(None),
            exported_daemon_mounts: RwLock::new(HashMap::new()),
        }
    }

    pub fn mount_table(&self) -> &FuseMountTable {
        &self.table
    }

    /// Configure the UID-verified `0o700` host runtime directory used by this VMM to bind
    /// per-mount decentralized `DaemonSocket` endpoints.
    pub fn set_daemon_socket_dir(&self, dir: PathBuf) {
        *self.daemon_socket_dir.write().unwrap() = Some(dir);
    }

    pub fn daemon_socket_dir(&self) -> Option<PathBuf> {
        self.daemon_socket_dir.read().unwrap().clone()
    }

    pub fn mount(&self, mountpoint: &str, vfs: Arc<FuseVfs>) -> FuseResult<()> {
        self.table.mount(mountpoint, vfs)
    }

    pub fn mount_endpoint(&self, mountpoint: &str, endpoint: FuseMountEndpoint) -> FuseResult<()> {
        self.table.mount_endpoint(mountpoint, endpoint)
    }

    pub fn mount_daemon_socket(
        &self,
        mountpoint: &str,
        socket_path: PathBuf,
        flags: u32,
        client: Arc<RemoteFuseClient>,
        config: FuseVfsConfig,
    ) -> FuseResult<Arc<FuseVfs>> {
        self.table
            .mount_daemon_socket(mountpoint, socket_path, flags, client, config)
    }

    /// Record a locally hosted FUSE mount that is exported on `socket_path` for cross-process
    /// attachment (e.g. forked / sibling `hl-rust` VMMs).
    pub fn register_daemon_socket_export(&self, mountpoint: &str, socket_path: PathBuf, flags: u32) {
        let key = normalize_mount_path(mountpoint);
        self.exported_daemon_mounts.write().unwrap().insert(
            key.clone(),
            FuseDaemonMountMeta {
                mountpoint: key,
                socket_path,
                flags,
            },
        );
    }

    /// Remove a previously exported local daemon socket record.
    pub fn unregister_daemon_socket_export(&self, mountpoint: &str) -> Option<FuseDaemonMountMeta> {
        let key = normalize_mount_path(mountpoint);
        self.exported_daemon_mounts.write().unwrap().remove(&key)
    }

    /// Return all decentralized `DaemonSocket` mount descriptors known to this broker
    /// (both locally exported daemon sockets and attached remote `DaemonSocket` mounts).
    pub fn daemon_socket_mounts(&self) -> Vec<FuseDaemonMountMeta> {
        let mut by_mp: HashMap<String, FuseDaemonMountMeta> = HashMap::new();
        for meta in self.table.daemon_socket_mounts() {
            by_mp.insert(meta.mountpoint.clone(), meta);
        }
        for (mp, meta) in self.exported_daemon_mounts.read().unwrap().iter() {
            by_mp.insert(mp.clone(), meta.clone());
        }
        let mut out: Vec<FuseDaemonMountMeta> = by_mp.into_values().collect();
        out.sort_by(|a, b| a.mountpoint.cmp(&b.mountpoint));
        out
    }

    pub fn unmount(&self, mountpoint: &str) -> FuseResult<Arc<FuseVfs>> {
        let key = normalize_mount_path(mountpoint);
        self.exported_daemon_mounts.write().unwrap().remove(&key);
        self.table.unmount(&key)
    }

    /// Resolve a full guest path (e.g. `"/mnt/fuse/dir/file"`) to the longest-prefix
    /// matching `(Arc<FuseVfs>, relative_path)` mount entry.
    pub fn resolve_mount(&self, full_path: &str) -> Option<(Arc<FuseVfs>, String)> {
        self.table.resolve(full_path)
    }

    /// Resolve `full_path` across all mounts with cross-mount/submount absolute
    /// symlink traversal and shared [`MAXSYMLINKS`] (`40`) loop protection.
    pub fn lookup_path_opts(
        &self,
        full_path: &str,
        follow_final: bool,
    ) -> FuseResult<(Arc<FuseVfs>, FuseEntryOut)> {
        let mut cur_path = full_path.to_owned();
        let mut hops = 0usize;
        loop {
            let trailing_slash = cur_path.len() > 1 && cur_path.ends_with('/');
            let (vfs, mut rel) = self
                .table
                .resolve(&cur_path)
                .ok_or(FuseError::Errno(errno::ENOENT))?;
            if trailing_slash && rel != "/" && !rel.ends_with('/') {
                rel.push('/');
            }
            match vfs.lookup_path_step(&rel, follow_final, hops)? {
                LookupOutcome::Found(entry) => return Ok((vfs, entry)),
                LookupOutcome::AbsoluteSymlink {
                    target,
                    remaining,
                    trailing_slash,
                    hops_used,
                } => {
                    hops = hops_used;
                    cur_path = compose_symlink_path(&target, &remaining, trailing_slash);
                }
            }
        }
    }

    /// Resolve `full_path` across all mounts and execute `lookup_path` on the target [`FuseVfs`].
    pub fn lookup_path(&self, full_path: &str) -> FuseResult<(Arc<FuseVfs>, FuseEntryOut)> {
        self.lookup_path_opts(full_path, true)
    }

    /// Signal daemon death for `mountpoint`, immediately waking all concurrent client threads
    /// with `ENOTCONN` (`FuseError::Aborted`).
    pub fn notify_daemon_crashed(&self, mountpoint: &str) -> bool {
        self.table.abort_mount(mountpoint)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::thread;

    use crate::abi::{FuseInHeader, FuseOutHeader, FUSE_INIT_EXT};

    const S_IFREG: u32 = 0o100000;

    #[derive(Clone)]
    enum MockNode {
        Dir {
            attr: FuseAttr,
            children: BTreeMap<String, u64>,
        },
        File {
            attr: FuseAttr,
            xattrs: BTreeMap<String, Vec<u8>>,
        },
        Symlink {
            attr: FuseAttr,
            target: String,
            xattrs: BTreeMap<String, Vec<u8>>,
        },
    }

    impl MockNode {
        fn attr(&self) -> FuseAttr {
            match self {
                Self::Dir { attr, .. } | Self::File { attr, .. } | Self::Symlink { attr, .. } => {
                    *attr
                }
            }
        }

        fn xattrs(&self) -> Option<&BTreeMap<String, Vec<u8>>> {
            match self {
                Self::File { xattrs, .. } | Self::Symlink { xattrs, .. } => Some(xattrs),
                Self::Dir { .. } => None,
            }
        }
    }

    fn dir_attr(ino: u64) -> FuseAttr {
        FuseAttr {
            ino,
            size: 4096,
            mode: S_IFDIR | 0o755,
            nlink: 2,
            ..Default::default()
        }
    }

    fn file_attr(ino: u64, size: u64) -> FuseAttr {
        FuseAttr {
            ino,
            size,
            mode: S_IFREG | 0o644,
            nlink: 1,
            ..Default::default()
        }
    }

    fn link_attr(ino: u64) -> FuseAttr {
        FuseAttr {
            ino,
            size: 16,
            mode: S_IFLNK | 0o777,
            nlink: 1,
            ..Default::default()
        }
    }

    fn make_reply(unique: u64, error: i32, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(FuseOutHeader::SIZE + body.len());
        FuseOutHeader {
            len: (FuseOutHeader::SIZE + body.len()) as u32,
            error,
            unique,
        }
        .encode_into(&mut out);
        out.extend_from_slice(body);
        out
    }

    fn spawn_mock_vfs(nodes: BTreeMap<u64, MockNode>) -> (Arc<FuseVfs>, thread::JoinHandle<()>) {
        let transport = Arc::new(FuseTransport::new());
        let vfs = Arc::new(FuseVfs::with_defaults(Arc::clone(&transport)));
        let t_daemon = Arc::clone(&transport);
        let handle = thread::spawn(move || {
            while let Ok(pkt) = t_daemon.dev_read_vec() {
                let hdr = FuseInHeader::decode(&pkt[..FuseInHeader::SIZE]).unwrap();
                let body = &pkt[FuseInHeader::SIZE..];
                let reply = match FuseOpcode::from_u32(hdr.opcode) {
                    Some(FuseOpcode::Init) => {
                        let (flags, flags2) = FuseCapabilities(FUSE_INIT_EXT).to_wire();
                        let out = FuseInitOut {
                            major: FUSE_KERNEL_VERSION,
                            minor: FUSE_KERNEL_MINOR_VERSION,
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
                        };
                        make_reply(hdr.unique, 0, &out.to_bytes())
                    }
                    Some(FuseOpcode::Getattr) => match nodes.get(&hdr.nodeid) {
                        Some(node) => {
                            let out = FuseAttrOut {
                                attr_valid: 0,
                                attr_valid_nsec: 0,
                                dummy: 0,
                                attr: node.attr(),
                            };
                            make_reply(hdr.unique, 0, &out.to_bytes())
                        }
                        None => make_reply(hdr.unique, -errno::ENOENT, &[]),
                    },
                    Some(FuseOpcode::Lookup) => {
                        let name = std::str::from_utf8(body)
                            .unwrap_or("")
                            .trim_end_matches('\0');
                        match nodes.get(&hdr.nodeid) {
                            Some(MockNode::Dir { children, .. }) => match children.get(name) {
                                Some(&child_ino) => {
                                    let attr = nodes[&child_ino].attr();
                                    let out = FuseEntryOut {
                                        nodeid: child_ino,
                                        generation: 1,
                                        entry_valid: 0,
                                        attr_valid: 0,
                                        entry_valid_nsec: 0,
                                        attr_valid_nsec: 0,
                                        attr,
                                    };
                                    make_reply(hdr.unique, 0, &out.to_bytes())
                                }
                                None => make_reply(hdr.unique, -errno::ENOENT, &[]),
                            },
                            Some(_) => make_reply(hdr.unique, -errno::ENOTDIR, &[]),
                            None => make_reply(hdr.unique, -errno::ENOENT, &[]),
                        }
                    }
                    Some(FuseOpcode::Readlink) => match nodes.get(&hdr.nodeid) {
                        Some(MockNode::Symlink { target, .. }) => {
                            make_reply(hdr.unique, 0, target.as_bytes())
                        }
                        _ => make_reply(hdr.unique, -errno::EINVAL, &[]),
                    },
                    Some(FuseOpcode::Getxattr) => {
                        let req = FuseGetxattrIn::decode(body).unwrap();
                        let name = std::str::from_utf8(&body[FuseGetxattrIn::SIZE..])
                            .unwrap_or("")
                            .trim_end_matches('\0');
                        match nodes
                            .get(&hdr.nodeid)
                            .and_then(|n| n.xattrs())
                            .and_then(|m| m.get(name))
                        {
                            Some(val) => {
                                if req.size == 0 {
                                    let mut b = Vec::new();
                                    FuseGetxattrOut {
                                        size: val.len() as u32,
                                        padding: 0,
                                    }
                                    .encode_into(&mut b);
                                    make_reply(hdr.unique, 0, &b)
                                } else if (req.size as usize) < val.len() {
                                    make_reply(hdr.unique, -errno::ERANGE, &[])
                                } else {
                                    make_reply(hdr.unique, 0, val)
                                }
                            }
                            None => make_reply(hdr.unique, -errno::ENODATA, &[]),
                        }
                    }
                    Some(FuseOpcode::Listxattr) => {
                        let req = FuseGetxattrIn::decode(body).unwrap();
                        let mut names = Vec::new();
                        if let Some(m) = nodes.get(&hdr.nodeid).and_then(|n| n.xattrs()) {
                            for k in m.keys() {
                                names.extend_from_slice(k.as_bytes());
                                names.push(0);
                            }
                        }
                        if req.size == 0 {
                            let mut b = Vec::new();
                            FuseGetxattrOut {
                                size: names.len() as u32,
                                padding: 0,
                            }
                            .encode_into(&mut b);
                            make_reply(hdr.unique, 0, &b)
                        } else if (req.size as usize) < names.len() {
                            make_reply(hdr.unique, -errno::ERANGE, &[])
                        } else {
                            make_reply(hdr.unique, 0, &names)
                        }
                    }
                    Some(FuseOpcode::Destroy) => {
                        let _ = t_daemon.dev_write(&make_reply(hdr.unique, 0, &[]));
                        break;
                    }
                    _ => make_reply(hdr.unique, -errno::ENOSYS, &[]),
                };
                if t_daemon.dev_write(&reply).is_err() {
                    break;
                }
            }
        });
        vfs.init().unwrap();
        (vfs, handle)
    }

    #[test]
    fn lookup_path_opts_symlinks_dotdot_trailing_slash_and_eloop() {
        let mut nodes = BTreeMap::new();
        nodes.insert(
            FUSE_ROOT_ID,
            MockNode::Dir {
                attr: dir_attr(FUSE_ROOT_ID),
                children: BTreeMap::from([
                    ("dir".into(), 2),
                    ("link_dir".into(), 3),
                    ("loop_a".into(), 4),
                    ("loop_b".into(), 5),
                ]),
            },
        );
        nodes.insert(
            2,
            MockNode::Dir {
                attr: dir_attr(2),
                children: BTreeMap::from([
                    ("file.txt".into(), 10),
                    ("rel_link".into(), 11),
                    ("abs_link".into(), 12),
                ]),
            },
        );
        nodes.insert(
            3,
            MockNode::Symlink {
                attr: link_attr(3),
                target: "dir".into(),
                xattrs: BTreeMap::new(),
            },
        );
        nodes.insert(
            4,
            MockNode::Symlink {
                attr: link_attr(4),
                target: "/loop_b".into(),
                xattrs: BTreeMap::new(),
            },
        );
        nodes.insert(
            5,
            MockNode::Symlink {
                attr: link_attr(5),
                target: "/loop_a".into(),
                xattrs: BTreeMap::new(),
            },
        );
        nodes.insert(
            10,
            MockNode::File {
                attr: file_attr(10, 42),
                xattrs: BTreeMap::from([
                    ("security.selinux".into(), b"u:object_r:system_file:s0\0".to_vec()),
                    ("user.tag".into(), b"v1".to_vec()),
                ]),
            },
        );
        nodes.insert(
            11,
            MockNode::Symlink {
                attr: link_attr(11),
                target: "../dir/file.txt".into(),
                xattrs: BTreeMap::new(),
            },
        );
        nodes.insert(
            12,
            MockNode::Symlink {
                attr: link_attr(12),
                target: "/dir/file.txt".into(),
                xattrs: BTreeMap::new(),
            },
        );

        let (vfs, handle) = spawn_mock_vfs(nodes);

        // Intermediate symlink + .. resolution.
        let e = vfs.lookup_path_opts("/link_dir/rel_link", true).unwrap();
        assert_eq!(e.nodeid, 10);
        assert_eq!(e.attr.size, 42);

        // Non-following lookup stops at the final symlink itself.
        let l = vfs.lookup_path_opts("/link_dir/rel_link", false).unwrap();
        assert_eq!(l.nodeid, 11);
        assert_eq!(l.attr.mode & S_IFMT, S_IFLNK);

        // Absolute symlink inside single FuseVfs.
        let a = vfs.lookup_path_opts("/dir/abs_link", true).unwrap();
        assert_eq!(a.nodeid, 10);

        // Trailing slash on symlink-to-dir follows even when follow_final == false.
        let ld = vfs.lookup_path_opts("/link_dir/", false).unwrap();
        assert_eq!(ld.nodeid, 2);

        // Trailing slash on regular file (or symlink to regular file) returns ENOTDIR.
        assert_eq!(
            vfs.lookup_path_opts("/dir/file.txt/", true).unwrap_err(),
            FuseError::Errno(errno::ENOTDIR)
        );
        assert_eq!(
            vfs.lookup_path_opts("/dir/abs_link/", false).unwrap_err(),
            FuseError::Errno(errno::ENOTDIR)
        );

        // Symlink loop hits MAXSYMLINKS (40) -> ELOOP.
        assert_eq!(
            vfs.lookup_path_opts("/loop_a", true).unwrap_err(),
            FuseError::Errno(errno::ELOOP)
        );

        // getxattr & listxattr: size == 0 queries required length, size > 0 returns bytes or ERANGE.
        let (sz, empty) = vfs.getxattr(10, "user.tag", 0).unwrap();
        assert_eq!(sz, 2);
        assert!(empty.is_empty());
        let (sz2, val) = vfs.getxattr(10, "user.tag", 16).unwrap();
        assert_eq!(sz2, 2);
        assert_eq!(val, b"v1");
        assert_eq!(
            vfs.getxattr(10, "user.tag", 1).unwrap_err(),
            FuseError::Errno(errno::ERANGE)
        );
        assert_eq!(
            vfs.getxattr(10, "user.missing", 16).unwrap_err(),
            FuseError::Errno(errno::ENODATA)
        );

        let (lsz, lempty) = vfs.listxattr(10, 0).unwrap();
        assert!(lsz > 0);
        assert!(lempty.is_empty());
        let (lsz2, lbytes) = vfs.listxattr(10, lsz).unwrap();
        assert_eq!(lsz2, lsz);
        assert_eq!(lbytes, b"security.selinux\0user.tag\0");
        assert_eq!(
            vfs.listxattr(10, 4).unwrap_err(),
            FuseError::Errno(errno::ERANGE)
        );

        vfs.destroy().unwrap();
        handle.join().unwrap();
    }

    #[test]
    fn broker_lookup_resolves_submount_and_cross_mount_absolute_symlinks() {
        // /system mount: /system/bin/sh -> /system/bin/toybox, /system/bin/cross -> /vendor/bin/bar,
        // /system/bin/xloop -> /vendor/bin/yloop.
        let mut sys_nodes = BTreeMap::new();
        sys_nodes.insert(
            FUSE_ROOT_ID,
            MockNode::Dir {
                attr: dir_attr(FUSE_ROOT_ID),
                children: BTreeMap::from([("bin".into(), 2)]),
            },
        );
        sys_nodes.insert(
            2,
            MockNode::Dir {
                attr: dir_attr(2),
                children: BTreeMap::from([
                    ("toybox".into(), 10),
                    ("sh".into(), 11),
                    ("cross".into(), 12),
                    ("xloop".into(), 13),
                ]),
            },
        );
        sys_nodes.insert(
            10,
            MockNode::File {
                attr: file_attr(10, 1234),
                xattrs: BTreeMap::new(),
            },
        );
        sys_nodes.insert(
            11,
            MockNode::Symlink {
                attr: link_attr(11),
                target: "/system/bin/toybox".into(),
                xattrs: BTreeMap::new(),
            },
        );
        sys_nodes.insert(
            12,
            MockNode::Symlink {
                attr: link_attr(12),
                target: "/vendor/bin/bar".into(),
                xattrs: BTreeMap::new(),
            },
        );
        sys_nodes.insert(
            13,
            MockNode::Symlink {
                attr: link_attr(13),
                target: "/vendor/bin/yloop".into(),
                xattrs: BTreeMap::new(),
            },
        );

        // /vendor mount: /vendor/bin/bar (file), /vendor/bin/yloop -> /system/bin/xloop.
        let mut vend_nodes = BTreeMap::new();
        vend_nodes.insert(
            FUSE_ROOT_ID,
            MockNode::Dir {
                attr: dir_attr(FUSE_ROOT_ID),
                children: BTreeMap::from([("bin".into(), 2)]),
            },
        );
        vend_nodes.insert(
            2,
            MockNode::Dir {
                attr: dir_attr(2),
                children: BTreeMap::from([("bar".into(), 20), ("yloop".into(), 21)]),
            },
        );
        vend_nodes.insert(
            20,
            MockNode::File {
                attr: file_attr(20, 5678),
                xattrs: BTreeMap::new(),
            },
        );
        vend_nodes.insert(
            21,
            MockNode::Symlink {
                attr: link_attr(21),
                target: "/system/bin/xloop".into(),
                xattrs: BTreeMap::new(),
            },
        );

        let (sys_vfs, sys_h) = spawn_mock_vfs(sys_nodes);
        let (vend_vfs, vend_h) = spawn_mock_vfs(vend_nodes);

        let broker = FuseBroker::new();
        broker.mount("/system", Arc::clone(&sys_vfs)).unwrap();
        broker.mount("/vendor", Arc::clone(&vend_vfs)).unwrap();

        // Absolute symlink targeting the same non-root submount (/system/bin/toybox).
        let (vfs1, e1) = broker.lookup_path_opts("/system/bin/sh", true).unwrap();
        assert!(Arc::ptr_eq(&vfs1, &sys_vfs));
        assert_eq!(e1.nodeid, 10);
        assert_eq!(e1.attr.size, 1234);

        // Absolute symlink crossing from /system into /vendor.
        let (vfs2, e2) = broker.lookup_path_opts("/system/bin/cross", true).unwrap();
        assert!(Arc::ptr_eq(&vfs2, &vend_vfs));
        assert_eq!(e2.nodeid, 20);
        assert_eq!(e2.attr.size, 5678);

        // Cross-mount symlink loop terminates cleanly with ELOOP at MAXSYMLINKS.
        assert_eq!(
            broker.lookup_path_opts("/system/bin/xloop", true).unwrap_err(),
            FuseError::Errno(errno::ELOOP)
        );

        sys_vfs.destroy().unwrap();
        vend_vfs.destroy().unwrap();
        sys_h.join().unwrap();
        vend_h.join().unwrap();
    }

    #[test]
    fn normalize_mount_path_resolves_dotdot_and_blocks_shadow_mounts() {
        assert_eq!(normalize_mount_path("/mnt/app/../../etc/passwd"), "/etc/passwd");
        assert_eq!(normalize_mount_path("/mnt/app/../app"), "/mnt/app");
        assert_eq!(normalize_mount_path("/../../../etc/passwd"), "/etc/passwd");
        assert_eq!(normalize_mount_path("/mnt/app/.."), "/mnt");
        assert_eq!(normalize_mount_path("/mnt/app/../.."), "/");
        assert_eq!(normalize_mount_path("/mnt/./app/../app/./sub/.."), "/mnt/app");

        let mut app_nodes = BTreeMap::new();
        app_nodes.insert(
            FUSE_ROOT_ID,
            MockNode::Dir {
                attr: dir_attr(FUSE_ROOT_ID),
                children: BTreeMap::from([("hello".into(), 2)]),
            },
        );
        app_nodes.insert(
            2,
            MockNode::File {
                attr: file_attr(2, 5),
                xattrs: BTreeMap::new(),
            },
        );

        let mut root_nodes = BTreeMap::new();
        root_nodes.insert(
            FUSE_ROOT_ID,
            MockNode::Dir {
                attr: dir_attr(FUSE_ROOT_ID),
                children: BTreeMap::from([("etc".into(), 10)]),
            },
        );
        root_nodes.insert(
            10,
            MockNode::Dir {
                attr: dir_attr(10),
                children: BTreeMap::from([("passwd".into(), 11)]),
            },
        );
        root_nodes.insert(
            11,
            MockNode::File {
                attr: file_attr(11, 42),
                xattrs: BTreeMap::new(),
            },
        );

        let (app_vfs, app_h) = spawn_mock_vfs(app_nodes);
        let (shadow_vfs, shadow_h) = spawn_mock_vfs(BTreeMap::from([(
            FUSE_ROOT_ID,
            MockNode::Dir {
                attr: dir_attr(FUSE_ROOT_ID),
                children: BTreeMap::new(),
            },
        )]));
        let (root_vfs, root_h) = spawn_mock_vfs(root_nodes);

        let table = FuseMountTable::new();
        table.mount("/mnt/app", Arc::clone(&app_vfs)).unwrap();

        // /mnt/app/../../etc/passwd must resolve to /etc/passwd and NOT match /mnt/app.
        assert!(table.resolve("/mnt/app/../../etc/passwd").is_none());

        // /mnt/app/../app normalizes to /mnt/app and must fail with EBUSY (no duplicate shadow mount).
        assert_eq!(
            table.mount("/mnt/app/../app", Arc::clone(&shadow_vfs)).unwrap_err(),
            FuseError::Errno(errno::EBUSY)
        );
        assert_eq!(table.mountpoints(), vec!["/mnt/app".to_owned()]);

        // With / mounted, /mnt/app/../../etc/passwd routes to / with relative path /etc/passwd.
        table.mount("/", Arc::clone(&root_vfs)).unwrap();
        let (matched_vfs, rel) = table.resolve("/mnt/app/../../etc/passwd").unwrap();
        assert!(Arc::ptr_eq(&matched_vfs, &root_vfs));
        assert_eq!(rel, "/etc/passwd");

        // /mnt/app/../app/hello still routes to /mnt/app with /hello.
        let (matched_app, rel_app) = table.resolve("/mnt/app/../app/hello").unwrap();
        assert!(Arc::ptr_eq(&matched_app, &app_vfs));
        assert_eq!(rel_app, "/hello");

        // Unmounting via non-canonical path removes /mnt/app cleanly.
        let unmounted = table.unmount("/mnt/app/../app").unwrap();
        assert!(Arc::ptr_eq(&unmounted, &app_vfs));
        assert_eq!(table.mountpoints(), vec!["/".to_owned()]);

        app_vfs.destroy().unwrap();
        shadow_vfs.destroy().unwrap();
        root_vfs.destroy().unwrap();
        app_h.join().unwrap();
        shadow_h.join().unwrap();
        root_h.join().unwrap();
    }

    #[test]
    fn aborted_remote_and_local_vfs_never_serve_cached_dentries_or_attrs() {
        let mut nodes = BTreeMap::new();
        nodes.insert(
            FUSE_ROOT_ID,
            MockNode::Dir {
                attr: dir_attr(FUSE_ROOT_ID),
                children: BTreeMap::from([("cached.txt".into(), 2)]),
            },
        );
        nodes.insert(
            2,
            MockNode::File {
                attr: file_attr(2, 12),
                xattrs: BTreeMap::new(),
            },
        );

        let (local_vfs, h) = spawn_mock_vfs(nodes);

        // Populate positive dentry, negative dentry, and attr caches.
        let entry = local_vfs.lookup(FUSE_ROOT_ID, "cached.txt").unwrap();
        assert_eq!(entry.nodeid, 2);
        assert_eq!(
            local_vfs.lookup(FUSE_ROOT_ID, "no_such_file").unwrap_err(),
            FuseError::Errno(errno::ENOENT)
        );
        let attr = local_vfs.getattr(2, None).unwrap();
        assert_eq!(attr.size, 12);

        // Sanity: cache hit works before abort.
        assert_eq!(local_vfs.lookup(FUSE_ROOT_ID, "cached.txt").unwrap().nodeid, 2);

        // After abort, lookup (positive & negative) and getattr MUST fail immediately with Aborted.
        local_vfs.transport().abort();
        assert!(local_vfs.is_aborted());
        assert_eq!(
            local_vfs.lookup(FUSE_ROOT_ID, "cached.txt").unwrap_err(),
            FuseError::Aborted
        );
        assert_eq!(
            local_vfs.lookup(FUSE_ROOT_ID, "no_such_file").unwrap_err(),
            FuseError::Aborted
        );
        assert_eq!(
            local_vfs.getattr(2, None).unwrap_err(),
            FuseError::Aborted
        );
        assert_eq!(
            local_vfs.lookup(FUSE_ROOT_ID, "cached.txt").unwrap_err().to_wire_error(),
            -errno::ENOTCONN
        );
        h.join().unwrap();

        // Now verify RemoteFuseClient abort also immediately invalidates cached dentries/attrs.
        use crate::UnixAncillaryTransport;

        struct NoopTransport;
        impl UnixAncillaryTransport for NoopTransport {
            fn send_frame(&self, _payload: &[u8], _file: Option<&File>) -> FuseResult<()> {
                Err(FuseError::Aborted)
            }
            fn recv_frame(&self) -> FuseResult<(Vec<u8>, Option<File>)> {
                Err(FuseError::Aborted)
            }
            fn shutdown(&self) {}
        }

        let remote_client = Arc::new(RemoteFuseClient::new(Arc::new(NoopTransport)));
        let remote_vfs = FuseVfs::from_remote_client(
            Arc::clone(&remote_client),
            FuseVfsConfig::default(),
        );
        // Seed a session and cache entries directly to simulate an active remote mount.
        *remote_vfs.session.write().unwrap() = Some(NegotiatedSession {
            major: FUSE_KERNEL_VERSION,
            minor: 48,
            capabilities: FuseCapabilities::from_wire(0, 0),
            max_readahead: 128 * 1024,
            max_write: 128 * 1024,
            max_pages: 32,
            time_gran: 1,
            max_stack_depth: 2,
            request_timeout: 0,
            no_open_support: false,
            no_opendir_support: false,
            writeback_cache: false,
            cache_symlinks: true,
            do_readdirplus: false,
            readdirplus_auto: false,
            passthrough: false,
            passthrough_v2: false,
            over_io_uring: false,
            uring_bufpool: false,
            uring_zero_copy: false,
            has_syncfs: false,
            per_inode_no_open: false,
            open_atomic: false,
        });
        remote_vfs.cache().insert_entry(
            FUSE_ROOT_ID,
            "remote_cached.txt",
            &FuseEntryOut {
                nodeid: 99,
                generation: 1,
                entry_valid: 60,
                attr_valid: 60,
                entry_valid_nsec: 0,
                attr_valid_nsec: 0,
                attr: file_attr(99, 77),
            },
        );
        assert_eq!(
            remote_vfs
                .lookup(FUSE_ROOT_ID, "remote_cached.txt")
                .unwrap()
                .nodeid,
            99
        );

        remote_client.abort();
        assert!(remote_vfs.is_aborted());
        assert_eq!(
            remote_vfs
                .lookup(FUSE_ROOT_ID, "remote_cached.txt")
                .unwrap_err(),
            FuseError::Aborted
        );
        assert_eq!(
            remote_vfs.getattr(99, None).unwrap_err(),
            FuseError::Aborted
        );
    }
}
