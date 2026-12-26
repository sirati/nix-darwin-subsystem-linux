//! Safe canonical jailed/transparent VFS (`JailedFs`), virtual FD table,
//! Rust-synthesized `/proc`/`/sys`/`/dev` overlay, and stacked virtual Landlock enforcement.

use std::any::Any;
use std::collections::BTreeMap;
use std::fs::{DirBuilder, File, FileTimes, Metadata, OpenOptions, Permissions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{
    DirBuilderExt, FileExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt,
};
use std::os::unix::io::AsRawFd;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant, SystemTime};

use hypercage_abi::errno::{
    self, EACCES, EAGAIN, EBADF, EEXIST, EFBIG, EINVAL, EISDIR, ELOOP, EMFILE, ENOENT, ENOSPC,
    ENOSYS, ENOTDIR, ENOTTY, EOPNOTSUPP, EPERM, EROFS, ESPIPE, EXDEV,
};
use hypercage_abi::ratchet::FsPathRule;
use hypercage_abi::structs::{LinuxFlock, LinuxItimerspec, LinuxStat, LinuxStatfs};
use hypercage_abi::HostFileLockBackend;
use hypercage_abi::syscall::{
    AT_FDCWD, AT_REMOVEDIR, AT_SYMLINK_NOFOLLOW, CLOSE_RANGE_CLOEXEC, CLOSE_RANGE_UNSHARE,
    EFD_CLOEXEC, EFD_NONBLOCK, EFD_SEMAPHORE, EPOLL_CLOEXEC, EPOLL_CTL_ADD, EPOLL_CTL_DEL,
    EPOLL_CTL_MOD, FALLOC_FL_KEEP_SIZE, FALLOC_FL_PUNCH_HOLE, FALLOC_FL_ZERO_RANGE, FD_CLOEXEC,
    F_ADD_SEALS, F_CREATED_QUERY, F_DUPFD, F_DUPFD_CLOEXEC, F_GETFD, F_GETFL, F_GETLEASE, F_GETLK,
    F_GET_SEALS, F_OFD_GETLK, F_OFD_SETLK, F_OFD_SETLKW, F_RDLCK, F_SEAL_FUTURE_WRITE, F_SEAL_GROW,
    F_SEAL_SEAL, F_SEAL_SHRINK, F_SEAL_WRITE, F_SETFD, F_SETFL, F_SETLEASE, F_SETLK, F_SETLKW,
    F_UNLCK, F_WRLCK, IN_ATTRIB, IN_CLOEXEC, IN_CLOSE_NOWRITE, IN_CLOSE_WRITE, IN_CREATE,
    IN_DELETE, IN_DELETE_SELF, IN_DONT_FOLLOW, IN_ISDIR, IN_MODIFY, IN_MOVED_FROM, IN_MOVED_TO,
    IN_MOVE_SELF, IN_NONBLOCK, IN_ONLYDIR, IN_OPEN, LANDLOCK_ACCESS_FS_ALL_READ,
    LANDLOCK_ACCESS_FS_ALL_WRITE, LANDLOCK_ACCESS_FS_EXECUTE, LANDLOCK_ACCESS_FS_MAKE_DIR,
    LANDLOCK_ACCESS_FS_MAKE_FIFO, LANDLOCK_ACCESS_FS_MAKE_REG, LANDLOCK_ACCESS_FS_MAKE_SYM,
    LANDLOCK_ACCESS_FS_READ_DIR, LANDLOCK_ACCESS_FS_READ_FILE, LANDLOCK_ACCESS_FS_REMOVE_DIR,
    LANDLOCK_ACCESS_FS_REMOVE_FILE, LANDLOCK_ACCESS_FS_TRUNCATE, LANDLOCK_ACCESS_FS_WRITE_FILE,
    LOCK_EX, LOCK_NB, LOCK_SH, LOCK_UN, MFD_ALLOW_SEALING, MFD_CLOEXEC, MFD_EXEC, MFD_NOEXEC_SEAL,
    O_ACCMODE, O_APPEND, O_CLOEXEC, O_CREAT, O_DIRECTORY, O_EXCL, O_NOFOLLOW, O_NONBLOCK, O_PATH,
    O_RDONLY, O_RDWR, O_TRUNC, O_WRONLY, PIDFD_NONBLOCK, POLLIN, POLLOUT, RENAME_EXCHANGE,
    RENAME_NOREPLACE, RENAME_WHITEOUT, RESOLVE_BENEATH, RESOLVE_CACHED, RESOLVE_IN_ROOT,
    RESOLVE_NO_MAGICLINKS, RESOLVE_NO_SYMLINKS, RESOLVE_NO_XDEV, R_OK, S_IFBLK, S_IFCHR, S_IFIFO,
    S_IFMT, S_IFREG, SEEK_CUR, SEEK_END, SEEK_SET, SFD_CLOEXEC, SFD_NONBLOCK, TFD_CLOEXEC,
    TFD_NONBLOCK, W_OK, X_OK,
};
use hypercage_fuse::abi::{FuseSetattrIn, FATTR_SIZE, FUSE_ROOT_ID};
use hypercage_fuse::{
    BackingFile, FuseBroker, FuseError, FuseTransport, FuseVfs, MemoryBackingFile, OpenDirHandle,
    OpenFileHandle, PassthroughTable, StdBackingFile,
};
use hypercage_net::VirtSockId;
use hypercage_uring::{IoUringEngine, IoUringParams, UringBackend};

use crate::caps::CapabilityPolicy;

type CloseCleanup = (Option<Arc<IoUringEngine>>, Vec<Arc<EpollInstance>>);

use crate::fuse_dev::{
    fuse_attr_to_linux_stat, parse_fuse_mount_fd, split_fuse_parent, FuseCharDevice,
};
use crate::ipc::{
    create_pipe_pair, create_unix_socketpair, EpollInstance, EventFd, InotifyInstance, PidFd,
    PipeReader, PipeWriter, SignalFd, TimerFd, UnixSocketEnd,
};
use crate::net::VirtNetContext;
use crate::sync::{EventBus, SignalState};
use crate::virtfs::{
    lookup_virtual_path, stat_for_virtual_target, ProcSnapshot, VirtualCharDevice,
    VirtualDeviceFactory, VirtualFsState, VirtualTarget,
};

const FUSE_INIT_WAIT_TIMEOUT: Duration = Duration::from_secs(5);

const MAX_FDS: i32 = 1024;

/// Additional read-only bind mount visible inside the sandbox.
#[derive(Debug, Clone)]
pub struct MountSpec {
    pub host_path: PathBuf,
    pub guest_path: PathBuf,
}

/// Controls whether guest stdout/stderr go to host stdio or captured buffers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StdioMode {
    InheritHost,
    Capture,
}

    /// Virtual Landlock ruleset being constructed by guest `landlock_create_ruleset` / `add_rule`.
#[derive(Debug, Clone)]
pub struct PendingLandlockRuleset {
    pub handled_access_fs: u64,
    pub handled_access_net: u64,
    pub rules: Vec<(PathBuf, PathBuf, u64)>, // (virtual_path, host_path, allowed_access)
}

/// Enforced virtual Landlock domain stacked monotonically inside `JailedFs`.
#[derive(Debug, Clone)]
pub struct EnforcedLandlockDomain {
    pub handled_access_fs: u64,
    pub rules: Vec<(PathBuf, u64)>, // (virtual_path, allowed_access)
}

impl EnforcedLandlockDomain {
    fn permits(&self, virtual_path: &Path, required_access: u64) -> bool {
        let checked = required_access & self.handled_access_fs;
        if checked == 0 {
            return true;
        }
        let mut granted = 0u64;
        for (rule_path, allowed) in &self.rules {
            if virtual_path == rule_path || virtual_path.starts_with(rule_path) {
                granted |= *allowed;
            }
        }
        (checked & !granted) == 0
    }
}

pub enum FdEntry {
    Stdin,
    Stdout,
    Stderr,
    RegularFile {
        file: Arc<File>,
        virtual_path: PathBuf,
        host_path: PathBuf,
        writable: bool,
    },
    Directory {
        virtual_path: PathBuf,
        host_path: PathBuf,
        entries: Option<Vec<(u64, u8, String)>>,
        cursor: usize,
    },
    PathOnly {
        virtual_path: PathBuf,
        host_path: PathBuf,
        nofollow: bool,
    },
    LandlockRuleset(PendingLandlockRuleset),
    VirtualReadOnly {
        virtual_path: PathBuf,
        content: Vec<u8>,
        cursor: usize,
    },
    VirtualOomScoreAdj {
        virtual_path: PathBuf,
        cursor: usize,
        writable: bool,
    },
    VirtualDirectory {
        virtual_path: PathBuf,
        entries: Vec<(u64, u8, String)>,
        cursor: usize,
    },
    VirtualDevNull,
    VirtualDevZero,
    VirtualDevUrandom,
    VirtualDevFull,
    VirtualCharDev {
        virtual_path: PathBuf,
        dev: Box<dyn VirtualCharDevice>,
    },
    FuseFile {
        vfs: Arc<FuseVfs>,
        handle: Arc<Mutex<Option<OpenFileHandle>>>,
        virtual_path: PathBuf,
        offset: u64,
        writable: bool,
        append: bool,
    },
    FuseDirectory {
        vfs: Arc<FuseVfs>,
        handle: Arc<Mutex<Option<OpenDirHandle>>>,
        virtual_path: PathBuf,
        entries: Option<Vec<(u64, u8, String)>>,
        cursor: usize,
    },
    IoUring(Arc<IoUringEngine>),
    VirtSocket {
        sock_id: Arc<VirtSockId>,
        nonblocking: bool,
    },
    PipeRead(PipeReader),
    PipeWrite(PipeWriter),
    EventFd(Arc<EventFd>),
    TimerFd(Arc<TimerFd>),
    SignalFd(Arc<SignalFd>),
    UnixSocket(UnixSocketEnd),
    Inotify(Arc<InotifyInstance>),
    Epoll(Arc<EpollInstance>),
    MemFd {
        name: String,
        file: Option<Arc<File>>,
        data: Arc<Mutex<Vec<u8>>>,
        offset: u64,
        seals: Arc<Mutex<u32>>,
    },
    PidFd(Arc<PidFd>),
}

struct FdSlot {
    entry: FdEntry,
    cloexec: bool,
    status_flags: i32,
    created: bool,
}

impl FdSlot {
    fn new(entry: FdEntry, cloexec: bool, status_flags: i32) -> Self {
        Self {
            entry,
            cloexec,
            status_flags,
            created: false,
        }
    }

    fn try_dup(&self, cloexec: bool) -> Result<Self, i32> {
        let entry = match &self.entry {
            FdEntry::Stdin => FdEntry::Stdin,
            FdEntry::Stdout => FdEntry::Stdout,
            FdEntry::Stderr => FdEntry::Stderr,
            FdEntry::RegularFile {
                file,
                virtual_path,
                host_path,
                writable,
            } => FdEntry::RegularFile {
                file: Arc::new(file.try_clone().map_err(|e| errno::from_io_error(&e))?),
                virtual_path: virtual_path.clone(),
                host_path: host_path.clone(),
                writable: *writable,
            },
            FdEntry::Directory {
                virtual_path,
                host_path,
                entries,
                cursor,
            } => FdEntry::Directory {
                virtual_path: virtual_path.clone(),
                host_path: host_path.clone(),
                entries: entries.clone(),
                cursor: *cursor,
            },
            FdEntry::PathOnly {
                virtual_path,
                host_path,
                nofollow,
            } => FdEntry::PathOnly {
                virtual_path: virtual_path.clone(),
                host_path: host_path.clone(),
                nofollow: *nofollow,
            },
            FdEntry::LandlockRuleset(rs) => FdEntry::LandlockRuleset(rs.clone()),
            FdEntry::VirtualReadOnly {
                virtual_path,
                content,
                cursor,
            } => FdEntry::VirtualReadOnly {
                virtual_path: virtual_path.clone(),
                content: content.clone(),
                cursor: *cursor,
            },
            FdEntry::VirtualOomScoreAdj {
                virtual_path,
                cursor,
                writable,
            } => FdEntry::VirtualOomScoreAdj {
                virtual_path: virtual_path.clone(),
                cursor: *cursor,
                writable: *writable,
            },
            FdEntry::VirtualDirectory {
                virtual_path,
                entries,
                cursor,
            } => FdEntry::VirtualDirectory {
                virtual_path: virtual_path.clone(),
                entries: entries.clone(),
                cursor: *cursor,
            },
            FdEntry::VirtualDevNull => FdEntry::VirtualDevNull,
            FdEntry::VirtualDevZero => FdEntry::VirtualDevZero,
            FdEntry::VirtualDevUrandom => FdEntry::VirtualDevUrandom,
            FdEntry::VirtualDevFull => FdEntry::VirtualDevFull,
            FdEntry::VirtualCharDev { virtual_path, dev } => {
                let cloned = dev.try_clone_device().ok_or(EINVAL)?;
                FdEntry::VirtualCharDev {
                    virtual_path: virtual_path.clone(),
                    dev: cloned,
                }
            }
            FdEntry::FuseFile {
                vfs,
                handle,
                virtual_path,
                offset,
                writable,
                append,
            } => FdEntry::FuseFile {
                vfs: Arc::clone(vfs),
                handle: Arc::clone(handle),
                virtual_path: virtual_path.clone(),
                offset: *offset,
                writable: *writable,
                append: *append,
            },
            FdEntry::FuseDirectory {
                vfs,
                handle,
                virtual_path,
                entries,
                cursor,
            } => FdEntry::FuseDirectory {
                vfs: Arc::clone(vfs),
                handle: Arc::clone(handle),
                virtual_path: virtual_path.clone(),
                entries: entries.clone(),
                cursor: *cursor,
            },
            FdEntry::IoUring(ring) => FdEntry::IoUring(Arc::clone(ring)),
            FdEntry::VirtSocket {
                sock_id,
                nonblocking,
            } => FdEntry::VirtSocket {
                sock_id: Arc::clone(sock_id),
                nonblocking: *nonblocking,
            },
            FdEntry::PipeRead(r) => FdEntry::PipeRead(r.try_clone()),
            FdEntry::PipeWrite(w) => FdEntry::PipeWrite(w.try_clone()),
            FdEntry::EventFd(e) => FdEntry::EventFd(Arc::clone(e)),
            FdEntry::TimerFd(t) => FdEntry::TimerFd(Arc::clone(t)),
            FdEntry::SignalFd(s) => FdEntry::SignalFd(Arc::clone(s)),
            FdEntry::UnixSocket(u) => FdEntry::UnixSocket(u.try_clone()),
            FdEntry::Inotify(i) => FdEntry::Inotify(Arc::clone(i)),
            FdEntry::Epoll(ep) => FdEntry::Epoll(Arc::clone(ep)),
            FdEntry::MemFd {
                name,
                file,
                data,
                offset,
                seals,
            } => FdEntry::MemFd {
                name: name.clone(),
                file: file.as_ref().map(Arc::clone),
                data: Arc::clone(data),
                offset: *offset,
                seals: Arc::clone(seals),
            },
            FdEntry::PidFd(p) => FdEntry::PidFd(Arc::clone(p)),
        };
        Ok(Self {
            entry,
            cloexec,
            status_flags: self.status_flags,
            created: self.created,
        })
    }
}

/// Extracted FD handle allowing `KernelUringBackend` to drop the `JailedFsCore`
/// mutex BEFORE executing blocking file, FUSE, or virtual-socket I/O.
pub(crate) enum UringFdHandle {
    RegularFile {
        file: Arc<File>,
        writable: bool,
    },
    FuseFile {
        vfs: Arc<FuseVfs>,
        handle: Arc<Mutex<Option<OpenFileHandle>>>,
        cur_offset: u64,
        writable: bool,
        append: bool,
    },
    VirtSocket {
        net: VirtNetContext,
        sock_id: VirtSockId,
        nonblocking: bool,
    },
    Other,
}

/// Inner state of `JailedFs`, protected by `Arc<Mutex<JailedFsCore>>` so
/// `hypercage-uring` `SQPOLL` and worker threads can safely share the FD table.
#[derive(Debug, Clone)]
struct PosixByteLock {
    owner_id: u64,
    pid: i32,
    lock_type: i16,
    start: u64,
    end: u64, // inclusive-exclusive, u64::MAX means to EOF
}

#[derive(Debug, Clone)]
struct FlockEntry {
    fd: i32,
    exclusive: bool,
}

pub(crate) struct JailedFsCore {
    root_dir: PathBuf,
    root_writable: bool,
    ro_binds: Vec<MountSpec>,
    cwd: PathBuf,
    fds: BTreeMap<i32, FdSlot>,
    next_fd: i32,
    nofile_limit: i32,
    landlock_domains: Vec<EnforcedLandlockDomain>,
    capability_policy: CapabilityPolicy,
    stdio_mode: StdioMode,
    pub virt: VirtualFsState,
    fuse_broker: Option<Arc<FuseBroker>>,
    virt_net: Option<VirtNetContext>,
    rng_state: u64,
    pub captured_stdout: Vec<u8>,
    pub captured_stderr: Vec<u8>,
    capture_stdout_file: Option<File>,
    capture_stderr_file: Option<File>,
    event_bus: Arc<EventBus>,
    inotify_instances: Vec<Weak<InotifyInstance>>,
    inotify_cookie: u32,
    posix_locks: BTreeMap<PathBuf, Vec<PosixByteLock>>,
    flock_locks: BTreeMap<PathBuf, Vec<FlockEntry>>,
    host_lock_backend: Option<Arc<dyn HostFileLockBackend>>,
}

fn open_anonymous_capture_file_in(dir: &Path, tag: &str) -> Option<File> {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let path = dir.join(format!(
        "hypercage_cap_{}_{}_{}",
        std::process::id(),
        tag,
        n
    ));
    let file = OpenOptions::new()
        .read(true)
        .append(true)
        .create_new(true)
        .open(&path)
        .ok()?;
    if std::fs::remove_file(&path).is_err() {
        return None;
    }
    Some(file)
}

fn open_anonymous_capture_file(tag: &str, fallback_dir: &Path) -> Option<File> {
    open_anonymous_capture_file_in(&std::env::temp_dir(), tag)
        .or_else(|| open_anonymous_capture_file_in(fallback_dir, tag))
}

fn open_anonymous_rw_file_in(dir: &Path, tag: &str) -> Option<File> {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let path = dir.join(format!(
        "hypercage_shm_{}_{}_{}",
        std::process::id(),
        tag,
        n
    ));
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&path)
        .ok()?;
    let _ = std::fs::remove_file(&path);
    Some(file)
}

fn open_anonymous_rw_file(tag: &str, fallback_dir: &Path) -> Option<File> {
    open_anonymous_rw_file_in(&std::env::temp_dir(), tag)
        .or_else(|| open_anonymous_rw_file_in(fallback_dir, tag))
}

impl JailedFsCore {
    pub fn new(
        root_dir: &Path,
        root_writable: bool,
        ro_binds: &[MountSpec],
        stdio_mode: StdioMode,
    ) -> io::Result<Self> {
        Self::new_with_cwd(
            root_dir,
            root_writable,
            ro_binds,
            PathBuf::from("/"),
            stdio_mode,
        )
    }

    pub fn new_with_cwd(
        root_dir: &Path,
        root_writable: bool,
        ro_binds: &[MountSpec],
        initial_cwd: PathBuf,
        stdio_mode: StdioMode,
    ) -> io::Result<Self> {
        let canonical_root = std::fs::canonicalize(root_dir)?;
        let mut canonical_binds = Vec::with_capacity(ro_binds.len());
        for b in ro_binds {
            canonical_binds.push(MountSpec {
                host_path: std::fs::canonicalize(&b.host_path)?,
                guest_path: normalize_virtual_path(Path::new("/"), &b.guest_path),
            });
        }

        let mut fds = BTreeMap::new();
        fds.insert(0, FdSlot::new(FdEntry::Stdin, false, O_RDONLY));
        fds.insert(1, FdSlot::new(FdEntry::Stdout, false, O_WRONLY));
        fds.insert(2, FdSlot::new(FdEntry::Stderr, false, O_WRONLY));

        let norm_cwd = normalize_virtual_path(Path::new("/"), &initial_cwd);
        let seed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x517C_C1B7_2722_0A95);

        Ok(Self {
            root_dir: canonical_root,
            root_writable,
            ro_binds: canonical_binds,
            cwd: norm_cwd,
            fds,
            next_fd: 3,
            nofile_limit: 1024,
            landlock_domains: Vec::new(),
            capability_policy: CapabilityPolicy::transparent_default(),
            stdio_mode,
            virt: VirtualFsState::default(),
            fuse_broker: None,
            virt_net: None,
            rng_state: seed ^ 0xD1B5_4A32_D192_ED03,
            captured_stdout: Vec::new(),
            captured_stderr: Vec::new(),
            capture_stdout_file: None,
            capture_stderr_file: None,
            event_bus: EventBus::new(),
            inotify_instances: Vec::new(),
            inotify_cookie: 1,
            posix_locks: BTreeMap::new(),
            flock_locks: BTreeMap::new(),
            host_lock_backend: None,
        })
    }

    /// Upgrade in-memory `StdioMode::Capture` buffers to shared unlinked OS files
    /// lazily right before `fork()` so non-forking one-shot/daemon runs pay zero
    /// filesystem overhead while forked shell pipelines capture all child output.
    pub fn prepare_capture_for_fork(&mut self) {
        if self.stdio_mode != StdioMode::Capture {
            return;
        }
        if self.capture_stdout_file.is_none() {
            if let Some(f) = open_anonymous_capture_file("out", &self.root_dir) {
                if !self.captured_stdout.is_empty() {
                    let _ = (&f).write_all(&self.captured_stdout);
                    self.captured_stdout.clear();
                }
                self.capture_stdout_file = Some(f);
            }
        }
        if self.capture_stderr_file.is_none() {
            if let Some(f) = open_anonymous_capture_file("err", &self.root_dir) {
                if !self.captured_stderr.is_empty() {
                    let _ = (&f).write_all(&self.captured_stderr);
                    self.captured_stderr.clear();
                }
                self.capture_stderr_file = Some(f);
            }
        }
    }

    pub fn set_capability_policy(&mut self, policy: CapabilityPolicy) {
        self.capability_policy = policy;
    }

    pub fn capability_policy(&self) -> &CapabilityPolicy {
        &self.capability_policy
    }

    pub fn event_bus(&self) -> Arc<EventBus> {
        Arc::clone(&self.event_bus)
    }

    /// Replace the in-process `EventBus` after `fork()` so the child never touches
    /// a `Mutex`/`Condvar` that a vanished parent worker thread may have been waiting on.
    /// Also clears in-memory POSIX record locks (not inherited across `fork()`).
    pub fn reset_event_bus_after_fork(&mut self) -> Arc<EventBus> {
        let new_bus = EventBus::new();
        self.event_bus = Arc::clone(&new_bus);
        self.posix_locks.clear();
        for slot in self.fds.values() {
            match &slot.entry {
                FdEntry::PipeRead(r) => r.mark_cross_process(),
                FdEntry::PipeWrite(w) => w.mark_cross_process(),
                FdEntry::TimerFd(t) => t.rebind_bus(Arc::clone(&new_bus)),
                FdEntry::EventFd(e) => e.rebind_bus(Arc::clone(&new_bus)),
                FdEntry::Inotify(i) => i.rebind_bus(Arc::clone(&new_bus)),
                _ => {}
            }
        }
        if let Some(ref net) = self.virt_net {
            net.register_event_bus(&new_bus);
        }
        new_bus
    }

    pub fn rebind_signalfds(&mut self, new_signals: Arc<SignalState>) {
        let bus = Arc::clone(&self.event_bus);
        for slot in self.fds.values() {
            if let FdEntry::SignalFd(s) = &slot.entry {
                s.rebind_after_fork(Arc::clone(&new_signals), Arc::clone(&bus));
            }
        }
    }

    pub fn set_host_lock_backend(&mut self, backend: Arc<dyn HostFileLockBackend>) {
        self.host_lock_backend = Some(backend);
    }

    fn emit_inotify(&mut self, vpath: &Path, mask: u32, cookie: u32) {
        if self.inotify_instances.is_empty() {
            return;
        }
        self.inotify_instances.retain(|w| {
            if let Some(inst) = w.upgrade() {
                inst.emit(vpath, mask, cookie);
                true
            } else {
                false
            }
        });
    }

    fn emit_inotify_self(&mut self, vpath: &Path, mask: u32, remove_watch: bool) {
        if self.inotify_instances.is_empty() {
            return;
        }
        self.inotify_instances.retain(|w| {
            if let Some(inst) = w.upgrade() {
                inst.emit_self(vpath, mask, remove_watch);
                true
            } else {
                false
            }
        });
    }

    pub fn set_fuse_broker(&mut self, broker: Arc<FuseBroker>) {
        self.fuse_broker = Some(broker);
    }

    pub fn fuse_broker(&self) -> Option<&Arc<FuseBroker>> {
        self.fuse_broker.as_ref()
    }

    pub fn set_virt_net(&mut self, net_ctx: VirtNetContext) {
        net_ctx.register_event_bus(&self.event_bus);
        self.virt.virt_net = Some(net_ctx.clone());
        self.virt_net = Some(net_ctx);
    }

    pub fn virt_net(&self) -> Option<&VirtNetContext> {
        self.virt_net.as_ref()
    }

    fn resolve_fuse_mount(&self, vpath: &Path) -> Option<(Arc<FuseVfs>, String)> {
        let broker = self.fuse_broker.as_ref()?;
        let s = vpath.to_str()?;
        broker.resolve_mount(s)
    }

    pub fn register_char_device(
        &mut self,
        guest_path: impl Into<PathBuf>,
        factory: Arc<dyn VirtualDeviceFactory>,
    ) {
        self.virt.register_char_device(guest_path, factory);
    }

    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    pub fn ro_binds(&self) -> &[MountSpec] {
        &self.ro_binds
    }

    pub fn cwd(&self) -> &Path {
        &self.cwd
    }

    pub fn fd_count(&self) -> usize {
        self.fds.len()
    }

    pub fn list_open_fds(&self) -> Vec<(i32, String)> {
        self.fds
            .iter()
            .map(|(&fd, slot)| {
                let desc = match &slot.entry {
                    FdEntry::Stdin => "/dev/stdin".to_string(),
                    FdEntry::Stdout => "/dev/stdout".to_string(),
                    FdEntry::Stderr => "/dev/stderr".to_string(),
                    FdEntry::RegularFile { virtual_path, .. }
                    | FdEntry::Directory { virtual_path, .. }
                    | FdEntry::PathOnly { virtual_path, .. }
                    | FdEntry::VirtualReadOnly { virtual_path, .. }
                    | FdEntry::VirtualOomScoreAdj { virtual_path, .. }
                    | FdEntry::VirtualDirectory { virtual_path, .. }
                    | FdEntry::VirtualCharDev { virtual_path, .. }
                    | FdEntry::FuseFile { virtual_path, .. }
                    | FdEntry::FuseDirectory { virtual_path, .. } => {
                        virtual_path.to_string_lossy().into_owned()
                    }
                    FdEntry::VirtualDevNull => "/dev/null".to_string(),
                    FdEntry::VirtualDevZero => "/dev/zero".to_string(),
                    FdEntry::VirtualDevUrandom => "/dev/urandom".to_string(),
                    FdEntry::VirtualDevFull => "/dev/full".to_string(),
                    FdEntry::PipeRead(_) | FdEntry::PipeWrite(_) => format!("pipe:[{fd}]"),
                    FdEntry::UnixSocket(_) | FdEntry::VirtSocket { .. } => {
                        format!("socket:[{fd}]")
                    }
                    FdEntry::MemFd { name, .. } => format!("/memfd:{name} (deleted)"),
                    FdEntry::PidFd(_) => "anon_inode:[pidfd]".to_string(),
                    FdEntry::Epoll(_) => "anon_inode:[eventpoll]".to_string(),
                    FdEntry::EventFd(_) => "anon_inode:[eventfd]".to_string(),
                    FdEntry::TimerFd(_) => "anon_inode:[timerfd]".to_string(),
                    FdEntry::SignalFd(_) => "anon_inode:[signalfd]".to_string(),
                    FdEntry::Inotify(_) => "anon_inode:inotify".to_string(),
                    FdEntry::IoUring(_) => "anon_inode:[io_uring]".to_string(),
                    FdEntry::LandlockRuleset(_) => "anon_inode:[landlock-ruleset]".to_string(),
                };
                (fd, desc)
            })
            .collect()
    }

    pub fn is_valid_fd(&self, fd: i32) -> bool {
        self.fds.contains_key(&fd)
    }

    pub fn clone_regular_file_for_mmap(&self, fd: i32) -> Option<(Arc<File>, bool)> {
        match &self.fds.get(&fd)?.entry {
            FdEntry::RegularFile { file, writable, .. } => Some((Arc::clone(file), *writable)),
            _ => None,
        }
    }

    pub fn clone_regular_file_with_path_for_mmap(
        &self,
        fd: i32,
    ) -> Option<(Arc<File>, PathBuf, bool)> {
        match &self.fds.get(&fd)?.entry {
            FdEntry::RegularFile {
                file,
                host_path,
                writable,
                ..
            } => Some((Arc::clone(file), host_path.clone(), *writable)),
            FdEntry::MemFd {
                name, file, seals, ..
            } => {
                let s = *seals.lock().unwrap();
                let writable = (s & (F_SEAL_WRITE | F_SEAL_FUTURE_WRITE)) == 0;
                file.as_ref()
                    .map(|f| (Arc::clone(f), PathBuf::from(format!("/memfd:{name}")), writable))
            }
            _ => None,
        }
    }

    pub fn memfd_seals_arc(&self, fd: i32) -> Option<Arc<Mutex<u32>>> {
        match &self.fds.get(&fd)?.entry {
            FdEntry::MemFd { seals, .. } => Some(Arc::clone(seals)),
            _ => None,
        }
    }

    pub fn create_anon_shared_file(&self, size: u64) -> Option<Arc<File>> {
        let f = open_anonymous_rw_file("anon", &self.root_dir)?;
        if size > 0 && f.set_len(size).is_err() {
            return None;
        }
        Some(Arc::new(f))
    }

    pub fn cwd_string(&self) -> String {
        self.cwd.to_string_lossy().into_owned()
    }

    pub fn fd_host_path(&self, fd: i32) -> Option<PathBuf> {
        match &self.fds.get(&fd)?.entry {
            FdEntry::RegularFile { host_path, .. }
            | FdEntry::Directory { host_path, .. }
            | FdEntry::PathOnly { host_path, .. } => Some(host_path.clone()),
            _ => None,
        }
    }

    pub fn landlock_domain_count(&self) -> usize {
        self.landlock_domains.len()
    }

    pub fn flush_stdio(&mut self) {
        if self.stdio_mode == StdioMode::InheritHost {
            let _ = io::stdout().flush();
            let _ = io::stderr().flush();
        }
    }

    pub fn fd_virtual_path(&self, fd: i32) -> Option<String> {
        match &self.fds.get(&fd)?.entry {
            FdEntry::RegularFile { virtual_path, .. }
            | FdEntry::Directory { virtual_path, .. }
            | FdEntry::PathOnly { virtual_path, .. }
            | FdEntry::VirtualReadOnly { virtual_path, .. }
            | FdEntry::VirtualOomScoreAdj { virtual_path, .. }
            | FdEntry::VirtualDirectory { virtual_path, .. }
            | FdEntry::VirtualCharDev { virtual_path, .. }
            | FdEntry::FuseFile { virtual_path, .. }
            | FdEntry::FuseDirectory { virtual_path, .. } => {
                Some(virtual_path.to_string_lossy().into_owned())
            }
            FdEntry::MemFd { name, .. } => Some(format!("/memfd:{name} (deleted)")),
            _ => None,
        }
    }

    pub fn fd_is_writable(&self, fd: i32) -> bool {
        let Some(slot) = self.fds.get(&fd) else {
            return false;
        };
        match &slot.entry {
            FdEntry::RegularFile { writable, .. }
            | FdEntry::FuseFile { writable, .. }
            | FdEntry::VirtualOomScoreAdj { writable, .. } => *writable,
            FdEntry::MemFd { seals, .. } => {
                (slot.status_flags & O_ACCMODE) != O_RDONLY
                    && (*seals.lock().unwrap() & (F_SEAL_WRITE | F_SEAL_FUTURE_WRITE)) == 0
            }
            FdEntry::VirtualDevZero => (slot.status_flags & O_ACCMODE) != O_RDONLY,
            FdEntry::Stdout | FdEntry::Stderr | FdEntry::VirtualDevNull => true,
            _ => false,
        }
    }

    pub fn is_dev_zero_fd(&self, fd: i32) -> bool {
        matches!(
            self.fds.get(&fd).map(|s| &s.entry),
            Some(FdEntry::VirtualDevZero)
        )
    }

    pub fn is_pipe_fd(&self, fd: i32) -> bool {
        matches!(
            self.fds.get(&fd).map(|s| &s.entry),
            Some(FdEntry::PipeRead(_) | FdEntry::PipeWrite(_))
        )
    }

    pub fn pipe_read_ino(&self, fd: i32) -> Option<u64> {
        match self.fds.get(&fd).map(|s| &s.entry) {
            Some(FdEntry::PipeRead(r)) => Some(r.ino()),
            _ => None,
        }
    }

    pub fn pipe_write_ino(&self, fd: i32) -> Option<u64> {
        match self.fds.get(&fd).map(|s| &s.entry) {
            Some(FdEntry::PipeWrite(w)) => Some(w.ino()),
            _ => None,
        }
    }

    pub fn is_append_fd(&self, fd: i32) -> bool {
        self.fds
            .get(&fd)
            .is_some_and(|s| (s.status_flags & O_APPEND) != 0)
    }

    pub fn memfd_create(&mut self, name: &str, flags: u32) -> Result<i32, i32> {
        const MFD_HUGETLB: u32 = 0x0004;
        const MFD_HUGE_MASK: u32 = 0xFC00_0000;
        if (flags & MFD_HUGETLB) != 0 {
            let allowed_huge = MFD_CLOEXEC
                | MFD_ALLOW_SEALING
                | MFD_HUGETLB
                | MFD_NOEXEC_SEAL
                | MFD_EXEC
                | MFD_HUGE_MASK;
            if (flags & !allowed_huge) != 0 {
                return Err(EINVAL);
            }
            return Err(hypercage_abi::errno::ENODEV);
        }
        let allowed = MFD_CLOEXEC | MFD_ALLOW_SEALING | MFD_NOEXEC_SEAL | MFD_EXEC;
        if (flags & !allowed) != 0 {
            return Err(EINVAL);
        }
        if name.len() > 249 {
            return Err(EINVAL);
        }
        let initial_seals = if (flags & MFD_ALLOW_SEALING) != 0 {
            0
        } else {
            F_SEAL_SEAL
        };
        let file = open_anonymous_rw_file("memfd", &self.root_dir).map(Arc::new);
        let fd_flags = O_RDWR | if (flags & MFD_CLOEXEC) != 0 { O_CLOEXEC } else { 0 };
        self.alloc_fd(
            FdEntry::MemFd {
                name: name.to_string(),
                file,
                data: Arc::new(Mutex::new(Vec::new())),
                offset: 0,
                seals: Arc::new(Mutex::new(initial_seals)),
            },
            fd_flags,
        )
    }

    pub fn pidfd_open(
        &mut self,
        pid: i32,
        flags: u32,
        exited: Arc<AtomicBool>,
    ) -> Result<i32, i32> {
        if (flags & !PIDFD_NONBLOCK) != 0 {
            return Err(EINVAL);
        }
        let fd_flags = O_CLOEXEC
            | if (flags & PIDFD_NONBLOCK) != 0 {
                O_NONBLOCK
            } else {
                0
            };
        let pfd = Arc::new(PidFd::new(pid, exited, Arc::clone(&self.event_bus)));
        self.alloc_fd(FdEntry::PidFd(pfd), fd_flags)
    }

    pub fn pidfd_pid(&self, fd: i32) -> Result<i32, i32> {
        match &self.fds.get(&fd).ok_or(EBADF)?.entry {
            FdEntry::PidFd(p) => Ok(p.pid),
            FdEntry::VirtualDirectory { virtual_path, .. } => {
                if let Some(rest) = virtual_path.to_str().and_then(|s| s.strip_prefix("/proc/")) {
                    if !rest.contains('/') {
                        if let Ok(pid) = rest.parse::<i32>() {
                            return Ok(pid);
                        }
                    }
                }
                Err(EINVAL)
            }
            _ => Err(EINVAL),
        }
    }

    pub fn pidfd_pid_for_signal(&self, fd: i32) -> Result<i32, i32> {
        match &self.fds.get(&fd).ok_or(EBADF)?.entry {
            FdEntry::PidFd(p) => Ok(p.pid),
            FdEntry::VirtualDirectory { virtual_path, .. } => {
                if let Some(rest) = virtual_path.to_str().and_then(|s| s.strip_prefix("/proc/")) {
                    if !rest.contains('/') {
                        if let Ok(pid) = rest.parse::<i32>() {
                            return Ok(pid);
                        }
                    }
                }
                Err(EBADF)
            }
            _ => Err(EBADF),
        }
    }

    pub fn is_path_only_fd(&self, fd: i32) -> bool {
        matches!(
            self.fds.get(&fd).map(|s| &s.entry),
            Some(FdEntry::PathOnly { .. })
        )
    }

    pub fn alloc_unix_client_socket(
        &mut self,
        is_dgram: bool,
        nonblocking: bool,
        cloexec: bool,
    ) -> Result<i32, i32> {
        let mut flags = O_RDWR;
        if nonblocking {
            flags |= O_NONBLOCK;
        }
        if cloexec {
            flags |= O_CLOEXEC;
        }
        let end = UnixSocketEnd::new_unbound_unix(is_dgram, Arc::clone(&self.event_bus));
        self.alloc_fd(FdEntry::UnixSocket(end), flags)
    }

    fn next_rand_u64(&mut self) -> u64 {
        self.rng_state = self.rng_state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.rng_state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub fn set_nofile_limit(&mut self, limit: u64) {
        self.nofile_limit = limit.min(MAX_FDS as u64) as i32;
    }

    fn effective_fd_limit(&self) -> i32 {
        self.nofile_limit.clamp(0, MAX_FDS)
    }

    fn alloc_fd_from(&mut self, min_fd: i32, slot: FdSlot) -> Result<i32, i32> {
        let limit = self.effective_fd_limit();
        let mut fd = min_fd.max(0);
        if fd >= limit {
            return Err(EMFILE);
        }
        while self.fds.contains_key(&fd) {
            fd += 1;
            if fd >= limit {
                return Err(EMFILE);
            }
        }
        if fd >= self.next_fd {
            self.next_fd = (fd + 1).min(MAX_FDS);
        }
        self.fds.insert(fd, slot);
        Ok(fd)
    }

    fn alloc_fd(&mut self, entry: FdEntry, flags: i32) -> Result<i32, i32> {
        let cloexec = (flags & O_CLOEXEC) != 0;
        let slot = FdSlot::new(entry, cloexec, flags & !O_CLOEXEC);
        self.alloc_fd_from(0, slot)
    }

    fn base_virtual_dir(&self, dirfd: i32) -> Result<PathBuf, i32> {
        if dirfd == AT_FDCWD {
            return Ok(self.cwd.clone());
        }
        match self.fds.get(&dirfd).map(|s| &s.entry) {
            Some(FdEntry::Directory { virtual_path, .. })
            | Some(FdEntry::PathOnly { virtual_path, .. })
            | Some(FdEntry::VirtualDirectory { virtual_path, .. })
            | Some(FdEntry::FuseDirectory { virtual_path, .. }) => Ok(virtual_path.clone()),
            Some(_) => Err(ENOTDIR),
            None => Err(EBADF),
        }
    }

    fn normalize_at(&self, dirfd: i32, raw_path: &str) -> Result<PathBuf, i32> {
        if raw_path.is_empty() {
            return Err(ENOENT);
        }
        let base = if raw_path.starts_with('/') {
            PathBuf::from("/")
        } else {
            self.base_virtual_dir(dirfd)?
        };
        Ok(normalize_virtual_path(&base, Path::new(raw_path)))
    }

    /// Resolve a guest path relative to `dirfd`, strictly clamped inside the virtual jail.
    ///
    /// Returns `(virtual_path, host_path, writable_mount)`.
    pub fn resolve(&self, dirfd: i32, raw_path: &str) -> Result<(PathBuf, PathBuf, bool), i32> {
        let vpath = self.normalize_at(dirfd, raw_path)?;
        self.resolve_vpath(&vpath, false)
    }

    fn resolve_vpath(
        &self,
        vpath: &Path,
        nofollow_leaf: bool,
    ) -> Result<(PathBuf, PathBuf, bool), i32> {
        // Enforce capability-gated host portal policy before any path access.
        self.capability_policy.check_path(vpath)?;

        // Check RO bind mounts (longest prefix match).
        let mut best_bind: Option<&MountSpec> = None;
        for bind in &self.ro_binds {
            if vpath == bind.guest_path || vpath.starts_with(&bind.guest_path) {
                let replace = best_bind
                    .map(|b| bind.guest_path.as_os_str().len() > b.guest_path.as_os_str().len())
                    .unwrap_or(true);
                if replace {
                    best_bind = Some(bind);
                }
            }
        }

        let (jail_host_base, rel, writable) = if let Some(bind) = best_bind {
            let rel = vpath
                .strip_prefix(&bind.guest_path)
                .unwrap_or_else(|_| Path::new(""));
            (&bind.host_path, rel, false)
        } else {
            let rel = vpath.strip_prefix("/").unwrap_or_else(|_| Path::new(""));
            (&self.root_dir, rel, self.root_writable)
        };

        let candidate = if rel.as_os_str().is_empty() {
            jail_host_base.clone()
        } else {
            jail_host_base.join(rel)
        };

        // If a portal path was explicitly granted by CapabilityPolicy in jailed mode
        // and does not exist inside the jail root, forward to the matching host portal path.
        if !candidate.exists()
            && self.capability_policy.enforce_portals
            && self.capability_policy.classify_portal_path(vpath).is_some()
            && self.root_dir != Path::new("/")
            && vpath.exists()
        {
            return Ok((vpath.to_path_buf(), vpath.to_path_buf(), true));
        }

        if nofollow_leaf {
            if let Some(parent) = candidate.parent() {
                if parent.exists() {
                    let canon_parent =
                        std::fs::canonicalize(parent).map_err(|e| errno::from_io_error(&e))?;
                    if !canon_parent.starts_with(jail_host_base) {
                        return Err(EACCES);
                    }
                    if let Some(name) = candidate.file_name() {
                        return Ok((vpath.to_path_buf(), canon_parent.join(name), writable));
                    }
                }
            }
            return Ok((vpath.to_path_buf(), candidate, writable));
        }

        // Verify symlink canonicalization never escapes `jail_host_base`.
        if candidate.exists() {
            let canon = std::fs::canonicalize(&candidate).map_err(|e| errno::from_io_error(&e))?;
            if !canon.starts_with(jail_host_base) {
                return Err(EACCES);
            }
            return Ok((vpath.to_path_buf(), canon, writable));
        }
        // For non-existent files (e.g. O_CREAT), verify the parent directory stays inside jail.
        if let Some(parent) = candidate.parent() {
            if parent.exists() {
                let canon_parent =
                    std::fs::canonicalize(parent).map_err(|e| errno::from_io_error(&e))?;
                if !canon_parent.starts_with(jail_host_base) {
                    return Err(EACCES);
                }
                if let Some(name) = candidate.file_name() {
                    return Ok((vpath.to_path_buf(), canon_parent.join(name), writable));
                }
            }
        }
        Ok((vpath.to_path_buf(), candidate, writable))
    }

    fn check_landlock(&self, vpath: &Path, required_access: u64) -> Result<(), i32> {
        for domain in &self.landlock_domains {
            if !domain.permits(vpath, required_access) {
                return Err(EACCES);
            }
        }
        Ok(())
    }

    pub fn openat(
        &mut self,
        dirfd: i32,
        raw_path: &str,
        flags: i32,
        proc_snap: &ProcSnapshot,
    ) -> Result<i32, i32> {
        self.openat_with_mode(dirfd, raw_path, flags, 0o644, 0o022, proc_snap)
    }

    pub fn openat_with_mode(
        &mut self,
        dirfd: i32,
        raw_path: &str,
        flags: i32,
        mode: u32,
        umask: u32,
        proc_snap: &ProcSnapshot,
    ) -> Result<i32, i32> {
        let vpath = self.normalize_at(dirfd, raw_path)?;
        let acc = flags & O_ACCMODE;
        let wants_write = acc == O_WRONLY || acc == O_RDWR;

        // Check Rust-synthesized `/proc`, `/sys`, `/dev` overlay first!
        if let Some(vtarget) = lookup_virtual_path(&vpath, proc_snap, &self.virt) {
            return self.open_virtual_target(vpath, vtarget, flags, proc_snap);
        }

        // Check mounted FUSE filesystems BEFORE hitting host FS!
        if let Some((vfs, rel)) = self.resolve_fuse_mount(&vpath) {
            return self.open_fuse_target(vpath, vfs, &rel, flags, mode, umask);
        }

        let nofollow = (flags & O_NOFOLLOW) != 0;
        let (vpath, host_path, mount_writable) = self.resolve_vpath(&vpath, nofollow)?;

        if (flags & O_PATH) != 0 {
            let exists = if nofollow {
                std::fs::symlink_metadata(&host_path).is_ok()
            } else {
                host_path.exists()
            };
            if !exists {
                return Err(ENOENT);
            }
            return self.alloc_fd(
                FdEntry::PathOnly {
                    virtual_path: vpath,
                    host_path,
                    nofollow,
                },
                flags,
            );
        }

        if nofollow {
            if let Ok(meta) = std::fs::symlink_metadata(&host_path) {
                if meta.file_type().is_symlink() {
                    return Err(ELOOP);
                }
            }
        }

        let wants_create = (flags & O_CREAT) != 0;
        let wants_trunc = (flags & O_TRUNC) != 0;

        let is_dir_existing = std::fs::metadata(&host_path)
            .map(|m| m.is_dir())
            .unwrap_or(false);

        if is_dir_existing || (flags & O_DIRECTORY) != 0 {
            if !is_dir_existing {
                return Err(if host_path.exists() { ENOTDIR } else { ENOENT });
            }
            if wants_write {
                return Err(EISDIR);
            }
            self.check_landlock(&vpath, LANDLOCK_ACCESS_FS_READ_DIR)?;
            return self.alloc_fd(
                FdEntry::Directory {
                    virtual_path: vpath,
                    host_path,
                    entries: None,
                    cursor: 0,
                },
                flags,
            );
        }

        // Compute required Landlock access bits.
        let mut req_access = 0u64;
        if acc == O_RDONLY || acc == O_RDWR {
            req_access |= LANDLOCK_ACCESS_FS_READ_FILE;
        }
        if wants_write {
            req_access |= LANDLOCK_ACCESS_FS_WRITE_FILE;
        }
        if wants_create && !host_path.exists() {
            req_access |= LANDLOCK_ACCESS_FS_MAKE_REG;
        }
        if wants_trunc {
            req_access |= LANDLOCK_ACCESS_FS_TRUNCATE;
        }
        self.check_landlock(&vpath, req_access)?;

        if (wants_write || wants_create || wants_trunc) && !mount_writable {
            return Err(EROFS);
        }

        let existed_before = host_path.exists();
        let file = if wants_create && !wants_write {
            // Linux allows `open(path, O_RDONLY | O_CREAT, mode)` to create an empty file
            // and open it read-only; Rust `OpenOptions` rejects `.create(true)` without `.write(true)`.
            let mut create_opts = OpenOptions::new();
            create_opts.write(true).mode((mode & 0o7777) & !umask);
            if (flags & O_EXCL) != 0 {
                create_opts.create_new(true);
                let _ = create_opts.open(&host_path).map_err(|e| {
                    if e.kind() == io::ErrorKind::AlreadyExists {
                        EEXIST
                    } else {
                        errno::from_io_error(&e)
                    }
                })?;
            } else if !existed_before {
                create_opts.create(true);
                let _ = create_opts
                    .open(&host_path)
                    .map_err(|e| errno::from_io_error(&e))?;
            }
            let mut ro_opts = OpenOptions::new();
            ro_opts.read(true);
            if (flags & O_NONBLOCK) != 0 {
                ro_opts.custom_flags(O_NONBLOCK);
            }
            ro_opts.open(&host_path).map_err(|e| errno::from_io_error(&e))?
        } else {
            let mut opts = OpenOptions::new();
            opts.read(acc == O_RDONLY || acc == O_RDWR);
            opts.write(wants_write);
            opts.append((flags & O_APPEND) != 0);
            opts.truncate(wants_trunc);
            if (flags & O_NONBLOCK) != 0 {
                opts.custom_flags(O_NONBLOCK);
            }
            if wants_create {
                opts.mode((mode & 0o7777) & !umask);
                if (flags & O_EXCL) != 0 {
                    opts.create_new(true);
                } else {
                    opts.create(true);
                }
            }
            opts.open(&host_path).map_err(|e| {
                if e.kind() == io::ErrorKind::AlreadyExists {
                    EEXIST
                } else {
                    errno::from_io_error(&e)
                }
            })?
        };

        if wants_create && !existed_before {
            let final_mode = (mode & 0o7777) & !umask;
            let _ = std::fs::set_permissions(&host_path, Permissions::from_mode(final_mode));
            self.emit_inotify(&vpath, IN_CREATE, 0);
        }
        self.emit_inotify(&vpath, IN_OPEN, 0);

        let fd = self.alloc_fd(
            FdEntry::RegularFile {
                file: Arc::new(file),
                virtual_path: vpath,
                host_path,
                writable: wants_write,
            },
            flags,
        )?;
        if wants_create && !existed_before {
            if let Some(slot) = self.fds.get_mut(&fd) {
                slot.created = true;
            }
        }
        Ok(fd)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn openat2_with_resolve(
        &mut self,
        dirfd: i32,
        raw_path: &str,
        flags: i32,
        mode: u32,
        umask: u32,
        resolve: u64,
        proc_snap: &ProcSnapshot,
    ) -> Result<i32, i32> {
        let valid_resolve = RESOLVE_NO_XDEV
            | RESOLVE_NO_MAGICLINKS
            | RESOLVE_NO_SYMLINKS
            | RESOLVE_BENEATH
            | RESOLVE_IN_ROOT
            | RESOLVE_CACHED;
        if (resolve & !valid_resolve) != 0 {
            return Err(EINVAL);
        }
        if (resolve & RESOLVE_BENEATH) != 0 && (resolve & RESOLVE_IN_ROOT) != 0 {
            return Err(EINVAL);
        }
        if (resolve & RESOLVE_BENEATH) != 0 && raw_path.starts_with('/') {
            return Err(EXDEV);
        }
        let base_dir = if dirfd == AT_FDCWD {
            self.cwd.clone()
        } else {
            match &self.fds.get(&dirfd).ok_or(EBADF)?.entry {
                FdEntry::Directory { virtual_path, .. }
                | FdEntry::PathOnly { virtual_path, .. }
                | FdEntry::VirtualDirectory { virtual_path, .. }
                | FdEntry::FuseDirectory { virtual_path, .. } => virtual_path.clone(),
                _ => return Err(ENOTDIR),
            }
        };

        if (resolve & RESOLVE_BENEATH) != 0 {
            let mut depth: i32 = 0;
            for comp in Path::new(raw_path).components() {
                match comp {
                    Component::ParentDir => {
                        depth -= 1;
                        if depth < 0 {
                            return Err(EXDEV);
                        }
                    }
                    Component::Normal(_) => depth += 1,
                    Component::RootDir | Component::Prefix(_) => return Err(EXDEV),
                    Component::CurDir => {}
                }
            }
        }

        let effective_raw = if (resolve & RESOLVE_IN_ROOT) != 0 {
            let stripped = raw_path.trim_start_matches('/');
            let mut rel_parts: Vec<&std::ffi::OsStr> = Vec::new();
            for comp in Path::new(stripped).components() {
                match comp {
                    Component::ParentDir => {
                        rel_parts.pop();
                    }
                    Component::Normal(p) => rel_parts.push(p),
                    Component::CurDir | Component::RootDir | Component::Prefix(_) => {}
                }
            }
            let mut joined = base_dir.clone();
            for p in rel_parts {
                joined.push(p);
            }
            joined.to_string_lossy().into_owned()
        } else {
            raw_path.to_string()
        };

        let vpath = self.normalize_at(dirfd, &effective_raw)?;

        if (resolve & RESOLVE_BENEATH) != 0 && !vpath.starts_with(&base_dir) {
            return Err(EXDEV);
        }

        if (resolve & (RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)) != 0 {
            let s = vpath.to_string_lossy();
            if s.starts_with("/proc/self/fd/")
                || s == "/proc/self/exe"
                || s == "/proc/self/cwd"
                || s == "/proc/self/root"
                || s.starts_with("/dev/fd/")
            {
                return Err(ELOOP);
            }
        }

        if (resolve & RESOLVE_NO_SYMLINKS) != 0 {
            let check_rel = vpath.strip_prefix(&base_dir).unwrap_or(&vpath);
            let mut cur_v = base_dir.clone();
            for comp in check_rel.components() {
                if let Component::Normal(part) = comp {
                    cur_v.push(part);
                    if let Ok((_, hp, _)) = self.resolve_vpath(&cur_v, true) {
                        if let Ok(meta) = std::fs::symlink_metadata(&hp) {
                            if meta.file_type().is_symlink() {
                                return Err(ELOOP);
                            }
                        }
                    }
                }
            }
        }

        if (resolve & RESOLVE_NO_XDEV) != 0 {
            if let (Ok((_, base_hp, _)), Ok((_, tgt_hp, _))) = (
                self.resolve_vpath(&base_dir, false),
                self.resolve_vpath(&vpath, (resolve & RESOLVE_NO_SYMLINKS) != 0),
            ) {
                if let (Ok(bm), Ok(tm)) = (std::fs::metadata(&base_hp), std::fs::metadata(&tgt_hp))
                {
                    if bm.dev() != tm.dev() {
                        return Err(EXDEV);
                    }
                }
            }
        }

        let eff_flags = if (resolve & RESOLVE_NO_SYMLINKS) != 0 {
            flags | O_NOFOLLOW
        } else {
            flags
        };
        let eff_dirfd = if (resolve & RESOLVE_IN_ROOT) != 0 {
            AT_FDCWD
        } else {
            dirfd
        };
        self.openat_with_mode(eff_dirfd, &effective_raw, eff_flags, mode, umask, proc_snap)
    }

    fn open_virtual_target(
        &mut self,
        vpath: PathBuf,
        target: VirtualTarget,
        flags: i32,
        proc_snap: &ProcSnapshot,
    ) -> Result<i32, i32> {
        let acc = flags & O_ACCMODE;
        let wants_write = acc == O_WRONLY || acc == O_RDWR;
        let req_rw = if wants_write {
            LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE
        } else {
            LANDLOCK_ACCESS_FS_READ_FILE
        };

        match target {
            VirtualTarget::Symlink(sym) => {
                if vpath == Path::new("/proc/self") {
                    let target_path = format!("/proc/{sym}");
                    return self.openat(AT_FDCWD, &target_path, flags, proc_snap);
                }
                self.openat(AT_FDCWD, &sym, flags, proc_snap)
            }
            VirtualTarget::FdLink { fd, .. } => {
                // On Linux, opening `/proc/self/fd/<n>` for an `O_PATH` (or regular/directory)
                // descriptor opens a NEW file description with the requested access mode & flags
                // rather than keeping `O_PATH` (which would fail subsequent `read`/`write` with `EBADF`).
                let reopen_path = match self.fds.get(&fd).map(|s| &s.entry) {
                    Some(FdEntry::PathOnly {
                        virtual_path,
                        host_path,
                        ..
                    })
                    | Some(FdEntry::RegularFile {
                        virtual_path,
                        host_path,
                        ..
                    })
                    | Some(FdEntry::Directory {
                        virtual_path,
                        host_path,
                        ..
                    }) => Some((virtual_path.clone(), host_path.clone())),
                    None => return Err(ENOENT),
                    _ => None,
                };
                if let Some((orig_vpath, host_path)) = reopen_path {
                    if (flags & O_PATH) != 0 {
                        return self.alloc_fd(
                            FdEntry::PathOnly {
                                virtual_path: orig_vpath,
                                host_path,
                                nofollow: (flags & O_NOFOLLOW) != 0,
                            },
                            flags,
                        );
                    }
                    let is_dir = std::fs::metadata(&host_path)
                        .map(|m| m.is_dir())
                        .unwrap_or(false);
                    if is_dir || (flags & O_DIRECTORY) != 0 {
                        if !is_dir {
                            return Err(ENOTDIR);
                        }
                        if wants_write {
                            return Err(EISDIR);
                        }
                        self.check_landlock(&orig_vpath, LANDLOCK_ACCESS_FS_READ_DIR)?;
                        return self.alloc_fd(
                            FdEntry::Directory {
                                virtual_path: orig_vpath,
                                host_path,
                                entries: None,
                                cursor: 0,
                            },
                            flags,
                        );
                    }
                    let (_, _, mount_writable) = self.resolve_vpath(&orig_vpath, false)?;
                    let wants_trunc = (flags & O_TRUNC) != 0;
                    if (wants_write || wants_trunc) && !mount_writable {
                        return Err(EROFS);
                    }
                    let mut req_access = 0u64;
                    if acc == O_RDONLY || acc == O_RDWR {
                        req_access |= LANDLOCK_ACCESS_FS_READ_FILE;
                    }
                    if wants_write {
                        req_access |= LANDLOCK_ACCESS_FS_WRITE_FILE;
                    }
                    if wants_trunc {
                        req_access |= LANDLOCK_ACCESS_FS_TRUNCATE;
                    }
                    self.check_landlock(&orig_vpath, req_access)?;
                    let mut opts = OpenOptions::new();
                    match acc {
                        O_RDONLY => {
                            opts.read(true);
                        }
                        O_WRONLY => {
                            opts.write(true);
                        }
                        O_RDWR => {
                            opts.read(true).write(true);
                        }
                        _ => return Err(EINVAL),
                    }
                    if wants_trunc {
                        opts.truncate(true);
                    }
                    if (flags & O_APPEND) != 0 {
                        opts.append(true);
                    }
                    let file = opts.open(&host_path).map_err(|e| errno::from_io_error(&e))?;
                    return self.alloc_fd(
                        FdEntry::RegularFile {
                            file: Arc::new(file),
                            virtual_path: orig_vpath,
                            host_path,
                            writable: wants_write,
                        },
                        flags,
                    );
                }
                let slot = self
                    .fds
                    .get(&fd)
                    .ok_or(ENOENT)?
                    .try_dup((flags & O_CLOEXEC) != 0)?;
                if (flags & O_TRUNC) != 0 {
                    if let FdEntry::MemFd {
                        file, data, seals, ..
                    } = &slot.entry
                    {
                        if (*seals.lock().unwrap() & F_SEAL_SHRINK) != 0 {
                            return Err(EPERM);
                        }
                        if let Some(f) = file {
                            f.set_len(0).map_err(|e| errno::from_io_error(&e))?;
                        } else {
                            data.lock().unwrap().clear();
                        }
                    }
                }
                self.alloc_fd(slot.entry, flags)
            }
            VirtualTarget::Directory(entries) => {
                if wants_write {
                    return Err(EISDIR);
                }
                self.check_landlock(&vpath, LANDLOCK_ACCESS_FS_READ_DIR)?;
                self.alloc_fd(
                    FdEntry::VirtualDirectory {
                        virtual_path: vpath,
                        entries,
                        cursor: 0,
                    },
                    flags,
                )
            }
            VirtualTarget::ReadOnlyFile(content) => {
                if (flags & O_DIRECTORY) != 0 {
                    return Err(ENOTDIR);
                }
                if wants_write {
                    return Err(EACCES);
                }
                self.check_landlock(&vpath, LANDLOCK_ACCESS_FS_READ_FILE)?;
                self.alloc_fd(
                    FdEntry::VirtualReadOnly {
                        virtual_path: vpath,
                        content,
                        cursor: 0,
                    },
                    flags,
                )
            }
            VirtualTarget::OomScoreAdj => {
                if (flags & O_DIRECTORY) != 0 {
                    return Err(ENOTDIR);
                }
                self.check_landlock(&vpath, req_rw)?;
                self.alloc_fd(
                    FdEntry::VirtualOomScoreAdj {
                        virtual_path: vpath,
                        cursor: 0,
                        writable: wants_write,
                    },
                    flags,
                )
            }
            VirtualTarget::DevNull => {
                self.check_landlock(&vpath, req_rw)?;
                self.alloc_fd(FdEntry::VirtualDevNull, flags)
            }
            VirtualTarget::DevZero => {
                self.check_landlock(&vpath, req_rw)?;
                self.alloc_fd(FdEntry::VirtualDevZero, flags)
            }
            VirtualTarget::DevUrandom => {
                self.check_landlock(&vpath, req_rw)?;
                self.alloc_fd(FdEntry::VirtualDevUrandom, flags)
            }
            VirtualTarget::DevFull => {
                self.check_landlock(&vpath, req_rw)?;
                self.alloc_fd(FdEntry::VirtualDevFull, flags)
            }
            VirtualTarget::CustomCharDevice(factory) => {
                self.check_landlock(&vpath, req_rw)?;
                let dev = factory.open(flags)?;
                self.alloc_fd(
                    FdEntry::VirtualCharDev {
                        virtual_path: vpath,
                        dev,
                    },
                    flags,
                )
            }
            VirtualTarget::Denied(err) => Err(err),
        }
    }

    fn open_fuse_target(
        &mut self,
        vpath: PathBuf,
        vfs: Arc<FuseVfs>,
        rel: &str,
        flags: i32,
        mode: u32,
        umask: u32,
    ) -> Result<i32, i32> {
        let session = vfs
            .wait_for_session(FUSE_INIT_WAIT_TIMEOUT)
            .map_err(|e| e.to_errno())?;
        let acc = flags & O_ACCMODE;
        let wants_write = acc == O_WRONLY || acc == O_RDWR;
        let wants_create = (flags & O_CREAT) != 0;
        let wants_trunc = (flags & O_TRUNC) != 0;

        if (flags & O_PATH) != 0 {
            let _ = vfs.lookup_path(rel).map_err(|e| e.to_errno())?;
            return self.alloc_fd(
                FdEntry::PathOnly {
                    virtual_path: vpath.clone(),
                    host_path: vpath,
                    nofollow: (flags & O_NOFOLLOW) != 0,
                },
                flags,
            );
        }

        // Mount root directory (`/`).
        if rel == "/" {
            if wants_write {
                return Err(EISDIR);
            }
            self.check_landlock(&vpath, LANDLOCK_ACCESS_FS_READ_DIR)?;
            let dir_handle = vfs
                .opendir(FUSE_ROOT_ID, flags as u32)
                .map_err(|e| e.to_errno())?;
            return self.alloc_fd(
                FdEntry::FuseDirectory {
                    vfs,
                    handle: Arc::new(Mutex::new(Some(dir_handle))),
                    virtual_path: vpath,
                    entries: None,
                    cursor: 0,
                },
                flags,
            );
        }

        if (flags & O_DIRECTORY) != 0 {
            let entry = vfs.lookup_path(rel).map_err(|e| e.to_errno())?;
            if (entry.attr.mode & 0o170000) != 0o040000 {
                return Err(ENOTDIR);
            }
            if wants_write {
                return Err(EISDIR);
            }
            self.check_landlock(&vpath, LANDLOCK_ACCESS_FS_READ_DIR)?;
            let dir_handle = vfs
                .opendir(entry.nodeid, flags as u32)
                .map_err(|e| e.to_errno())?;
            return self.alloc_fd(
                FdEntry::FuseDirectory {
                    vfs,
                    handle: Arc::new(Mutex::new(Some(dir_handle))),
                    virtual_path: vpath,
                    entries: None,
                    cursor: 0,
                },
                flags,
            );
        }

        // Landlock check on virtual path.
        let mut req_access = 0u64;
        if acc == O_RDONLY || acc == O_RDWR {
            req_access |= LANDLOCK_ACCESS_FS_READ_FILE;
        }
        if wants_write {
            req_access |= LANDLOCK_ACCESS_FS_WRITE_FILE;
        }
        if wants_create {
            req_access |= LANDLOCK_ACCESS_FS_MAKE_REG;
        }
        if wants_trunc {
            req_access |= LANDLOCK_ACCESS_FS_TRUNCATE;
        }
        self.check_landlock(&vpath, req_access)?;

        let (parent_rel, leaf) = split_fuse_parent(rel).ok_or(EISDIR)?;
        let parent = vfs.lookup_path(parent_rel).map_err(|e| e.to_errno())?;

        let (entry, handle) = if wants_create {
            let mut created: Option<(hypercage_fuse::FuseEntryOut, OpenFileHandle)> = None;
            if session.open_atomic {
                match vfs.open_atomic(parent.nodeid, leaf, flags as u32, mode, umask) {
                    Ok(pair) => created = Some(pair),
                    Err(FuseError::Errno(e)) if e == ENOSYS => {}
                    Err(e) => return Err(e.to_errno()),
                }
            }
            if let Some(pair) = created {
                pair
            } else if (flags & O_EXCL) == 0 {
                match vfs.lookup(parent.nodeid, leaf) {
                    Ok(existing) => {
                        if (existing.attr.mode & 0o170000) == 0o040000 {
                            return Err(EISDIR);
                        }
                        let h = vfs
                            .open(existing.nodeid, flags as u32)
                            .map_err(|e| e.to_errno())?;
                        if wants_trunc && wants_write {
                            let _ = vfs.setattr(
                                existing.nodeid,
                                FuseSetattrIn {
                                    valid: FATTR_SIZE,
                                    fh: h.fh,
                                    size: 0,
                                    ..Default::default()
                                },
                            );
                        }
                        (existing, h)
                    }
                    Err(FuseError::Errno(e)) if e == ENOENT => vfs
                        .create(parent.nodeid, leaf, flags as u32, mode, umask)
                        .map_err(|e| e.to_errno())?,
                    Err(e) => return Err(e.to_errno()),
                }
            } else {
                vfs.create(parent.nodeid, leaf, flags as u32, mode, umask)
                    .map_err(|e| e.to_errno())?
            }
        } else {
            let mut opened_atomic = None;
            let cached_hit = !matches!(
                vfs.cache().lookup_dentry(parent.nodeid, leaf),
                hypercage_fuse::cache::DentryLookup::Miss
            );
            if session.open_atomic && !cached_hit && !session.no_open_support {
                match vfs.open_atomic(parent.nodeid, leaf, flags as u32, 0, umask) {
                    Ok(pair) => opened_atomic = Some(pair),
                    Err(FuseError::Errno(e)) if e == ENOSYS => {}
                    Err(e) => return Err(e.to_errno()),
                }
            }
            if let Some(pair) = opened_atomic {
                pair
            } else {
                let entry = vfs.lookup(parent.nodeid, leaf).map_err(|e| e.to_errno())?;
                if (entry.attr.mode & 0o170000) == 0o040000 {
                    if wants_write {
                        return Err(EISDIR);
                    }
                    let dir_handle = vfs
                        .opendir(entry.nodeid, flags as u32)
                        .map_err(|e| e.to_errno())?;
                    return self.alloc_fd(
                        FdEntry::FuseDirectory {
                            vfs,
                            handle: Arc::new(Mutex::new(Some(dir_handle))),
                            virtual_path: vpath,
                            entries: None,
                            cursor: 0,
                        },
                        flags,
                    );
                }
                let h = vfs
                    .open(entry.nodeid, flags as u32)
                    .map_err(|e| e.to_errno())?;
                if wants_trunc && wants_write {
                    let _ = vfs.setattr(
                        entry.nodeid,
                        FuseSetattrIn {
                            valid: FATTR_SIZE,
                            fh: h.fh,
                            size: 0,
                            ..Default::default()
                        },
                    );
                }
                (entry, h)
            }
        };

        if (entry.attr.mode & 0o170000) == 0o040000 {
            let _ = vfs.release(handle);
            if wants_write {
                return Err(EISDIR);
            }
            let dir_handle = vfs
                .opendir(entry.nodeid, flags as u32)
                .map_err(|e| e.to_errno())?;
            return self.alloc_fd(
                FdEntry::FuseDirectory {
                    vfs,
                    handle: Arc::new(Mutex::new(Some(dir_handle))),
                    virtual_path: vpath,
                    entries: None,
                    cursor: 0,
                },
                flags,
            );
        }

        self.alloc_fd(
            FdEntry::FuseFile {
                vfs,
                handle: Arc::new(Mutex::new(Some(handle))),
                virtual_path: vpath,
                offset: 0,
                writable: wants_write,
                append: (flags & O_APPEND) != 0,
            },
            flags,
        )
    }

    pub fn close(&mut self, fd: i32) -> Result<(), i32> {
        let _ = self.close_returning_ring(fd)?;
        Ok(())
    }

    pub(crate) fn close_returning_ring(&mut self, fd: i32) -> Result<CloseCleanup, i32> {
        let slot = self.fds.remove(&fd).ok_or(EBADF)?;
        // Collect active epoll instances so callers can call `remove_closed_fd(fd)` AFTER
        // dropping `JailedFs::inner`, preserving strict lock order (`ep.interests` -> `fs.inner`)
        // and preventing ABBA deadlock with concurrent `epoll_pwait`.
        let epolls: Vec<Arc<EpollInstance>> = self
            .fds
            .values()
            .filter_map(|other| {
                if let FdEntry::Epoll(ref ep) = other.entry {
                    Some(Arc::clone(ep))
                } else {
                    None
                }
            })
            .collect();
        let mut removed_ring = None;
        match slot.entry {
            FdEntry::RegularFile {
                file,
                virtual_path,
                host_path,
                writable,
                ..
            } => {
                // Release POSIX locks and flock entries held on this file/fd.
                if let Some(ref backend) = self.host_lock_backend {
                    // POSIX semantics: closing ANY fd referencing an inode releases all
                    // F_SETLK record locks held by this process on that inode, even if
                    // `SharedFileBacking` still keeps a cloned `Arc<File>` alive.
                    let _ = backend.fcntl_lock(
                        &file,
                        F_SETLK,
                        LinuxFlock {
                            l_type: F_UNLCK,
                            l_whence: SEEK_SET as i16,
                            l_start: 0,
                            l_len: 0,
                            l_pid: 0,
                        },
                    );
                }
                let ofd_owner = 0x8000_0000_0000_0000u64 | (fd as u32 as u64);
                if let Some(locks) = self.posix_locks.get_mut(&host_path) {
                    locks.retain(|l| l.owner_id != ofd_owner && (l.owner_id & 0x8000_0000_0000_0000) != 0);
                    if locks.is_empty() {
                        self.posix_locks.remove(&host_path);
                    }
                }
                if let Some(flocks) = self.flock_locks.get_mut(&host_path) {
                    flocks.retain(|l| l.fd != fd);
                    if flocks.is_empty() {
                        self.flock_locks.remove(&host_path);
                    }
                }
                if writable {
                    self.emit_inotify(&virtual_path, IN_CLOSE_WRITE, 0);
                } else {
                    self.emit_inotify(&virtual_path, IN_CLOSE_NOWRITE, 0);
                }
            }
            FdEntry::FuseFile { vfs, handle, .. } => {
                if Arc::strong_count(&handle) == 1 {
                    if let Some(h) = handle.lock().unwrap().take() {
                        let _ = vfs.release(h);
                    }
                }
            }
            FdEntry::FuseDirectory { vfs, handle, .. } => {
                if Arc::strong_count(&handle) == 1 {
                    if let Some(h) = handle.lock().unwrap().take() {
                        let _ = vfs.releasedir(h);
                    }
                }
            }
            FdEntry::VirtSocket { sock_id, .. } if Arc::strong_count(&sock_id) == 1 => {
                if let Some(ref net) = self.virt_net {
                    let _ = net.router.lock().unwrap().close(*sock_id);
                    net.wake_all();
                }
            }
            FdEntry::IoUring(ring) if Arc::strong_count(&ring) == 1 => {
                removed_ring = Some(ring);
            }
            _ => {}
        }
        Ok((removed_ring, epolls))
    }

    pub(crate) fn extract_uring_fd_handle(&self, fd: i32) -> Result<UringFdHandle, i32> {
        let slot = self.fds.get(&fd).ok_or(EBADF)?;
        match &slot.entry {
            FdEntry::RegularFile { file, writable, .. } => Ok(UringFdHandle::RegularFile {
                file: Arc::clone(file),
                writable: *writable,
            }),
            FdEntry::FuseFile {
                vfs,
                handle,
                offset,
                writable,
                append,
                ..
            } => Ok(UringFdHandle::FuseFile {
                vfs: Arc::clone(vfs),
                handle: Arc::clone(handle),
                cur_offset: *offset,
                writable: *writable,
                append: *append,
            }),
            FdEntry::VirtSocket {
                sock_id,
                nonblocking,
            } => {
                let net = self.virt_net.clone().ok_or(EBADF)?;
                Ok(UringFdHandle::VirtSocket {
                    net,
                    sock_id: **sock_id,
                    nonblocking: *nonblocking,
                })
            }
            _ => Ok(UringFdHandle::Other),
        }
    }

    pub(crate) fn advance_fuse_file_offset(&mut self, fd: i32, delta: u64) {
        if let Some(FdSlot {
            entry: FdEntry::FuseFile { offset, .. },
            ..
        }) = self.fds.get_mut(&fd)
        {
            *offset = offset.saturating_add(delta);
        }
    }

    pub(crate) fn set_fuse_file_offset(&mut self, fd: i32, new_offset: u64) {
        if let Some(FdSlot {
            entry: FdEntry::FuseFile { offset, .. },
            ..
        }) = self.fds.get_mut(&fd)
        {
            *offset = new_offset;
        }
    }

    pub fn dup(&mut self, oldfd: i32) -> Result<i32, i32> {
        let slot = self.fds.get(&oldfd).ok_or(EBADF)?.try_dup(false)?;
        self.alloc_fd_from(0, slot)
    }

    pub fn dup2(&mut self, oldfd: i32, newfd: i32, cloexec: bool) -> Result<i32, i32> {
        let limit = self.effective_fd_limit();
        if !(0..limit).contains(&newfd) {
            return Err(EBADF);
        }
        if oldfd == newfd {
            return if self.fds.contains_key(&oldfd) {
                Ok(newfd)
            } else {
                Err(EBADF)
            };
        }
        let slot = self.fds.get(&oldfd).ok_or(EBADF)?.try_dup(cloexec)?;
        self.fds.insert(newfd, slot);
        Ok(newfd)
    }

    pub fn fcntl(&mut self, fd: i32, cmd: u64, arg: u64) -> Result<i64, i32> {
        match cmd {
            F_DUPFD => {
                let min_fd = arg as i32;
                if !(0..self.effective_fd_limit()).contains(&min_fd) {
                    return Err(EINVAL);
                }
                let slot = self.fds.get(&fd).ok_or(EBADF)?.try_dup(false)?;
                self.alloc_fd_from(min_fd, slot).map(i64::from)
            }
            F_DUPFD_CLOEXEC => {
                let min_fd = arg as i32;
                if !(0..self.effective_fd_limit()).contains(&min_fd) {
                    return Err(EINVAL);
                }
                let slot = self.fds.get(&fd).ok_or(EBADF)?.try_dup(true)?;
                self.alloc_fd_from(min_fd, slot).map(i64::from)
            }
            F_GETFD => {
                let slot = self.fds.get(&fd).ok_or(EBADF)?;
                Ok(if slot.cloexec { i64::from(FD_CLOEXEC) } else { 0 })
            }
            F_SETFD => {
                let slot = self.fds.get_mut(&fd).ok_or(EBADF)?;
                slot.cloexec = (arg as u32 & FD_CLOEXEC) != 0;
                Ok(0)
            }
            F_GETFL => {
                let slot = self.fds.get(&fd).ok_or(EBADF)?;
                Ok(i64::from(slot.status_flags))
            }
            F_SETFL => {
                let slot = self.fds.get_mut(&fd).ok_or(EBADF)?;
                let acc = slot.status_flags & O_ACCMODE;
                slot.status_flags = acc | ((arg as i32) & !O_ACCMODE);
                if let FdEntry::VirtSocket { nonblocking, .. } = &mut slot.entry {
                    *nonblocking = (slot.status_flags & O_NONBLOCK) != 0;
                }
                Ok(0)
            }
            F_GET_SEALS => {
                let slot = self.fds.get(&fd).ok_or(EBADF)?;
                match &slot.entry {
                    FdEntry::MemFd { seals, .. } => Ok(i64::from(*seals.lock().unwrap())),
                    _ => Err(EINVAL),
                }
            }
            F_ADD_SEALS => {
                let slot = self.fds.get(&fd).ok_or(EBADF)?;
                let add = arg as u32;
                let valid = F_SEAL_SEAL
                    | F_SEAL_SHRINK
                    | F_SEAL_GROW
                    | F_SEAL_WRITE
                    | F_SEAL_FUTURE_WRITE;
                if (add & !valid) != 0 {
                    return Err(EINVAL);
                }
                match &slot.entry {
                    FdEntry::MemFd { seals, .. } => {
                        if (slot.status_flags & O_ACCMODE) == O_RDONLY {
                            return Err(EPERM);
                        }
                        let mut s = seals.lock().unwrap();
                        if (*s & F_SEAL_SEAL) != 0 {
                            return Err(EPERM);
                        }
                        *s |= add;
                        Ok(0)
                    }
                    _ => Err(EINVAL),
                }
            }
            1031 /* F_SETPIPE_SZ */ => {
                let slot = self.fds.get(&fd).ok_or(EBADF)?;
                match &slot.entry {
                    FdEntry::PipeRead(r) => r.set_pipe_size(arg).map(|n| n as i64),
                    FdEntry::PipeWrite(w) => w.set_pipe_size(arg).map(|n| n as i64),
                    _ => Err(EBADF),
                }
            }
            1032 /* F_GETPIPE_SZ */ => {
                let slot = self.fds.get(&fd).ok_or(EBADF)?;
                match &slot.entry {
                    FdEntry::PipeRead(r) => Ok(r.pipe_size() as i64),
                    FdEntry::PipeWrite(w) => Ok(w.pipe_size() as i64),
                    _ => Err(EBADF),
                }
            }
            F_CREATED_QUERY => {
                let slot = self.fds.get(&fd).ok_or(EBADF)?;
                Ok(if slot.created { 1 } else { 0 })
            }
            F_SETLEASE => {
                let slot = self.fds.get(&fd).ok_or(EBADF)?;
                let ltype = arg as i16;
                if !matches!(ltype, F_RDLCK | F_WRLCK | F_UNLCK) {
                    return Err(EINVAL);
                }
                match &slot.entry {
                    FdEntry::RegularFile { writable, .. } => {
                        if ltype == F_RDLCK && *writable {
                            return Err(EAGAIN);
                        }
                        Ok(0)
                    }
                    _ => Err(EINVAL),
                }
            }
            F_GETLEASE => {
                let _ = self.fds.get(&fd).ok_or(EBADF)?;
                Ok(i64::from(F_UNLCK))
            }
            _ => {
                let _ = self.fds.get(&fd).ok_or(EBADF)?;
                Err(EINVAL)
            }
        }
    }

    pub fn fcntl_lock(
        &mut self,
        fd: i32,
        cmd: u64,
        req: LinuxFlock,
        caller_pid: i32,
    ) -> Result<Option<LinuxFlock>, i32> {
        let slot = self.fds.get(&fd).ok_or(EBADF)?;
        if !matches!(i32::from(req.l_whence), SEEK_SET | SEEK_CUR | SEEK_END) {
            return Err(EINVAL);
        }
        if !matches!(req.l_type, F_RDLCK | F_WRLCK | F_UNLCK) {
            return Err(EINVAL);
        }
        let (host_path, cur_pos, file_len, writable) = match &slot.entry {
            FdEntry::RegularFile {
                file,
                host_path,
                writable,
                ..
            } => {
                let mut f = &**file;
                let pos = f.stream_position().unwrap_or(0);
                let len = file.metadata().map(|m| m.len()).unwrap_or(0);
                (host_path.clone(), pos, len, *writable)
            }
            FdEntry::FuseFile {
                virtual_path,
                offset,
                writable,
                ..
            } => (virtual_path.clone(), *offset, 0, *writable),
            _ => return Err(EBADF),
        };

        let base: i64 = match i32::from(req.l_whence) {
            SEEK_SET => 0,
            SEEK_CUR => cur_pos as i64,
            SEEK_END => file_len as i64,
            _ => return Err(EINVAL),
        };
        let raw_start = base.checked_add(req.l_start).ok_or(EINVAL)?;
        let (start, end) = if req.l_len == 0 {
            if raw_start < 0 {
                return Err(EINVAL);
            }
            (raw_start as u64, u64::MAX)
        } else if req.l_len > 0 {
            if raw_start < 0 {
                return Err(EINVAL);
            }
            let e = (raw_start as u64).saturating_add(req.l_len as u64);
            (raw_start as u64, e)
        } else {
            let s = raw_start.checked_add(req.l_len).ok_or(EINVAL)?;
            if s < 0 || raw_start < 0 {
                return Err(EINVAL);
            }
            (s as u64, raw_start as u64)
        };

        let is_ofd = matches!(cmd, F_OFD_GETLK | F_OFD_SETLK | F_OFD_SETLKW);
        let owner_id = if is_ofd {
            0x8000_0000_0000_0000u64 | (fd as u32 as u64)
        } else {
            caller_pid as u32 as u64
        };

        match cmd {
            F_GETLK | F_OFD_GETLK => {
                if !matches!(req.l_type, F_RDLCK | F_WRLCK) {
                    return Err(EINVAL);
                }
                if let Some(locks) = self.posix_locks.get(&host_path) {
                    for l in locks {
                        if l.owner_id == owner_id {
                            continue;
                        }
                        if l.start < end && start < l.end {
                            let conflict = req.l_type == F_WRLCK || l.lock_type == F_WRLCK;
                            if conflict {
                                let len = if l.end == u64::MAX {
                                    0
                                } else {
                                    (l.end - l.start) as i64
                                };
                                return Ok(Some(LinuxFlock {
                                    l_type: l.lock_type,
                                    l_whence: SEEK_SET as i16,
                                    l_start: l.start as i64,
                                    l_len: len,
                                    l_pid: if is_ofd { -1 } else { l.pid },
                                }));
                            }
                        }
                    }
                }
                let mut unlocked = req;
                unlocked.l_type = F_UNLCK;
                Ok(Some(unlocked))
            }
            F_SETLK | F_SETLKW | F_OFD_SETLK | F_OFD_SETLKW => {
                if req.l_type == F_WRLCK && !writable {
                    return Err(EBADF);
                }
                if !matches!(req.l_type, F_RDLCK | F_WRLCK | F_UNLCK) {
                    return Err(EINVAL);
                }
                let locks = self.posix_locks.entry(host_path.clone()).or_default();
                if req.l_type != F_UNLCK {
                    for l in locks.iter() {
                        if l.owner_id == owner_id {
                            continue;
                        }
                        if l.start < end && start < l.end
                            && (req.l_type == F_WRLCK || l.lock_type == F_WRLCK)
                        {
                            return Err(EAGAIN);
                        }
                    }
                }
                let mut updated = Vec::with_capacity(locks.len() + 2);
                for l in locks.drain(..) {
                    if l.owner_id != owner_id || l.end <= start || l.start >= end {
                        updated.push(l);
                        continue;
                    }
                    if l.start < start {
                        updated.push(PosixByteLock {
                            owner_id: l.owner_id,
                            pid: l.pid,
                            lock_type: l.lock_type,
                            start: l.start,
                            end: start,
                        });
                    }
                    if l.end > end {
                        updated.push(PosixByteLock {
                            owner_id: l.owner_id,
                            pid: l.pid,
                            lock_type: l.lock_type,
                            start: end,
                            end: l.end,
                        });
                    }
                }
                if req.l_type != F_UNLCK {
                    updated.push(PosixByteLock {
                        owner_id,
                        pid: if is_ofd { -1 } else { caller_pid },
                        lock_type: req.l_type,
                        start,
                        end,
                    });
                }
                *locks = updated;
                if locks.is_empty() {
                    self.posix_locks.remove(&host_path);
                }
                Ok(None)
            }
            _ => Err(EINVAL),
        }
    }

    pub fn flock(&mut self, fd: i32, operation: u32) -> Result<(), i32> {
        let host_path = match &self.fds.get(&fd).ok_or(EBADF)?.entry {
            FdEntry::RegularFile { host_path, .. } | FdEntry::Directory { host_path, .. } => {
                host_path.clone()
            }
            FdEntry::FuseFile { virtual_path, .. }
            | FdEntry::FuseDirectory { virtual_path, .. } => virtual_path.clone(),
            _ => return Ok(()),
        };
        let op = operation & !LOCK_NB;
        match op {
            LOCK_UN => {
                if let Some(list) = self.flock_locks.get_mut(&host_path) {
                    list.retain(|e| e.fd != fd);
                    if list.is_empty() {
                        self.flock_locks.remove(&host_path);
                    }
                }
                Ok(())
            }
            LOCK_SH | LOCK_EX => {
                let exclusive = op == LOCK_EX;
                let list = self.flock_locks.entry(host_path).or_default();
                let conflict = list
                    .iter()
                    .any(|e| e.fd != fd && (exclusive || e.exclusive));
                if conflict {
                    return Err(EAGAIN);
                }
                if let Some(existing) = list.iter_mut().find(|e| e.fd == fd) {
                    existing.exclusive = exclusive;
                } else {
                    list.push(FlockEntry { fd, exclusive });
                }
                Ok(())
            }
            _ => Err(EINVAL),
        }
    }

    pub fn fionread(&self, fd: i32) -> Result<i32, i32> {
        let slot = self.fds.get(&fd).ok_or(EBADF)?;
        match &slot.entry {
            FdEntry::PipeRead(r) => Ok(r.readable_bytes().min(i32::MAX as usize) as i32),
            FdEntry::PipeWrite(w) => Ok(w.queued_bytes().min(i32::MAX as usize) as i32),
            FdEntry::UnixSocket(u) => Ok(u.readable_bytes().min(i32::MAX as usize) as i32),
            FdEntry::VirtSocket { sock_id, .. } => {
                if let Some(ref net) = self.virt_net {
                    let n = net.router.lock().unwrap().readable_bytes(**sock_id)?;
                    Ok(n.min(i32::MAX as usize) as i32)
                } else {
                    Err(ENOTTY)
                }
            }
            FdEntry::RegularFile { file, .. } => {
                let mut f = &**file;
                let pos = f.stream_position().unwrap_or(0);
                let len = file.metadata().map(|m| m.len()).unwrap_or(pos);
                Ok(len.saturating_sub(pos).min(i32::MAX as u64) as i32)
            }
            FdEntry::VirtualReadOnly { content, cursor, .. } => {
                Ok(content.len().saturating_sub(*cursor).min(i32::MAX as usize) as i32)
            }
            FdEntry::Stdin | FdEntry::VirtualDevNull => Ok(0),
            FdEntry::PathOnly { .. } => Err(EBADF),
            _ => Err(ENOTTY),
        }
    }

    pub fn set_cloexec(&mut self, fd: i32, cloexec: bool) -> Result<(), i32> {
        let slot = self.fds.get_mut(&fd).ok_or(EBADF)?;
        slot.cloexec = cloexec;
        Ok(())
    }

    pub fn set_nonblocking(&mut self, fd: i32, nonblocking: bool) -> Result<(), i32> {
        let slot = self.fds.get_mut(&fd).ok_or(EBADF)?;
        if nonblocking {
            slot.status_flags |= O_NONBLOCK;
        } else {
            slot.status_flags &= !O_NONBLOCK;
        }
        if let FdEntry::VirtSocket {
            nonblocking: nb, ..
        } = &mut slot.entry
        {
            *nb = nonblocking;
        }
        Ok(())
    }

    pub fn ioctl_char_dev(&mut self, fd: i32, req: u64, arg: u64) -> Option<Result<i64, i32>> {
        match &mut self.fds.get_mut(&fd)?.entry {
            FdEntry::VirtualCharDev { dev, .. } => Some(dev.ioctl(req, arg)),
            _ => None,
        }
    }

    pub fn read(&mut self, fd: i32, buf: &mut [u8]) -> Result<usize, i32> {
        // Handle virtual urandom without double-borrowing `self`.
        if matches!(
            self.fds.get(&fd).map(|s| &s.entry),
            Some(FdEntry::VirtualDevUrandom)
        ) {
            let mut i = 0;
            while i < buf.len() {
                let r = self.next_rand_u64().to_le_bytes();
                let take = (buf.len() - i).min(8);
                buf[i..i + take].copy_from_slice(&r[..take]);
                i += take;
            }
            return Ok(buf.len());
        }
        if matches!(
            self.fds.get(&fd).map(|s| &s.entry),
            Some(FdEntry::VirtualOomScoreAdj { .. })
        ) {
            let data = self.virt.read_oom_score_adj_bytes();
            let Some(FdSlot {
                entry: FdEntry::VirtualOomScoreAdj { cursor, .. },
                ..
            }) = self.fds.get_mut(&fd)
            else {
                return Err(EBADF);
            };
            if *cursor >= data.len() {
                return Ok(0);
            }
            let n = (data.len() - *cursor).min(buf.len());
            buf[..n].copy_from_slice(&data[*cursor..*cursor + n]);
            *cursor += n;
            return Ok(n);
        }

        // Handle virtual sockets cleanly without double-borrowing `self`.
        if let Some(FdSlot {
            entry:
                FdEntry::VirtSocket {
                    sock_id,
                    nonblocking,
                },
            ..
        }) = self.fds.get(&fd)
        {
            let sid = **sock_id;
            let nb = *nonblocking;
            let net = self.virt_net.as_ref().ok_or(EBADF)?;
            let (data, _) = net.recvfrom_wait(sid, buf.len(), nb)?;
            let n = data.len().min(buf.len());
            buf[..n].copy_from_slice(&data[..n]);
            return Ok(n);
        }

        let stdio_mode = self.stdio_mode;
        let slot = self.fds.get_mut(&fd).ok_or(EBADF)?;
        match &mut slot.entry {
            FdEntry::Stdin => match stdio_mode {
                StdioMode::InheritHost => io::stdin().read(buf).map_err(|e| errno::from_io_error(&e)),
                StdioMode::Capture => Ok(0),
            },
            FdEntry::RegularFile { file, .. } => {
                (&**file).read(buf).map_err(|e| errno::from_io_error(&e))
            }
            FdEntry::FuseFile {
                vfs,
                handle,
                offset,
                ..
            } => {
                let guard = handle.lock().unwrap();
                let h = guard.as_ref().ok_or(EBADF)?;
                let req_len = buf.len().min(u32::MAX as usize) as u32;
                let data = vfs.read(h, *offset, req_len).map_err(|e| e.to_errno())?;
                let n = data.len().min(buf.len());
                buf[..n].copy_from_slice(&data[..n]);
                *offset = offset.saturating_add(n as u64);
                Ok(n)
            }
            FdEntry::VirtualReadOnly {
                content, cursor, ..
            } => {
                if *cursor >= content.len() {
                    return Ok(0);
                }
                let n = (content.len() - *cursor).min(buf.len());
                buf[..n].copy_from_slice(&content[*cursor..*cursor + n]);
                *cursor += n;
                Ok(n)
            }
            FdEntry::VirtualDevNull => Ok(0),
            FdEntry::VirtualDevZero | FdEntry::VirtualDevFull => {
                buf.fill(0);
                Ok(buf.len())
            }
            FdEntry::VirtualCharDev { dev, .. } => dev.read(buf),
            FdEntry::MemFd {
                file,
                data,
                offset,
                ..
            } => {
                if let Some(ref f) = file {
                    let n = f
                        .read_at(buf, *offset)
                        .map_err(|e| errno::from_io_error(&e))?;
                    *offset = offset.saturating_add(n as u64);
                    Ok(n)
                } else {
                    let g = data.lock().unwrap();
                    let off = (*offset as usize).min(g.len());
                    let n = (g.len() - off).min(buf.len());
                    buf[..n].copy_from_slice(&g[off..off + n]);
                    *offset = offset.saturating_add(n as u64);
                    Ok(n)
                }
            }
            FdEntry::Directory { .. }
            | FdEntry::VirtualDirectory { .. }
            | FdEntry::FuseDirectory { .. } => Err(EISDIR),
            _ => Err(EBADF),
        }
    }

    pub fn write(&mut self, fd: i32, data: &[u8], cap_effective: u64) -> Result<usize, i32> {
        if let Some(FdSlot {
            entry: FdEntry::VirtualOomScoreAdj { writable, .. },
            ..
        }) = self.fds.get(&fd)
        {
            if !*writable {
                return Err(EBADF);
            }
            return self.virt.write_oom_score_adj(data, cap_effective);
        }

        if let Some(FdSlot {
            entry: FdEntry::VirtSocket { sock_id, .. },
            ..
        }) = self.fds.get(&fd)
        {
            let sid = **sock_id;
            let net = self.virt_net.as_ref().ok_or(EBADF)?;
            let n = net.router.lock().unwrap().send(sid, data)?;
            net.wake_all();
            return Ok(n);
        }

        let stdio_mode = self.stdio_mode;
        let mut modified_path: Option<PathBuf> = None;
        let slot_kind = self.fds.get(&fd).ok_or(EBADF)?;
        if matches!(slot_kind.entry, FdEntry::Stdout) {
            return match stdio_mode {
                StdioMode::InheritHost => {
                    let mut out = io::stdout().lock();
                    out.write(data).map_err(|e| errno::from_io_error(&e))
                }
                StdioMode::Capture => {
                    if let Some(ref f) = self.capture_stdout_file {
                        (&*f).write(data).map_err(|e| errno::from_io_error(&e))
                    } else {
                        self.captured_stdout.extend_from_slice(data);
                        Ok(data.len())
                    }
                }
            };
        }
        if matches!(slot_kind.entry, FdEntry::Stderr) {
            return match stdio_mode {
                StdioMode::InheritHost => {
                    let mut err = io::stderr().lock();
                    err.write(data).map_err(|e| errno::from_io_error(&e))
                }
                StdioMode::Capture => {
                    if let Some(ref f) = self.capture_stderr_file {
                        (&*f).write(data).map_err(|e| errno::from_io_error(&e))
                    } else {
                        self.captured_stderr.extend_from_slice(data);
                        Ok(data.len())
                    }
                }
            };
        }
        let res = match &mut self.fds.get_mut(&fd).ok_or(EBADF)?.entry {
            FdEntry::RegularFile {
                file,
                virtual_path,
                writable,
                ..
            } => {
                if !*writable {
                    return Err(EBADF);
                }
                let n = (&**file).write(data).map_err(|e| errno::from_io_error(&e))?;
                if n > 0 {
                    modified_path = Some(virtual_path.clone());
                }
                Ok(n)
            }
            FdEntry::FuseFile {
                vfs,
                handle,
                offset,
                writable,
                append,
                ..
            } => {
                if !*writable {
                    return Err(EBADF);
                }
                let guard = handle.lock().unwrap();
                let h = guard.as_ref().ok_or(EBADF)?;
                if *append {
                    if let Ok(attr) = vfs.getattr(h.ino, Some(h.fh)) {
                        *offset = attr.size;
                    }
                }
                let n = vfs.write(h, *offset, data).map_err(|e| e.to_errno())?;
                *offset = offset.saturating_add(n as u64);
                Ok(n)
            }
            FdEntry::VirtualDevNull | FdEntry::VirtualDevZero | FdEntry::VirtualDevUrandom => {
                Ok(data.len())
            }
            FdEntry::VirtualDevFull => Err(ENOSPC),
            FdEntry::VirtualCharDev { dev, .. } => dev.write(data),
            FdEntry::MemFd {
                file,
                data: mem_buf,
                offset,
                seals,
                ..
            } => {
                let s = *seals.lock().unwrap();
                if (s & (F_SEAL_WRITE | F_SEAL_FUTURE_WRITE)) != 0 {
                    return Err(EPERM);
                }
                let end_off = offset.saturating_add(data.len() as u64);
                if let Some(ref f) = file {
                    let cur_len = f.metadata().map(|m| m.len()).unwrap_or(0);
                    if (s & F_SEAL_GROW) != 0 && end_off > cur_len {
                        return Err(EPERM);
                    }
                    let n = f
                        .write_at(data, *offset)
                        .map_err(|e| errno::from_io_error(&e))?;
                    *offset = offset.saturating_add(n as u64);
                    Ok(n)
                } else {
                    let mut g = mem_buf.lock().unwrap();
                    if (s & F_SEAL_GROW) != 0 && end_off as usize > g.len() {
                        return Err(EPERM);
                    }
                    let start = *offset as usize;
                    let end = start.saturating_add(data.len());
                    if end > g.len() {
                        g.resize(end, 0);
                    }
                    g[start..end].copy_from_slice(data);
                    *offset = end as u64;
                    Ok(data.len())
                }
            }
            FdEntry::VirtualReadOnly { .. } => Err(EBADF),
            _ => Err(EBADF),
        };
        if let Some(vp) = modified_path {
            self.emit_inotify(&vp, IN_MODIFY, 0);
        }
        res
    }

    pub fn lseek(&mut self, fd: i32, offset: i64, whence: i32) -> Result<u64, i32> {
        let pos = match whence {
            SEEK_SET => {
                if offset < 0 {
                    return Err(EINVAL);
                }
                SeekFrom::Start(offset as u64)
            }
            SEEK_CUR => SeekFrom::Current(offset),
            SEEK_END => SeekFrom::End(offset),
            _ => return Err(EINVAL),
        };
        let oom_len = self.virt.read_oom_score_adj_bytes().len() as i64;
        match &mut self.fds.get_mut(&fd).ok_or(EBADF)?.entry {
            FdEntry::RegularFile { file, .. } => {
                (&**file).seek(pos).map_err(|e| errno::from_io_error(&e))
            }
            FdEntry::FuseFile {
                vfs,
                handle,
                offset: cur,
                ..
            } => {
                let guard = handle.lock().unwrap();
                let h = guard.as_ref().ok_or(EBADF)?;
                let new_pos = if h.is_passthrough() {
                    match whence {
                        SEEK_CUR => {
                            let target = (*cur as i64).checked_add(offset).ok_or(EINVAL)?;
                            if target < 0 {
                                return Err(EINVAL);
                            }
                            vfs.lseek(h, target, SEEK_SET as u32)
                                .map_err(|e| e.to_errno())?
                        }
                        SEEK_SET | SEEK_END => vfs
                            .lseek(h, offset, whence as u32)
                            .map_err(|e| e.to_errno())?,
                        _ => return Err(EINVAL),
                    }
                } else {
                    let file_len = if whence == SEEK_END {
                        vfs.getattr(h.ino, Some(h.fh))
                            .map_err(|e| e.to_errno())?
                            .size as i64
                    } else {
                        0
                    };
                    seek_cursor(*cur as i64, file_len, offset, whence)?
                };
                *cur = new_pos;
                Ok(new_pos)
            }
            FdEntry::VirtualReadOnly {
                content, cursor, ..
            } => {
                let new_pos = seek_cursor(*cursor as i64, content.len() as i64, offset, whence)?;
                *cursor = new_pos as usize;
                Ok(new_pos)
            }
            FdEntry::VirtualOomScoreAdj { cursor, .. } => {
                let new_pos = seek_cursor(*cursor as i64, oom_len, offset, whence)?;
                *cursor = new_pos as usize;
                Ok(new_pos)
            }
            FdEntry::MemFd {
                file,
                data,
                offset: cur,
                ..
            } => {
                let len = if let Some(ref f) = file {
                    f.metadata().map(|m| m.len()).unwrap_or(0) as i64
                } else {
                    data.lock().unwrap().len() as i64
                };
                let new_pos = seek_cursor(*cur as i64, len, offset, whence)?;
                *cur = new_pos;
                Ok(new_pos)
            }
            FdEntry::VirtualDevNull
            | FdEntry::VirtualDevZero
            | FdEntry::VirtualDevUrandom
            | FdEntry::VirtualDevFull => Ok(0),
            FdEntry::Stdin
            | FdEntry::Stdout
            | FdEntry::Stderr
            | FdEntry::VirtSocket { .. }
            | FdEntry::PipeRead(_)
            | FdEntry::PipeWrite(_)
            | FdEntry::EventFd(_)
            | FdEntry::TimerFd(_)
            | FdEntry::SignalFd(_)
            | FdEntry::UnixSocket(_)
            | FdEntry::Inotify(_)
            | FdEntry::Epoll(_)
            | FdEntry::PidFd(_) => Err(ESPIPE),
            _ => Err(EBADF),
        }
    }

    pub fn read_file_at(&mut self, fd: i32, offset: u64, len: usize) -> Result<Vec<u8>, i32> {
        let slot = self.fds.get_mut(&fd).ok_or(EBADF)?;
        if (slot.status_flags & O_PATH) != 0 || (slot.status_flags & O_ACCMODE) == O_WRONLY {
            return Err(EBADF);
        }
        match &mut slot.entry {
            FdEntry::RegularFile { file, .. } => {
                use std::os::unix::fs::FileExt;
                let file_len = file.metadata().map(|m| m.len()).unwrap_or(u64::MAX);
                let avail = file_len.saturating_sub(offset) as usize;
                let to_read = len.min(avail);
                let mut buf = vec![0u8; to_read];
                let mut total = 0usize;
                while total < to_read {
                    match file.read_at(&mut buf[total..], offset.saturating_add(total as u64)) {
                        Ok(0) => break,
                        Ok(n) => total += n,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e) => return Err(errno::from_io_error(&e)),
                    }
                }
                buf.truncate(total);
                Ok(buf)
            }
            FdEntry::FuseFile { vfs, handle, .. } => {
                let guard = handle.lock().unwrap();
                let h = guard.as_ref().ok_or(EBADF)?;
                let req_len = len.min(u32::MAX as usize) as u32;
                vfs.read(h, offset, req_len).map_err(|e| e.to_errno())
            }
            FdEntry::VirtualReadOnly { content, .. } => {
                let start = (offset as usize).min(content.len());
                let end = start.saturating_add(len).min(content.len());
                Ok(content[start..end].to_vec())
            }
            FdEntry::MemFd { file, data, .. } => {
                if let Some(ref f) = file {
                    let file_len = f.metadata().map(|m| m.len()).unwrap_or(0);
                    let avail = file_len.saturating_sub(offset) as usize;
                    let to_read = len.min(avail);
                    let mut buf = vec![0u8; to_read];
                    let mut total = 0usize;
                    while total < to_read {
                        match f.read_at(&mut buf[total..], offset.saturating_add(total as u64)) {
                            Ok(0) => break,
                            Ok(n) => total += n,
                            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                            Err(e) => return Err(errno::from_io_error(&e)),
                        }
                    }
                    buf.truncate(total);
                    Ok(buf)
                } else {
                    let g = data.lock().unwrap();
                    let start = (offset as usize).min(g.len());
                    let end = start.saturating_add(len).min(g.len());
                    Ok(g[start..end].to_vec())
                }
            }
            FdEntry::Directory { .. }
            | FdEntry::VirtualDirectory { .. }
            | FdEntry::FuseDirectory { .. } => Err(EISDIR),
            FdEntry::PipeRead(_)
            | FdEntry::PipeWrite(_)
            | FdEntry::UnixSocket(_)
            | FdEntry::VirtSocket { .. }
            | FdEntry::Stdin
            | FdEntry::Stdout
            | FdEntry::Stderr => Err(ESPIPE),
            _ => Err(EBADF),
        }
    }

    pub fn write_file_at(&mut self, fd: i32, offset: u64, data: &[u8]) -> Result<usize, i32> {
        match &mut self.fds.get_mut(&fd).ok_or(EBADF)?.entry {
            FdEntry::RegularFile { file, writable, .. } => {
                if !*writable {
                    return Err(EBADF);
                }
                let mut f = &**file;
                let saved = f.stream_position().map_err(|e| errno::from_io_error(&e))?;
                f.seek(SeekFrom::Start(offset))
                    .map_err(|e| errno::from_io_error(&e))?;
                let res = f.write(data).map_err(|e| errno::from_io_error(&e));
                let _ = f.seek(SeekFrom::Start(saved));
                res
            }
            FdEntry::FuseFile {
                vfs,
                handle,
                writable,
                ..
            } => {
                if !*writable {
                    return Err(EBADF);
                }
                let guard = handle.lock().unwrap();
                let h = guard.as_ref().ok_or(EBADF)?;
                vfs.write(h, offset, data).map_err(|e| e.to_errno())
            }
            FdEntry::MemFd {
                file,
                data: mem_buf,
                seals,
                ..
            } => {
                let s = *seals.lock().unwrap();
                if (s & (F_SEAL_WRITE | F_SEAL_FUTURE_WRITE)) != 0 {
                    return Err(EPERM);
                }
                let end_off = offset.saturating_add(data.len() as u64);
                if let Some(ref f) = file {
                    let cur_len = f.metadata().map(|m| m.len()).unwrap_or(0);
                    if (s & F_SEAL_GROW) != 0 && end_off > cur_len {
                        return Err(EPERM);
                    }
                    f.write_at(data, offset).map_err(|e| errno::from_io_error(&e))
                } else {
                    let mut g = mem_buf.lock().unwrap();
                    if (s & F_SEAL_GROW) != 0 && end_off as usize > g.len() {
                        return Err(EPERM);
                    }
                    let start = offset as usize;
                    let end = start.saturating_add(data.len());
                    if end > g.len() {
                        g.resize(end, 0);
                    }
                    g[start..end].copy_from_slice(data);
                    Ok(data.len())
                }
            }
            FdEntry::PipeRead(_)
            | FdEntry::PipeWrite(_)
            | FdEntry::UnixSocket(_)
            | FdEntry::VirtSocket { .. }
            | FdEntry::Stdin
            | FdEntry::Stdout
            | FdEntry::Stderr => Err(ESPIPE),
            _ => Err(EBADF),
        }
    }

    pub fn fstat(&self, fd: i32) -> Result<LinuxStat, i32> {
        match &self.fds.get(&fd).ok_or(EBADF)?.entry {
            FdEntry::Stdin | FdEntry::Stdout | FdEntry::Stderr => Ok(LinuxStat {
                st_mode: 0o020666, // S_IFCHR
                st_blksize: 4096,
                ..Default::default()
            }),
            FdEntry::RegularFile { file, .. } => {
                let meta = file.metadata().map_err(|e| errno::from_io_error(&e))?;
                Ok(meta_to_linux_stat(&meta))
            }
            FdEntry::Directory { host_path, .. } => {
                let meta = std::fs::metadata(host_path).map_err(|e| errno::from_io_error(&e))?;
                Ok(meta_to_linux_stat(&meta))
            }
            FdEntry::PathOnly {
                host_path,
                nofollow,
                ..
            } => {
                let meta = if *nofollow {
                    std::fs::symlink_metadata(host_path)
                } else {
                    std::fs::metadata(host_path)
                }
                .map_err(|e| errno::from_io_error(&e))?;
                Ok(meta_to_linux_stat(&meta))
            }
            FdEntry::VirtualReadOnly { content, .. } => Ok(LinuxStat {
                st_dev: 4,
                st_ino: 1000,
                st_nlink: 1,
                st_mode: 0o100444,
                st_size: content.len() as i64,
                st_blksize: 4096,
                ..Default::default()
            }),
            FdEntry::VirtualOomScoreAdj { .. } => Ok(LinuxStat {
                st_dev: 4,
                st_ino: 114,
                st_nlink: 1,
                st_mode: 0o100644,
                st_size: self.virt.read_oom_score_adj_bytes().len() as i64,
                st_blksize: 4096,
                ..Default::default()
            }),
            FdEntry::VirtualDirectory { .. } => Ok(LinuxStat {
                st_dev: 4,
                st_ino: 100,
                st_nlink: 2,
                st_mode: 0o040555,
                st_blksize: 4096,
                ..Default::default()
            }),
            FdEntry::VirtualDevNull => Ok(stat_for_virtual_target(&VirtualTarget::DevNull, &self.virt)),
            FdEntry::VirtualDevZero => Ok(stat_for_virtual_target(&VirtualTarget::DevZero, &self.virt)),
            FdEntry::VirtualDevUrandom => {
                Ok(stat_for_virtual_target(&VirtualTarget::DevUrandom, &self.virt))
            }
            FdEntry::VirtualDevFull => Ok(stat_for_virtual_target(&VirtualTarget::DevFull, &self.virt)),
            FdEntry::VirtualCharDev { .. } => Ok(LinuxStat {
                st_dev: 5,
                st_ino: 310,
                st_nlink: 1,
                st_mode: 0o020666,
                st_rdev: (10 << 8) | 229,
                st_blksize: 4096,
                ..Default::default()
            }),
            FdEntry::FuseFile { vfs, handle, .. } => {
                let guard = handle.lock().unwrap();
                let h = guard.as_ref().ok_or(EBADF)?;
                let attr = vfs.getattr(h.ino, Some(h.fh)).map_err(|e| e.to_errno())?;
                Ok(fuse_attr_to_linux_stat(&attr))
            }
            FdEntry::FuseDirectory { vfs, handle, .. } => {
                let guard = handle.lock().unwrap();
                let h = guard.as_ref().ok_or(EBADF)?;
                let attr = vfs.getattr(h.ino, Some(h.fh)).map_err(|e| e.to_errno())?;
                Ok(fuse_attr_to_linux_stat(&attr))
            }
            FdEntry::MemFd { file, data, .. } => {
                let size = if let Some(ref f) = file {
                    f.metadata().map(|m| m.len()).unwrap_or(0)
                } else {
                    data.lock().unwrap().len() as u64
                };
                Ok(LinuxStat {
                    st_dev: 6,
                    st_ino: 20_000 + fd as u64,
                    st_nlink: 1,
                    st_mode: 0o100777,
                    st_size: size as i64,
                    st_blksize: 4096,
                    st_blocks: ((size + 511) / 512) as i64,
                    ..Default::default()
                })
            }
            FdEntry::PidFd(_) => Ok(LinuxStat {
                st_mode: 0o000600,
                st_blksize: 4096,
                ..Default::default()
            }),
            FdEntry::VirtSocket { sock_id, .. } => Ok(LinuxStat {
                st_dev: 6,
                st_ino: 10000 + **sock_id,
                st_nlink: 1,
                st_mode: 0o140777, // S_IFSOCK | 0777
                st_blksize: 4096,
                ..Default::default()
            }),
            FdEntry::PipeRead(r) => Ok(LinuxStat {
                st_dev: 7,
                st_ino: r.ino(),
                st_nlink: 1,
                st_mode: 0o010600, // S_IFIFO | 0600
                st_blksize: 4096,
                ..Default::default()
            }),
            FdEntry::PipeWrite(w) => Ok(LinuxStat {
                st_dev: 7,
                st_ino: w.ino(),
                st_nlink: 1,
                st_mode: 0o010600, // S_IFIFO | 0600
                st_blksize: 4096,
                ..Default::default()
            }),
            FdEntry::UnixSocket(_) => Ok(LinuxStat {
                st_dev: 6,
                st_ino: 30000 + fd as u64,
                st_nlink: 1,
                st_mode: 0o140777, // S_IFSOCK | 0777
                st_blksize: 4096,
                ..Default::default()
            }),
            FdEntry::EventFd(_)
            | FdEntry::TimerFd(_)
            | FdEntry::SignalFd(_)
            | FdEntry::Inotify(_)
            | FdEntry::Epoll(_) => Ok(LinuxStat {
                st_dev: 8,
                st_ino: 40000 + fd as u64,
                st_nlink: 1,
                st_mode: 0o000600, // anon_inode
                st_blksize: 4096,
                ..Default::default()
            }),
            _ => Err(EBADF),
        }
    }

    pub fn stat_path_ex(
        &self,
        dirfd: i32,
        raw_path: &str,
        nofollow: bool,
        proc_snap: &ProcSnapshot,
    ) -> Result<LinuxStat, i32> {
        let vpath = self.normalize_at(dirfd, raw_path)?;
        if let Some(vt) = lookup_virtual_path(&vpath, proc_snap, &self.virt) {
            if let VirtualTarget::Denied(err) = vt {
                return Err(err);
            }
            if !nofollow {
                if let VirtualTarget::Symlink(ref sym) = vt {
                    if vpath == Path::new("/proc/self") {
                        let target_path = format!("/proc/{sym}");
                        return self.stat_path_ex(AT_FDCWD, &target_path, false, proc_snap);
                    }
                    return self.stat_path_ex(AT_FDCWD, sym, false, proc_snap);
                }
                if let VirtualTarget::FdLink { fd, .. } = vt {
                    return self.fstat(fd);
                }
            }
            return Ok(stat_for_virtual_target(&vt, &self.virt));
        }

        if let Some((vfs, rel)) = self.resolve_fuse_mount(&vpath) {
            let _ = vfs
                .wait_for_session(FUSE_INIT_WAIT_TIMEOUT)
                .map_err(|e| e.to_errno())?;
            let entry = vfs.lookup_path(&rel).map_err(|e| e.to_errno())?;
            return Ok(fuse_attr_to_linux_stat(&entry.attr));
        }

        let (_vpath, host_path, _) = self.resolve_vpath(&vpath, nofollow)?;
        let meta = if nofollow {
            std::fs::symlink_metadata(&host_path)
        } else {
            std::fs::metadata(&host_path)
        }
        .map_err(|e| errno::from_io_error(&e))?;
        Ok(meta_to_linux_stat(&meta))
    }

    pub fn statfs_path(
        &self,
        dirfd: i32,
        raw_path: &str,
        proc_snap: &ProcSnapshot,
    ) -> Result<LinuxStatfs, i32> {
        let vpath = self.normalize_at(dirfd, raw_path)?;
        if let Some((vfs, rel)) = self.resolve_fuse_mount(&vpath) {
            let _ = vfs
                .wait_for_session(FUSE_INIT_WAIT_TIMEOUT)
                .map_err(|e| e.to_errno())?;
            let ino = if rel == "/" || rel.is_empty() {
                FUSE_ROOT_ID
            } else {
                vfs.lookup_path(&rel).map_err(|e| e.to_errno())?.nodeid
            };
            return fuse_statfs_to_linux(&vfs, ino);
        }
        self.stat_path_ex(dirfd, raw_path, false, proc_snap)?;
        Ok(LinuxStatfs::hypercage_default())
    }

    pub fn fstatfs(&self, fd: i32) -> Result<LinuxStatfs, i32> {
        let slot = self.fds.get(&fd).ok_or(EBADF)?;
        match &slot.entry {
            FdEntry::FuseFile { vfs, handle, .. } => {
                let ino = handle.lock().unwrap().as_ref().ok_or(EBADF)?.ino;
                fuse_statfs_to_linux(vfs, ino)
            }
            FdEntry::FuseDirectory { vfs, handle, .. } => {
                let ino = handle.lock().unwrap().as_ref().ok_or(EBADF)?.ino;
                fuse_statfs_to_linux(vfs, ino)
            }
            _ => Ok(LinuxStatfs::hypercage_default()),
        }
    }

    pub fn readlink(
        &self,
        dirfd: i32,
        raw_path: &str,
        proc_snap: &ProcSnapshot,
    ) -> Result<String, i32> {
        if raw_path.is_empty() {
            if dirfd == AT_FDCWD {
                return Err(ENOENT);
            }
            let slot = self.fds.get(&dirfd).ok_or(EBADF)?;
            return match &slot.entry {
                FdEntry::PathOnly { host_path, .. } => {
                    let link =
                        std::fs::read_link(host_path).map_err(|e| errno::from_io_error(&e))?;
                    Ok(link.to_string_lossy().into_owned())
                }
                _ => Err(EINVAL),
            };
        }
        let vpath = self.normalize_at(dirfd, raw_path)?;
        if let Some(vt) = lookup_virtual_path(&vpath, proc_snap, &self.virt) {
            return match vt {
                VirtualTarget::Symlink(target) | VirtualTarget::FdLink { target, .. } => Ok(target),
                VirtualTarget::Denied(err) => Err(err),
                _ => Err(EINVAL),
            };
        }
        if let Some((vfs, rel)) = self.resolve_fuse_mount(&vpath) {
            let _ = vfs
                .wait_for_session(FUSE_INIT_WAIT_TIMEOUT)
                .map_err(|e| e.to_errno())?;
            let entry = vfs.lookup_path(&rel).map_err(|e| e.to_errno())?;
            return vfs.readlink(entry.nodeid).map_err(|e| e.to_errno());
        }
        let (_vpath, host_path, _) = self.resolve_vpath(&vpath, true)?;
        let link = std::fs::read_link(&host_path).map_err(|e| errno::from_io_error(&e))?;
        Ok(link.to_string_lossy().into_owned())
    }

    pub fn chdir(&mut self, raw_path: &str, proc_snap: &ProcSnapshot) -> Result<(), i32> {
        let vpath = self.normalize_at(AT_FDCWD, raw_path)?;
        self.capability_policy.check_path(&vpath)?;
        if let Some(VirtualTarget::Directory(_)) = lookup_virtual_path(&vpath, proc_snap, &self.virt)
        {
            self.cwd = vpath;
            return Ok(());
        }
        if let Some((vfs, rel)) = self.resolve_fuse_mount(&vpath) {
            let _ = vfs
                .wait_for_session(FUSE_INIT_WAIT_TIMEOUT)
                .map_err(|e| e.to_errno())?;
            let entry = vfs.lookup_path(&rel).map_err(|e| e.to_errno())?;
            if (entry.attr.mode & 0o170000) != 0o040000 {
                return Err(ENOTDIR);
            }
            self.cwd = vpath;
            return Ok(());
        }
        let (vpath, host_path, _) = self.resolve_vpath(&vpath, false)?;
        let meta = std::fs::metadata(&host_path).map_err(|e| errno::from_io_error(&e))?;
        if !meta.is_dir() {
            return Err(ENOTDIR);
        }
        // Resolve symlinked directories to their canonical virtual path (Linux `getcwd` semantics).
        let final_vpath = if let Ok(canon_host) = std::fs::canonicalize(&host_path) {
            if self.root_dir == Path::new("/") {
                canon_host
            } else if let Ok(rel) = canon_host.strip_prefix(&self.root_dir) {
                Path::new("/").join(rel)
            } else {
                vpath
            }
        } else {
            vpath
        };
        self.cwd = final_vpath;
        Ok(())
    }

    pub fn fchdir(&mut self, fd: i32) -> Result<(), i32> {
        let vpath = match self.fds.get(&fd).map(|s| &s.entry) {
            Some(FdEntry::Directory { virtual_path, .. })
            | Some(FdEntry::VirtualDirectory { virtual_path, .. })
            | Some(FdEntry::FuseDirectory { virtual_path, .. }) => virtual_path.clone(),
            Some(FdEntry::PathOnly {
                virtual_path,
                host_path,
                ..
            }) => {
                let meta = std::fs::metadata(host_path).map_err(|e| errno::from_io_error(&e))?;
                if !meta.is_dir() {
                    return Err(ENOTDIR);
                }
                virtual_path.clone()
            }
            Some(_) => return Err(ENOTDIR),
            None => return Err(EBADF),
        };
        self.cwd = vpath;
        Ok(())
    }

    pub fn access(
        &self,
        dirfd: i32,
        raw_path: &str,
        mode: i32,
        proc_snap: &ProcSnapshot,
    ) -> Result<(), i32> {
        if (mode & !(R_OK | W_OK | X_OK)) != 0 {
            return Err(EINVAL);
        }
        let vpath = self.normalize_at(dirfd, raw_path)?;
        self.capability_policy.check_path(&vpath)?;
        let st = self.stat_path_ex(dirfd, raw_path, false, proc_snap)?;
        if mode == 0 {
            return Ok(());
        }
        let mut req_ll = 0u64;
        if (mode & R_OK) != 0 {
            req_ll |= LANDLOCK_ACCESS_FS_READ_FILE;
        }
        if (mode & W_OK) != 0 {
            req_ll |= LANDLOCK_ACCESS_FS_WRITE_FILE;
            if let Ok((_, _, writable)) = self.resolve_vpath(&vpath, false) {
                if !writable {
                    return Err(EROFS);
                }
            }
        }
        if (mode & X_OK) != 0 {
            req_ll |= LANDLOCK_ACCESS_FS_EXECUTE;
            let file_type = st.st_mode & 0o170000;
            if file_type != 0o040000 && (st.st_mode & 0o111) == 0 {
                return Err(EACCES);
            }
        }
        if req_ll != 0 {
            self.check_landlock(&vpath, req_ll)?;
        }
        Ok(())
    }

    pub fn fchmod(&mut self, fd: i32, mode: u32) -> Result<(), i32> {
        let (vpath, host_path) = match self.fds.get(&fd).map(|s| &s.entry) {
            Some(FdEntry::RegularFile {
                virtual_path,
                host_path,
                writable,
                ..
            }) => {
                if !*writable {
                    // On Linux fchmod works on O_RDONLY fds if mount is writable; check mount.
                    let (_, _, mount_w) = self.resolve_vpath(virtual_path, false)?;
                    if !mount_w {
                        return Err(EROFS);
                    }
                }
                (virtual_path.clone(), host_path.clone())
            }
            Some(FdEntry::Directory {
                virtual_path,
                host_path,
                ..
            }) => {
                let (_, _, mount_w) = self.resolve_vpath(virtual_path, false)?;
                if !mount_w {
                    return Err(EROFS);
                }
                (virtual_path.clone(), host_path.clone())
            }
            Some(FdEntry::PathOnly { .. }) => return Err(EBADF),
            Some(_) => return Err(EINVAL),
            None => return Err(EBADF),
        };
        self.check_landlock(&vpath, LANDLOCK_ACCESS_FS_WRITE_FILE)?;
        std::fs::set_permissions(&host_path, std::fs::Permissions::from_mode(mode & 0o7777))
            .map_err(|e| errno::from_io_error(&e))?;
        self.emit_inotify(&vpath, IN_ATTRIB, 0);
        Ok(())
    }

    pub fn fchmodat(
        &mut self,
        dirfd: i32,
        raw_path: &str,
        mode: u32,
        flags: i32,
    ) -> Result<(), i32> {
        let nofollow = (flags & AT_SYMLINK_NOFOLLOW) != 0;
        let vpath = self.normalize_at(dirfd, raw_path)?;
        self.check_landlock(&vpath, LANDLOCK_ACCESS_FS_WRITE_FILE)?;
        let (_vpath, host_path, writable) = self.resolve_vpath(&vpath, nofollow)?;
        if !writable {
            return Err(EROFS);
        }
        if nofollow {
            let meta =
                std::fs::symlink_metadata(&host_path).map_err(|e| errno::from_io_error(&e))?;
            if meta.file_type().is_symlink() {
                return Err(EOPNOTSUPP);
            }
        }
        std::fs::set_permissions(&host_path, std::fs::Permissions::from_mode(mode & 0o7777))
            .map_err(|e| errno::from_io_error(&e))?;
        self.emit_inotify(&vpath, IN_ATTRIB, 0);
        Ok(())
    }

    pub fn truncate_path(&mut self, dirfd: i32, raw_path: &str, length: u64) -> Result<(), i32> {
        let vpath = self.normalize_at(dirfd, raw_path)?;
        self.check_landlock(&vpath, LANDLOCK_ACCESS_FS_TRUNCATE)?;
        let (_vpath, host_path, writable) = self.resolve_vpath(&vpath, false)?;
        if !writable {
            return Err(EROFS);
        }
        let f = OpenOptions::new()
            .write(true)
            .open(&host_path)
            .map_err(|e| errno::from_io_error(&e))?;
        f.set_len(length).map_err(|e| errno::from_io_error(&e))
    }

    pub fn utimensat(
        &mut self,
        dirfd: i32,
        raw_path: Option<&str>,
        atime: Option<SystemTime>,
        mtime: Option<SystemTime>,
        nofollow: bool,
    ) -> Result<(), i32> {
        let mut times = FileTimes::new();
        if let Some(a) = atime {
            times = times.set_accessed(a);
        }
        if let Some(m) = mtime {
            times = times.set_modified(m);
        }
        if let Some(path) = raw_path {
            let vpath = self.normalize_at(dirfd, path)?;
            self.check_landlock(&vpath, LANDLOCK_ACCESS_FS_WRITE_FILE)?;
            let (_vpath, host_path, writable) = self.resolve_vpath(&vpath, nofollow)?;
            if !writable {
                return Err(EROFS);
            }
            if nofollow {
                let meta =
                    std::fs::symlink_metadata(&host_path).map_err(|e| errno::from_io_error(&e))?;
                if meta.file_type().is_symlink() {
                    return Ok(());
                }
            }
            let f = OpenOptions::new()
                .write(true)
                .open(&host_path)
                .or_else(|_| OpenOptions::new().read(true).open(&host_path))
                .map_err(|e| errno::from_io_error(&e))?;
            f.set_times(times).map_err(|e| errno::from_io_error(&e))
        } else {
            let (vpath, file_opt, host_path) = match self.fds.get(&dirfd).map(|s| &s.entry) {
                Some(FdEntry::RegularFile {
                    file,
                    virtual_path,
                    host_path,
                    ..
                }) => (virtual_path.clone(), Some(Arc::clone(file)), host_path.clone()),
                Some(FdEntry::Directory {
                    virtual_path,
                    host_path,
                    ..
                }) => (virtual_path.clone(), None, host_path.clone()),
                Some(_) => return Err(EINVAL),
                None => return Err(EBADF),
            };
            self.check_landlock(&vpath, LANDLOCK_ACCESS_FS_WRITE_FILE)?;
            let (_, _, writable) = self.resolve_vpath(&vpath, false)?;
            if !writable {
                return Err(EROFS);
            }
            if let Some(file) = file_opt {
                file.set_times(times).map_err(|e| errno::from_io_error(&e))
            } else {
                let f = OpenOptions::new()
                    .read(true)
                    .open(&host_path)
                    .map_err(|e| errno::from_io_error(&e))?;
                f.set_times(times).map_err(|e| errno::from_io_error(&e))
            }
        }
    }

    pub fn is_unix_socket(&self, fd: i32) -> bool {
        matches!(self.fds.get(&fd).map(|s| &s.entry), Some(FdEntry::UnixSocket(_)))
    }

    pub fn unix_socket_is_dgram(&self, fd: i32) -> Option<bool> {
        match self.fds.get(&fd).map(|s| &s.entry) {
            Some(FdEntry::UnixSocket(u)) => Some(u.is_dgram()),
            _ => None,
        }
    }

    /// Narrow the virtual root to `subpath` inside the current jail and return
    /// the canonical host path rule for co-permission dropping.
    pub fn chroot(&mut self, raw_path: &str) -> Result<FsPathRule, i32> {
        let (_vpath, host_path, writable) = self.resolve(AT_FDCWD, raw_path)?;
        let meta = std::fs::metadata(&host_path).map_err(|e| errno::from_io_error(&e))?;
        if !meta.is_dir() {
            return Err(ENOTDIR);
        }
        self.root_dir = host_path.clone();
        self.root_writable = self.root_writable && writable;
        self.cwd = PathBuf::from("/");
        let allowed_access = if self.root_writable {
            LANDLOCK_ACCESS_FS_ALL_READ | LANDLOCK_ACCESS_FS_ALL_WRITE | LANDLOCK_ACCESS_FS_EXECUTE
        } else {
            LANDLOCK_ACCESS_FS_ALL_READ | LANDLOCK_ACCESS_FS_EXECUTE
        };
        Ok(FsPathRule {
            host_path,
            allowed_access,
        })
    }

    pub fn getdents64(&mut self, fd: i32, max_bytes: usize) -> Result<Vec<u8>, i32> {
        let slot = self.fds.get_mut(&fd).ok_or(EBADF)?;
        match &mut slot.entry {
            FdEntry::VirtualDirectory {
                entries, cursor, ..
            } => encode_dirents(entries, cursor, max_bytes),
            FdEntry::Directory {
                host_path,
                entries,
                cursor,
                ..
            } => {
                if entries.is_none() {
                    let mut list =
                        vec![(1u64, 4u8, ".".to_string()), (1u64, 4u8, "..".to_string())];
                    let rd =
                        std::fs::read_dir(&*host_path).map_err(|e| errno::from_io_error(&e))?;
                    for item in rd.flatten() {
                        let name = item.file_name().to_string_lossy().into_owned();
                        let (ino, dtype) = match item.metadata() {
                            Ok(m) => {
                                let dt = if m.is_dir() {
                                    4
                                } else if m.is_file() {
                                    8
                                } else if m.file_type().is_symlink() {
                                    10
                                } else {
                                    0
                                };
                                (m.ino(), dt)
                            }
                            Err(_) => (2, 0),
                        };
                        list.push((ino, dtype, name));
                    }
                    *entries = Some(list);
                }
                let list = entries.as_ref().unwrap();
                encode_dirents(list, cursor, max_bytes)
            }
            FdEntry::FuseDirectory {
                vfs,
                handle,
                entries,
                cursor,
                ..
            } => {
                if entries.is_none() {
                    let guard = handle.lock().unwrap();
                    let h = guard.as_ref().ok_or(EBADF)?;
                    let mut list = Vec::new();
                    let mut cookie = 0u64;
                    loop {
                        let batch = vfs.readdir(h, cookie, 16384).map_err(|e| e.to_errno())?;
                        if batch.is_empty() {
                            break;
                        }
                        let mut next_cookie = cookie;
                        for d in batch {
                            if d.off > next_cookie {
                                next_cookie = d.off;
                            }
                            list.push((d.ino, d.entry_type as u8, d.name));
                        }
                        if next_cookie <= cookie {
                            break;
                        }
                        cookie = next_cookie;
                    }
                    *entries = Some(list);
                }
                let list = entries.as_ref().unwrap();
                encode_dirents(list, cursor, max_bytes)
            }
            _ => Err(ENOTDIR),
        }
    }

    pub fn mkdirat(
        &mut self,
        dirfd: i32,
        raw_path: &str,
        mode: u32,
        umask: u32,
    ) -> Result<(), i32> {
        let vpath = self.normalize_at(dirfd, raw_path)?;
        self.check_landlock(&vpath, LANDLOCK_ACCESS_FS_MAKE_DIR)?;
        if let Some((vfs, rel)) = self.resolve_fuse_mount(&vpath) {
            let _ = vfs
                .wait_for_session(FUSE_INIT_WAIT_TIMEOUT)
                .map_err(|e| e.to_errno())?;
            let (parent_rel, leaf) = split_fuse_parent(&rel).ok_or(EEXIST)?;
            let parent = vfs.lookup_path(parent_rel).map_err(|e| e.to_errno())?;
            vfs.mkdir(parent.nodeid, leaf, mode, umask)
                .map_err(|e| e.to_errno())?;
            return Ok(());
        }
        let (_vpath, host_path, writable) = self.resolve_vpath(&vpath, true)?;
        if !writable {
            return Err(EROFS);
        }
        let final_mode = (mode & 0o7777) & !umask;
        DirBuilder::new()
            .mode(final_mode)
            .create(&host_path)
            .map_err(|e| errno::from_io_error(&e))?;
        let _ = std::fs::set_permissions(&host_path, Permissions::from_mode(final_mode));
        self.emit_inotify(&vpath, IN_CREATE | IN_ISDIR, 0);
        Ok(())
    }

    pub fn prepare_mknodat(
        &mut self,
        dirfd: i32,
        raw_path: &str,
        mode: u32,
        umask: u32,
    ) -> Result<Option<(PathBuf, u32)>, i32> {
        let vpath = self.normalize_at(dirfd, raw_path)?;
        let ftype = mode & S_IFMT;
        let final_mode = (mode & 0o7777) & !umask;
        match ftype {
            0 | S_IFREG => {
                self.check_landlock(&vpath, LANDLOCK_ACCESS_FS_MAKE_REG)?;
                let (_vpath, host_path, writable) = self.resolve_vpath(&vpath, true)?;
                if !writable {
                    return Err(EROFS);
                }
                OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(final_mode)
                    .open(&host_path)
                    .map_err(|e| {
                        if e.kind() == io::ErrorKind::AlreadyExists {
                            EEXIST
                        } else {
                            errno::from_io_error(&e)
                        }
                    })?;
                let _ = std::fs::set_permissions(&host_path, Permissions::from_mode(final_mode));
                self.emit_inotify(&vpath, IN_CREATE, 0);
                Ok(None)
            }
            S_IFIFO => {
                self.check_landlock(&vpath, LANDLOCK_ACCESS_FS_MAKE_FIFO)?;
                let (_vpath, host_path, writable) = self.resolve_vpath(&vpath, true)?;
                if !writable {
                    return Err(EROFS);
                }
                if host_path.symlink_metadata().is_ok() {
                    return Err(EEXIST);
                }
                if let Some(parent) = host_path.parent() {
                    if !parent.as_os_str().is_empty() && !parent.exists() {
                        return Err(ENOENT);
                    }
                }
                self.emit_inotify(&vpath, IN_CREATE, 0);
                Ok(Some((host_path, final_mode)))
            }
            S_IFCHR | S_IFBLK => Err(EPERM),
            _ => Err(EINVAL),
        }
    }

    pub fn unlinkat(&mut self, dirfd: i32, raw_path: &str, flags: i32) -> Result<(), i32> {
        if (flags & !AT_REMOVEDIR) != 0 {
            return Err(EINVAL);
        }
        let vpath = self.normalize_at(dirfd, raw_path)?;
        let is_rmdir = (flags & AT_REMOVEDIR) != 0;
        let req = if is_rmdir {
            LANDLOCK_ACCESS_FS_REMOVE_DIR
        } else {
            LANDLOCK_ACCESS_FS_REMOVE_FILE
        };
        self.check_landlock(&vpath, req)?;

        if let Some((vfs, rel)) = self.resolve_fuse_mount(&vpath) {
            let _ = vfs
                .wait_for_session(FUSE_INIT_WAIT_TIMEOUT)
                .map_err(|e| e.to_errno())?;
            let (parent_rel, leaf) = split_fuse_parent(&rel).ok_or(EINVAL)?;
            let parent = vfs.lookup_path(parent_rel).map_err(|e| e.to_errno())?;
            if is_rmdir {
                vfs.rmdir(parent.nodeid, leaf).map_err(|e| e.to_errno())
            } else {
                vfs.unlink(parent.nodeid, leaf).map_err(|e| e.to_errno())
            }?;
            return Ok(());
        }

        let (_vpath, host_path, writable) = self.resolve_vpath(&vpath, true)?;
        if !writable {
            return Err(EROFS);
        }
        if is_rmdir {
            std::fs::remove_dir(&host_path).map_err(|e| errno::from_io_error(&e))?;
            self.emit_inotify(&vpath, IN_DELETE | IN_ISDIR, 0);
            self.emit_inotify_self(&vpath, IN_DELETE_SELF, true);
        } else {
            std::fs::remove_file(&host_path).map_err(|e| errno::from_io_error(&e))?;
            self.emit_inotify(&vpath, IN_DELETE, 0);
            self.emit_inotify_self(&vpath, IN_DELETE_SELF, true);
        }
        Ok(())
    }

    pub fn renameat2(
        &mut self,
        olddirfd: i32,
        old_raw: &str,
        newdirfd: i32,
        new_raw: &str,
        flags: u32,
    ) -> Result<(), i32> {
        let old_vpath = self.normalize_at(olddirfd, old_raw)?;
        let new_vpath = self.normalize_at(newdirfd, new_raw)?;
        self.check_landlock(&old_vpath, LANDLOCK_ACCESS_FS_REMOVE_FILE)?;
        self.check_landlock(&new_vpath, LANDLOCK_ACCESS_FS_MAKE_REG)?;

        let old_fuse = self.resolve_fuse_mount(&old_vpath);
        let new_fuse = self.resolve_fuse_mount(&new_vpath);
        match (old_fuse, new_fuse) {
            (Some((vfs1, rel1)), Some((vfs2, rel2))) => {
                if !Arc::ptr_eq(&vfs1, &vfs2) {
                    return Err(EXDEV);
                }
                let _ = vfs1
                    .wait_for_session(FUSE_INIT_WAIT_TIMEOUT)
                    .map_err(|e| e.to_errno())?;
                let (old_p_rel, old_leaf) = split_fuse_parent(&rel1).ok_or(EINVAL)?;
                let (new_p_rel, new_leaf) = split_fuse_parent(&rel2).ok_or(EINVAL)?;
                let old_p = vfs1.lookup_path(old_p_rel).map_err(|e| e.to_errno())?;
                let new_p = vfs1.lookup_path(new_p_rel).map_err(|e| e.to_errno())?;
                vfs1.rename(old_p.nodeid, old_leaf, new_p.nodeid, new_leaf, flags)
                    .map_err(|e| e.to_errno())
            }
            (Some(_), None) | (None, Some(_)) => Err(EXDEV),
            (None, None) => {
                let (_, old_host, old_w) = self.resolve_vpath(&old_vpath, true)?;
                let (_, new_host, new_w) = self.resolve_vpath(&new_vpath, true)?;
                if !old_w || !new_w {
                    return Err(EROFS);
                }
                let known_mask = RENAME_NOREPLACE | RENAME_EXCHANGE | RENAME_WHITEOUT;
                if (flags & !known_mask) != 0 {
                    return Err(EINVAL);
                }
                if (flags & (RENAME_NOREPLACE | RENAME_WHITEOUT)) != 0
                    && (flags & RENAME_EXCHANGE) != 0
                {
                    return Err(EINVAL);
                }
                if (flags & RENAME_WHITEOUT) != 0 {
                    return Err(EPERM);
                }
                if (flags & RENAME_NOREPLACE) != 0 {
                    if std::fs::symlink_metadata(&old_host).is_err() {
                        return Err(ENOENT);
                    }
                    if std::fs::symlink_metadata(&new_host).is_ok() {
                        return Err(EEXIST);
                    }
                    std::fs::rename(&old_host, &new_host).map_err(|e| errno::from_io_error(&e))?;
                } else if (flags & RENAME_EXCHANGE) != 0 {
                    if std::fs::symlink_metadata(&old_host).is_err()
                        || std::fs::symlink_metadata(&new_host).is_err()
                    {
                        return Err(ENOENT);
                    }
                    if old_host != new_host {
                        let parent = new_host.parent().unwrap_or_else(|| Path::new("/"));
                        let nonce = self.next_rand_u64();
                        let tmp_host = parent.join(format!(
                            ".hypercage_xchg_{}_{nonce:016x}",
                            std::process::id()
                        ));
                        std::fs::rename(&new_host, &tmp_host)
                            .map_err(|e| errno::from_io_error(&e))?;
                        if let Err(e) = std::fs::rename(&old_host, &new_host) {
                            let _ = std::fs::rename(&tmp_host, &new_host);
                            return Err(errno::from_io_error(&e));
                        }
                        if let Err(e) = std::fs::rename(&tmp_host, &old_host) {
                            let _ = std::fs::rename(&new_host, &old_host);
                            let _ = std::fs::rename(&tmp_host, &new_host);
                            return Err(errno::from_io_error(&e));
                        }
                    }
                } else {
                    std::fs::rename(&old_host, &new_host).map_err(|e| errno::from_io_error(&e))?;
                }
                let cookie = self.inotify_cookie;
                self.inotify_cookie = self.inotify_cookie.wrapping_add(1).max(1);
                self.emit_inotify(&old_vpath, IN_MOVED_FROM, cookie);
                self.emit_inotify(&new_vpath, IN_MOVED_TO, cookie);
                self.emit_inotify_self(&old_vpath, IN_MOVE_SELF, false);
                Ok(())
            }
        }
    }

    pub fn linkat(
        &mut self,
        olddirfd: i32,
        old_raw: &str,
        newdirfd: i32,
        new_raw: &str,
        flags: i32,
    ) -> Result<(), i32> {
        let old_vpath = self.normalize_at(olddirfd, old_raw)?;
        let new_vpath = self.normalize_at(newdirfd, new_raw)?;
        self.check_landlock(&new_vpath, LANDLOCK_ACCESS_FS_MAKE_REG)?;
        let nofollow = (flags & AT_SYMLINK_NOFOLLOW) != 0;
        let (_old_vp, old_host, _) = self.resolve_vpath(&old_vpath, nofollow)?;
        let (_new_vp, new_host, writable) = self.resolve_vpath(&new_vpath, true)?;
        if !writable {
            return Err(EROFS);
        }
        std::fs::hard_link(&old_host, &new_host).map_err(|e| errno::from_io_error(&e))?;
        self.emit_inotify(&new_vpath, IN_CREATE, 0);
        Ok(())
    }

    pub fn check_chown_allowed(
        &self,
        uid: u32,
        gid: u32,
        cur_uid: u32,
        cur_gid: u32,
    ) -> Result<(), i32> {
        let uid_ok = uid == u32::MAX || uid == cur_uid;
        let gid_ok = gid == u32::MAX || gid == cur_gid;
        if uid_ok && gid_ok {
            Ok(())
        } else {
            Err(EPERM)
        }
    }

    pub fn symlinkat(
        &mut self,
        target: &str,
        newdirfd: i32,
        link_raw: &str,
    ) -> Result<(), i32> {
        let link_vpath = self.normalize_at(newdirfd, link_raw)?;
        self.check_landlock(&link_vpath, LANDLOCK_ACCESS_FS_MAKE_SYM)?;
        if let Some((vfs, rel)) = self.resolve_fuse_mount(&link_vpath) {
            let _ = vfs
                .wait_for_session(FUSE_INIT_WAIT_TIMEOUT)
                .map_err(|e| e.to_errno())?;
            let (parent_rel, leaf) = split_fuse_parent(&rel).ok_or(EEXIST)?;
            let parent = vfs.lookup_path(parent_rel).map_err(|e| e.to_errno())?;
            vfs.symlink(parent.nodeid, leaf, target)
                .map_err(|e| e.to_errno())?;
            return Ok(());
        }
        let (_vpath, host_path, writable) = self.resolve_vpath(&link_vpath, true)?;
        if !writable {
            return Err(EROFS);
        }
        std::os::unix::fs::symlink(target, &host_path).map_err(|e| errno::from_io_error(&e))
    }

    pub fn fsync(&mut self, fd: i32, datasync: bool) -> Result<(), i32> {
        match &self.fds.get(&fd).ok_or(EBADF)?.entry {
            FdEntry::RegularFile { file, .. } => {
                if datasync {
                    file.sync_data().map_err(|e| errno::from_io_error(&e))
                } else {
                    file.sync_all().map_err(|e| errno::from_io_error(&e))
                }
            }
            FdEntry::FuseFile { vfs, handle, .. } => {
                let guard = handle.lock().unwrap();
                let h = guard.as_ref().ok_or(EBADF)?;
                vfs.fsync(h, datasync).map_err(|e| e.to_errno())
            }
            FdEntry::Directory { .. } | FdEntry::FuseDirectory { .. } => Ok(()),
            _ => Err(EINVAL),
        }
    }

    pub fn ftruncate(&mut self, fd: i32, length: u64) -> Result<(), i32> {
        match &self.fds.get(&fd).ok_or(EBADF)?.entry {
            FdEntry::RegularFile { file, writable, .. } => {
                if !*writable {
                    return Err(EBADF);
                }
                file.set_len(length).map_err(|e| errno::from_io_error(&e))
            }
            FdEntry::FuseFile {
                vfs,
                handle,
                writable,
                ..
            } => {
                if !*writable {
                    return Err(EBADF);
                }
                let guard = handle.lock().unwrap();
                let h = guard.as_ref().ok_or(EBADF)?;
                vfs.setattr(
                    h.ino,
                    FuseSetattrIn {
                        valid: FATTR_SIZE,
                        fh: h.fh,
                        size: length,
                        ..Default::default()
                    },
                )
                .map_err(|e| e.to_errno())?;
                Ok(())
            }
            FdEntry::MemFd {
                file,
                data,
                seals,
                ..
            } => {
                let s = *seals.lock().unwrap();
                let cur_len = if let Some(ref f) = file {
                    f.metadata().map(|m| m.len()).unwrap_or(0)
                } else {
                    data.lock().unwrap().len() as u64
                };
                if length < cur_len && (s & F_SEAL_SHRINK) != 0 {
                    return Err(EPERM);
                }
                if length > cur_len && (s & F_SEAL_GROW) != 0 {
                    return Err(EPERM);
                }
                if let Some(ref f) = file {
                    f.set_len(length).map_err(|e| errno::from_io_error(&e))
                } else {
                    data.lock().unwrap().resize(length as usize, 0);
                    Ok(())
                }
            }
            _ => Err(EBADF),
        }
    }

    pub fn fallocate(&mut self, fd: i32, mode: i32, offset: i64, len: i64) -> Result<(), i32> {
        if offset < 0 || len <= 0 {
            return Err(EINVAL);
        }
        let known = FALLOC_FL_KEEP_SIZE | FALLOC_FL_PUNCH_HOLE | FALLOC_FL_ZERO_RANGE;
        if (mode & !known) != 0 {
            return Err(EOPNOTSUPP);
        }
        if (mode & FALLOC_FL_PUNCH_HOLE) != 0 && (mode & FALLOC_FL_KEEP_SIZE) == 0 {
            return Err(EOPNOTSUPP);
        }
        let end = offset.checked_add(len).ok_or(EFBIG)? as u64;
        match &self.fds.get(&fd).ok_or(EBADF)?.entry {
            FdEntry::RegularFile { file, writable, .. } => {
                if !*writable {
                    return Err(EBADF);
                }
                let cur_len = file.metadata().map(|m| m.len()).unwrap_or(0);
                if (mode & (FALLOC_FL_PUNCH_HOLE | FALLOC_FL_ZERO_RANGE)) != 0 {
                    let zero_end = if (mode & FALLOC_FL_KEEP_SIZE) != 0 {
                        end.min(cur_len)
                    } else {
                        if end > cur_len {
                            file.set_len(end).map_err(|e| errno::from_io_error(&e))?;
                        }
                        end
                    };
                    let mut pos = offset as u64;
                    let zeros = [0u8; 4096];
                    while pos < zero_end {
                        let chunk = ((zero_end - pos) as usize).min(zeros.len());
                        file.write_all_at(&zeros[..chunk], pos)
                            .map_err(|e| errno::from_io_error(&e))?;
                        pos += chunk as u64;
                    }
                    Ok(())
                } else {
                    if (mode & FALLOC_FL_KEEP_SIZE) == 0 && end > cur_len {
                        file.set_len(end).map_err(|e| errno::from_io_error(&e))?;
                    }
                    Ok(())
                }
            }
            FdEntry::MemFd {
                file,
                data,
                seals,
                ..
            } => {
                let s = *seals.lock().unwrap();
                let is_modifying_existing =
                    (mode & (FALLOC_FL_PUNCH_HOLE | FALLOC_FL_ZERO_RANGE)) != 0;
                if is_modifying_existing && (s & (F_SEAL_WRITE | F_SEAL_FUTURE_WRITE)) != 0 {
                    return Err(EPERM);
                }
                let cur_len = if let Some(ref f) = file {
                    f.metadata().map(|m| m.len()).unwrap_or(0)
                } else {
                    data.lock().unwrap().len() as u64
                };
                if (mode & FALLOC_FL_KEEP_SIZE) == 0 && end > cur_len && (s & F_SEAL_GROW) != 0 {
                    return Err(EPERM);
                }
                if let Some(ref f) = file {
                    if (mode & (FALLOC_FL_PUNCH_HOLE | FALLOC_FL_ZERO_RANGE)) != 0 {
                        let zero_end = if (mode & FALLOC_FL_KEEP_SIZE) != 0 {
                            end.min(cur_len)
                        } else {
                            if end > cur_len {
                                f.set_len(end).map_err(|e| errno::from_io_error(&e))?;
                            }
                            end
                        };
                        let mut pos = offset as u64;
                        let zeros = [0u8; 4096];
                        while pos < zero_end {
                            let chunk = ((zero_end - pos) as usize).min(zeros.len());
                            f.write_all_at(&zeros[..chunk], pos)
                                .map_err(|e| errno::from_io_error(&e))?;
                            pos += chunk as u64;
                        }
                    } else if (mode & FALLOC_FL_KEEP_SIZE) == 0 && end > cur_len {
                        f.set_len(end).map_err(|e| errno::from_io_error(&e))?;
                    }
                    Ok(())
                } else {
                    let mut g = data.lock().unwrap();
                    if (mode & FALLOC_FL_KEEP_SIZE) == 0 && end as usize > g.len() {
                        g.resize(end as usize, 0);
                    }
                    if (mode & (FALLOC_FL_PUNCH_HOLE | FALLOC_FL_ZERO_RANGE)) != 0 {
                        let start = (offset as usize).min(g.len());
                        let zend = (end as usize).min(g.len());
                        g[start..zend].fill(0);
                    }
                    Ok(())
                }
            }
            FdEntry::PipeRead(_) | FdEntry::PipeWrite(_) => Err(ESPIPE),
            _ => Err(ENOTTY),
        }
    }

    /// Extract `(transport, passthrough, vfs)` from a guest `/dev/fuse` FD.
    pub fn fuse_device_parts(
        &self,
        fd: i32,
    ) -> Option<(Arc<FuseTransport>, Arc<PassthroughTable>, Arc<FuseVfs>)> {
        let slot = self.fds.get(&fd)?;
        let FdEntry::VirtualCharDev { dev, .. } = &slot.entry else {
            return None;
        };
        let fuse_dev = dev.as_any()?.downcast_ref::<FuseCharDevice>()?;
        Some((
            Arc::clone(fuse_dev.transport()),
            Arc::clone(fuse_dev.passthrough()),
            Arc::clone(fuse_dev.vfs()),
        ))
    }

    /// Replace a `/dev/fuse` FD with a cloned session handle from `src_fd` (`FUSE_DEV_IOC_CLONE`).
    pub fn clone_fuse_device_fd(&mut self, dst_fd: i32, src_fd: i32) -> Result<(), i32> {
        let cloned = {
            let slot = self.fds.get(&src_fd).ok_or(EBADF)?;
            let FdEntry::VirtualCharDev { dev, .. } = &slot.entry else {
                return Err(EINVAL);
            };
            let fuse_dev = dev
                .as_any()
                .and_then(|a| a.downcast_ref::<FuseCharDevice>())
                .ok_or(EINVAL)?;
            Box::new(fuse_dev.clone_session()) as Box<dyn VirtualCharDevice>
        };
        let dst = self.fds.get_mut(&dst_fd).ok_or(EBADF)?;
        if let FdEntry::VirtualCharDev { dev, .. } = &mut dst.entry {
            *dev = cloned;
            Ok(())
        } else {
            Err(EINVAL)
        }
    }

    /// Clone a guest file FD into a `BackingFile` for `FUSE_PASSTHROUGH` (`FUSE_DEV_IOC_BACKING_OPEN`).
    pub fn clone_backing_file(&self, fd: i32) -> Result<Arc<dyn BackingFile>, i32> {
        let slot = self.fds.get(&fd).ok_or(EBADF)?;
        match &slot.entry {
            FdEntry::RegularFile { file, .. } => {
                let cloned = file.try_clone().map_err(|e| errno::from_io_error(&e))?;
                Ok(Arc::new(StdBackingFile::new(cloned)))
            }
            FdEntry::VirtualReadOnly { content, .. } => {
                Ok(Arc::new(MemoryBackingFile::from_bytes(content.clone())))
            }
            _ => Err(EBADF),
        }
    }

    /// Mount a guest `/dev/fuse` FD at `target_raw` in the shared `FuseBroker` and
    /// asynchronously dispatch `FUSE_INIT` (matching Linux's non-blocking `mount(2)`).
    pub fn mount_fuse(&mut self, target_raw: &str, opts: &str) -> Result<(), i32> {
        let broker = self.fuse_broker.clone().ok_or(ENOSYS)?;
        let fuse_fd = parse_fuse_mount_fd(opts).ok_or(EINVAL)?;
        let (_transport, _pt, vfs) = self.fuse_device_parts(fuse_fd).ok_or(EBADF)?;
        let target_vpath = self.normalize_at(AT_FDCWD, target_raw)?;
        let target_str = target_vpath.to_str().ok_or(EINVAL)?;
        broker
            .mount(target_str, Arc::clone(&vfs))
            .map_err(|e| e.to_errno())?;

        // Kick off FUSE_INIT handshake on a lightweight background thread so the calling
        // single-threaded FUSE daemon gets `mount() == 0` immediately and can then `read(/dev/fuse)`.
        std::thread::spawn(move || {
            let _ = vfs.init();
        });
        Ok(())
    }

    /// Unmount a FUSE mountpoint from the shared `FuseBroker`, aborting its transport cleanly.
    pub fn umount_fuse(&mut self, target_raw: &str) -> Result<(), i32> {
        let broker = self.fuse_broker.clone().ok_or(ENOSYS)?;
        let target_vpath = self.normalize_at(AT_FDCWD, target_raw)?;
        let target_str = target_vpath.to_str().ok_or(EINVAL)?;
        broker.unmount(target_str).map_err(|e| e.to_errno())?;
        Ok(())
    }

    /// Create a full general-purpose `hypercage-uring` FD (supporting all 22 opcodes,
    /// `SQPOLL`, `LINK`/`DRAIN`, `epoll`/`kqueue` reactor, and `FUSE_OVER_IO_URING`).
    pub fn io_uring_setup(
        &mut self,
        entries: u32,
        params_in: &IoUringParams,
        backend: Arc<dyn UringBackend>,
    ) -> Result<(i32, [u8; IoUringParams::SIZE]), i32> {
        let ring = Arc::new(IoUringEngine::new(entries, params_in, backend)?);
        let params = ring.encode_params();
        let fd = self.alloc_fd(FdEntry::IoUring(ring), O_CLOEXEC)?;
        Ok((fd, params))
    }

    pub fn is_io_uring_fd(&self, fd: i32) -> bool {
        matches!(self.fds.get(&fd).map(|s| &s.entry), Some(FdEntry::IoUring(_)))
    }

    pub fn io_uring_get(&self, fd: i32) -> Option<Arc<IoUringEngine>> {
        match &self.fds.get(&fd)?.entry {
            FdEntry::IoUring(ring) => Some(Arc::clone(ring)),
            _ => None,
        }
    }

    pub fn collect_all_io_urings(&self) -> Vec<Arc<IoUringEngine>> {
        self.fds
            .values()
            .filter_map(|slot| match &slot.entry {
                FdEntry::IoUring(ring) => Some(Arc::clone(ring)),
                _ => None,
            })
            .collect()
    }

    /// Allocate a guest FD backed by a `VirtSocketRouter` socket ID.
    pub fn alloc_virt_socket_fd(
        &mut self,
        sock_id: VirtSockId,
        nonblocking: bool,
        cloexec: bool,
    ) -> Result<i32, i32> {
        let flags = if cloexec { O_CLOEXEC } else { 0 };
        self.alloc_fd(
            FdEntry::VirtSocket {
                sock_id: Arc::new(sock_id),
                nonblocking,
            },
            flags,
        )
    }

    pub fn virt_socket_info(&self, fd: i32) -> Option<(VirtSockId, bool)> {
        match &self.fds.get(&fd)?.entry {
            FdEntry::VirtSocket {
                sock_id,
                nonblocking,
            } => Some((**sock_id, *nonblocking)),
            _ => None,
        }
    }

    pub fn create_landlock_ruleset(&mut self, handled_access_fs: u64) -> Result<i32, i32> {
        self.create_landlock_ruleset_ex(handled_access_fs, 0)
    }

    pub fn create_landlock_ruleset_ex(
        &mut self,
        handled_access_fs: u64,
        handled_access_net: u64,
    ) -> Result<i32, i32> {
        if handled_access_fs == 0 && handled_access_net == 0 {
            return Err(EINVAL);
        }
        self.alloc_fd(
            FdEntry::LandlockRuleset(PendingLandlockRuleset {
                handled_access_fs,
                handled_access_net,
                rules: Vec::new(),
            }),
            O_CLOEXEC,
        )
    }

    pub fn add_landlock_path_rule(
        &mut self,
        ruleset_fd: i32,
        parent_fd: i32,
        allowed_access: u64,
    ) -> Result<(), i32> {
        let (vpath, host_path) = match self.fds.get(&parent_fd).map(|s| &s.entry) {
            Some(FdEntry::Directory {
                virtual_path,
                host_path,
                ..
            })
            | Some(FdEntry::PathOnly {
                virtual_path,
                host_path,
                ..
            })
            | Some(FdEntry::RegularFile {
                virtual_path,
                host_path,
                ..
            }) => (virtual_path.clone(), host_path.clone()),
            _ => return Err(EBADF),
        };

        let Some(FdSlot {
            entry: FdEntry::LandlockRuleset(rs),
            ..
        }) = self.fds.get_mut(&ruleset_fd)
        else {
            return Err(EBADF);
        };
        if (allowed_access & !rs.handled_access_fs) != 0 {
            return Err(EINVAL);
        }
        rs.rules.push((vpath, host_path, allowed_access));
        Ok(())
    }

    /// Enforce a virtual Landlock ruleset inside `JailedFs` and return the host
    /// `(handled_access, Vec<FsPathRule>)` to mirror onto the outer host kernel.
    pub fn enforce_landlock_ruleset(
        &mut self,
        ruleset_fd: i32,
    ) -> Result<(u64, Vec<FsPathRule>), i32> {
        let (handled_fs, _handled_net, host_rules) =
            self.enforce_landlock_ruleset_ex(ruleset_fd)?;
        Ok((handled_fs, host_rules))
    }

    /// Enforce a virtual Landlock ruleset (FS + optional net access rights) and
    /// return `(handled_access_fs, handled_access_net, Vec<FsPathRule>)`.
    pub fn enforce_landlock_ruleset_ex(
        &mut self,
        ruleset_fd: i32,
    ) -> Result<(u64, u64, Vec<FsPathRule>), i32> {
        let Some(FdSlot {
            entry: FdEntry::LandlockRuleset(rs),
            ..
        }) = self.fds.get(&ruleset_fd)
        else {
            return Err(EBADF);
        };
        let handled = rs.handled_access_fs;
        let handled_net = rs.handled_access_net;
        let virtual_rules = rs
            .rules
            .iter()
            .map(|(vp, _, acc)| (vp.clone(), *acc))
            .collect();
        let host_rules = rs
            .rules
            .iter()
            .map(|(_, hp, acc)| FsPathRule {
                host_path: hp.clone(),
                allowed_access: *acc,
            })
            .collect();

        if handled != 0 {
            self.landlock_domains.push(EnforcedLandlockDomain {
                handled_access_fs: handled,
                rules: virtual_rules,
            });
        }
        Ok((handled, handled_net, host_rules))
    }

    pub fn pipe2(&mut self, flags: i32) -> Result<(i32, i32), i32> {
        const O_DIRECT: i32 = 0o40000;
        if (flags & !(O_CLOEXEC | O_NONBLOCK | O_DIRECT)) != 0 {
            return Err(EINVAL);
        }
        let (r, w) = create_pipe_pair(Arc::clone(&self.event_bus));
        let rfd = self.alloc_fd(FdEntry::PipeRead(r), flags | O_RDONLY)?;
        let wfd = match self.alloc_fd(FdEntry::PipeWrite(w), flags | O_WRONLY) {
            Ok(fd) => fd,
            Err(e) => {
                let _ = self.close(rfd);
                return Err(e);
            }
        };
        Ok((rfd, wfd))
    }

    pub fn eventfd2(&mut self, initval: u32, flags: i32) -> Result<i32, i32> {
        if (flags & !(EFD_SEMAPHORE | EFD_NONBLOCK | EFD_CLOEXEC)) != 0 {
            return Err(EINVAL);
        }
        let semaphore = (flags & EFD_SEMAPHORE) != 0;
        let mut fd_flags = O_RDWR;
        if (flags & EFD_CLOEXEC) != 0 {
            fd_flags |= O_CLOEXEC;
        }
        if (flags & EFD_NONBLOCK) != 0 {
            fd_flags |= O_NONBLOCK;
        }
        let efd = EventFd::new(initval, semaphore, Arc::clone(&self.event_bus));
        self.alloc_fd(FdEntry::EventFd(efd), fd_flags)
    }

    pub fn timerfd_create(&mut self, clock_id: i32, flags: i32) -> Result<i32, i32> {
        if (flags & !(TFD_NONBLOCK | TFD_CLOEXEC)) != 0 {
            return Err(EINVAL);
        }
        let tfd = TimerFd::new(clock_id, Arc::clone(&self.event_bus))?;
        let mut fd_flags = O_RDONLY;
        if (flags & TFD_CLOEXEC) != 0 {
            fd_flags |= O_CLOEXEC;
        }
        if (flags & TFD_NONBLOCK) != 0 {
            fd_flags |= O_NONBLOCK;
        }
        self.alloc_fd(FdEntry::TimerFd(tfd), fd_flags)
    }

    pub fn timerfd_get(&self, fd: i32) -> Result<Arc<TimerFd>, i32> {
        match &self.fds.get(&fd).ok_or(EBADF)?.entry {
            FdEntry::TimerFd(t) => Ok(Arc::clone(t)),
            _ => Err(EINVAL),
        }
    }

    pub fn signalfd4(
        &mut self,
        fd: i32,
        mask: u64,
        flags: i32,
        signals: Arc<SignalState>,
    ) -> Result<i32, i32> {
        if (flags & !(SFD_NONBLOCK | SFD_CLOEXEC)) != 0 {
            return Err(EINVAL);
        }
        if fd != -1 {
            let slot = self.fds.get_mut(&fd).ok_or(EBADF)?;
            let FdEntry::SignalFd(ref sfd) = slot.entry else {
                return Err(EINVAL);
            };
            sfd.set_mask(mask);
            if (flags & SFD_NONBLOCK) != 0 {
                slot.status_flags |= O_NONBLOCK;
            }
            if (flags & SFD_CLOEXEC) != 0 {
                slot.cloexec = true;
            }
            return Ok(fd);
        }
        let mut fd_flags = O_RDONLY;
        if (flags & SFD_CLOEXEC) != 0 {
            fd_flags |= O_CLOEXEC;
        }
        if (flags & SFD_NONBLOCK) != 0 {
            fd_flags |= O_NONBLOCK;
        }
        let sfd = SignalFd::new(mask, signals, Arc::clone(&self.event_bus));
        self.alloc_fd(FdEntry::SignalFd(sfd), fd_flags)
    }

    pub fn unix_socketpair(
        &mut self,
        is_dgram: bool,
        nonblocking: bool,
        cloexec: bool,
    ) -> Result<(i32, i32), i32> {
        let mut flags = O_RDWR;
        if nonblocking {
            flags |= O_NONBLOCK;
        }
        if cloexec {
            flags |= O_CLOEXEC;
        }
        let (a, b) = create_unix_socketpair(is_dgram, Arc::clone(&self.event_bus));
        let fd0 = self.alloc_fd(FdEntry::UnixSocket(a), flags)?;
        let fd1 = match self.alloc_fd(FdEntry::UnixSocket(b), flags) {
            Ok(fd) => fd,
            Err(e) => {
                let _ = self.close(fd0);
                return Err(e);
            }
        };
        Ok((fd0, fd1))
    }

    pub fn inotify_init1(&mut self, flags: i32) -> Result<i32, i32> {
        if (flags & !(IN_NONBLOCK | IN_CLOEXEC)) != 0 {
            return Err(EINVAL);
        }
        let mut fd_flags = O_RDONLY;
        if (flags & IN_CLOEXEC) != 0 {
            fd_flags |= O_CLOEXEC;
        }
        if (flags & IN_NONBLOCK) != 0 {
            fd_flags |= O_NONBLOCK;
        }
        let inst = InotifyInstance::new(Arc::clone(&self.event_bus));
        self.inotify_instances.push(Arc::downgrade(&inst));
        self.alloc_fd(FdEntry::Inotify(inst), fd_flags)
    }

    pub fn inotify_add_watch(
        &self,
        fd: i32,
        raw_path: &str,
        mask: u32,
        proc_snap: &ProcSnapshot,
    ) -> Result<i32, i32> {
        let inst = match &self.fds.get(&fd).ok_or(EBADF)?.entry {
            FdEntry::Inotify(i) => Arc::clone(i),
            _ => return Err(EINVAL),
        };
        let vpath = self.normalize_at(AT_FDCWD, raw_path)?;
        let nofollow = (mask & IN_DONT_FOLLOW) != 0;
        // Enforce JailedFs path containment + Landlock read check before watching!
        let st = self.stat_path_ex(AT_FDCWD, raw_path, nofollow, proc_snap)?;
        if (mask & IN_ONLYDIR) != 0 && (st.st_mode & S_IFMT) != 0o040000 {
            return Err(ENOTDIR);
        }
        self.check_landlock(&vpath, LANDLOCK_ACCESS_FS_READ_DIR)?;
        inst.add_watch(vpath, mask)
    }

    pub fn inotify_rm_watch(&self, fd: i32, wd: i32) -> Result<(), i32> {
        let inst = match &self.fds.get(&fd).ok_or(EBADF)?.entry {
            FdEntry::Inotify(i) => Arc::clone(i),
            _ => return Err(EINVAL),
        };
        inst.rm_watch(wd)
    }

    pub fn epoll_create1(&mut self, flags: i32) -> Result<i32, i32> {
        if (flags & !EPOLL_CLOEXEC) != 0 {
            return Err(EINVAL);
        }
        let fd_flags = if (flags & EPOLL_CLOEXEC) != 0 {
            O_CLOEXEC
        } else {
            0
        };
        let ep = EpollInstance::new();
        self.alloc_fd(FdEntry::Epoll(ep), fd_flags)
    }

    fn epoll_reaches(&self, start: &Arc<EpollInstance>, target: &Arc<EpollInstance>, depth: u32) -> Result<bool, i32> {
        if Arc::ptr_eq(start, target) {
            return Ok(true);
        }
        if depth >= 5 {
            return Err(ELOOP);
        }
        for child_fd in start.watched_fds() {
            if let Some(FdEntry::Epoll(child_ep)) = self.fds.get(&child_fd).map(|s| &s.entry) {
                if self.epoll_reaches(child_ep, target, depth + 1)? {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    fn epoll_max_descendant_depth(&self, ep: &Arc<EpollInstance>, depth: u32) -> Result<u32, i32> {
        if depth > 5 {
            return Err(ELOOP);
        }
        let mut max_d = 0u32;
        for child_fd in ep.watched_fds() {
            if let Some(FdEntry::Epoll(child_ep)) = self.fds.get(&child_fd).map(|s| &s.entry) {
                let d = 1 + self.epoll_max_descendant_depth(child_ep, depth + 1)?;
                if d > max_d {
                    max_d = d;
                }
            }
        }
        Ok(max_d)
    }

    fn epoll_max_ancestor_depth(&self, target: &Arc<EpollInstance>, depth: u32) -> u32 {
        if depth > 5 {
            return depth;
        }
        let mut max_d = 0u32;
        for slot in self.fds.values() {
            if let FdEntry::Epoll(parent_ep) = &slot.entry {
                if !Arc::ptr_eq(parent_ep, target) {
                    let watches_target = parent_ep.watched_fds().into_iter().any(|wfd| {
                        matches!(
                            self.fds.get(&wfd).map(|s| &s.entry),
                            Some(FdEntry::Epoll(e)) if Arc::ptr_eq(e, target)
                        )
                    });
                    if watches_target {
                        let d = 1 + self.epoll_max_ancestor_depth(parent_ep, depth + 1);
                        if d > max_d {
                            max_d = d;
                        }
                    }
                }
            }
        }
        max_d
    }

    pub fn prepare_epoll_ctl(
        &self,
        epfd: i32,
        op: i32,
        target_fd: i32,
    ) -> Result<(Arc<EpollInstance>, Arc<EventBus>), i32> {
        if epfd == target_fd {
            return Err(EINVAL);
        }
        let target_slot = self.fds.get(&target_fd).ok_or(EBADF)?;
        if matches!(target_slot.entry, FdEntry::PathOnly { .. }) {
            return Err(EBADF);
        }
        let ep = match &self.fds.get(&epfd).ok_or(EBADF)?.entry {
            FdEntry::Epoll(e) => Arc::clone(e),
            _ => return Err(EINVAL),
        };
        if op == EPOLL_CTL_ADD {
            match &target_slot.entry {
                FdEntry::RegularFile { .. }
                | FdEntry::Directory { .. }
                | FdEntry::VirtualReadOnly { .. }
                | FdEntry::VirtualDirectory { .. }
                | FdEntry::VirtualOomScoreAdj { .. }
                | FdEntry::VirtualDevNull
                | FdEntry::VirtualDevZero
                | FdEntry::VirtualDevUrandom
                | FdEntry::VirtualDevFull
                | FdEntry::FuseFile { .. }
                | FdEntry::FuseDirectory { .. } => return Err(EPERM),
                FdEntry::Epoll(target_ep) => {
                    if self.epoll_reaches(target_ep, &ep, 0)? {
                        return Err(ELOOP);
                    }
                    let anc = self.epoll_max_ancestor_depth(&ep, 0);
                    let desc = self.epoll_max_descendant_depth(target_ep, 0)?;
                    // Linux EP_MAX_NESTS = 4 (depth 5 is rejected with EINVAL).
                    if anc + 1 + desc > 4 {
                        return Err(EINVAL);
                    }
                }
                _ => {}
            }
        }
        Ok((ep, Arc::clone(&self.event_bus)))
    }

    pub fn epoll_get(&self, epfd: i32) -> Result<Arc<EpollInstance>, i32> {
        match &self.fds.get(&epfd).ok_or(EBADF)?.entry {
            FdEntry::Epoll(e) => Ok(Arc::clone(e)),
            _ => Err(EINVAL),
        }
    }

    pub fn poll_fd_readiness(&self, fd: i32, tid: u32) -> Option<(u32, Option<Instant>)> {
        let (mask, _seq, dl) = self.poll_fd_readiness_with_seq(fd, tid)?;
        Some((mask, dl))
    }

    pub fn poll_fd_readiness_with_seq(
        &self,
        fd: i32,
        tid: u32,
    ) -> Option<(u32, u64, Option<Instant>)> {
        self.poll_fd_readiness_depth(fd, tid, 0)
    }

    fn poll_fd_readiness_depth(
        &self,
        fd: i32,
        tid: u32,
        depth: u32,
    ) -> Option<(u32, u64, Option<Instant>)> {
        let slot = self.fds.get(&fd)?;
        let res = match &slot.entry {
            FdEntry::PipeRead(r) => {
                let (m, seq) = r.poll_readiness_with_seq();
                (m, seq, None)
            }
            FdEntry::PipeWrite(w) => (
                w.poll_readiness_with_backend(self.host_lock_backend.as_ref()),
                0,
                None,
            ),
            FdEntry::EventFd(e) => {
                let (m, seq) = e.poll_readiness_with_seq();
                (m, seq, None)
            }
            FdEntry::TimerFd(t) => {
                let (m, dl) = t.poll_readiness();
                (m, 0, dl)
            }
            FdEntry::SignalFd(s) => (s.poll_readiness(tid), 0, None),
            FdEntry::UnixSocket(u) => {
                let (m, seq) = u.poll_readiness_with_backend(self.host_lock_backend.as_ref());
                (m, seq, None)
            }
            FdEntry::Inotify(i) => (i.poll_readiness(), 0, None),
            FdEntry::PidFd(p) => (p.poll_readiness(), 0, None),
            FdEntry::Epoll(ep) => {
                if depth >= 5 {
                    (0, 0, None)
                } else {
                    let ready = ep.has_any_ready(|child_fd| {
                        if child_fd == fd {
                            return None;
                        }
                        self.poll_fd_readiness_depth(child_fd, tid, depth + 1)
                            .map(|(m, _, _)| m)
                    });
                    (if ready { POLLIN } else { 0 }, 0, None)
                }
            }
            FdEntry::VirtSocket { sock_id, .. } => {
                if let Some(ref net) = self.virt_net {
                    let (mask, seq) = net
                        .router
                        .lock()
                        .unwrap()
                        .poll_readiness_with_seq(**sock_id)
                        .unwrap_or((0, 0));
                    (mask, seq, None)
                } else {
                    (0, 0, None)
                }
            }
            FdEntry::RegularFile { file, writable, .. } => {
                let default_ev = if *writable { POLLIN | POLLOUT } else { POLLIN };
                let is_fifo = file
                    .metadata()
                    .map(|m| m.file_type().is_fifo())
                    .unwrap_or(false);
                if is_fifo {
                    let ev = self
                        .host_lock_backend
                        .as_ref()
                        .map(|b| b.poll_file(file, default_ev))
                        .unwrap_or(0);
                    (ev, 0, None)
                } else {
                    (default_ev, 0, None)
                }
            }
            FdEntry::Stdout | FdEntry::Stderr => (POLLOUT, 0, None),
            FdEntry::Stdin | FdEntry::VirtualReadOnly { .. } | FdEntry::VirtualDevZero => {
                (POLLIN, 0, None)
            }
            FdEntry::VirtualDevNull => (POLLIN | POLLOUT, 0, None),
            _ => (POLLIN | POLLOUT, 0, None),
        };
        Some(res)
    }

    fn extract_blocking_read_handle(&self, fd: i32) -> Option<BlockingReadHandle> {
        let slot = self.fds.get(&fd)?;
        let nb = (slot.status_flags & O_NONBLOCK) != 0;
        match &slot.entry {
            FdEntry::PipeRead(r) => Some(BlockingReadHandle::Pipe(r.try_clone(), nb)),
            FdEntry::EventFd(e) => Some(BlockingReadHandle::EventFd(Arc::clone(e), nb)),
            FdEntry::TimerFd(t) => Some(BlockingReadHandle::TimerFd(Arc::clone(t), nb)),
            FdEntry::SignalFd(s) => Some(BlockingReadHandle::SignalFd(Arc::clone(s), nb)),
            FdEntry::UnixSocket(u) => Some(BlockingReadHandle::UnixSocket(u.try_clone(), nb)),
            FdEntry::Inotify(i) => Some(BlockingReadHandle::Inotify(Arc::clone(i), nb)),
            FdEntry::VirtSocket {
                sock_id,
                nonblocking,
            } => self.virt_net.as_ref().map(|net| {
                BlockingReadHandle::VirtSocket(net.clone(), **sock_id, *nonblocking || nb)
            }),
            _ => None,
        }
    }

    fn extract_blocking_write_handle(&self, fd: i32) -> Option<BlockingWriteHandle> {
        let slot = self.fds.get(&fd)?;
        let nb = (slot.status_flags & O_NONBLOCK) != 0;
        match &slot.entry {
            FdEntry::PipeWrite(w) => Some(BlockingWriteHandle::Pipe(w.try_clone(), nb)),
            FdEntry::EventFd(e) => Some(BlockingWriteHandle::EventFd(Arc::clone(e), nb)),
            FdEntry::UnixSocket(u) => Some(BlockingWriteHandle::UnixSocket(u.try_clone(), nb)),
            _ => None,
        }
    }
}

enum BlockingReadHandle {
    Pipe(PipeReader, bool),
    EventFd(Arc<EventFd>, bool),
    TimerFd(Arc<TimerFd>, bool),
    SignalFd(Arc<SignalFd>, bool),
    UnixSocket(UnixSocketEnd, bool),
    Inotify(Arc<InotifyInstance>, bool),
    VirtSocket(VirtNetContext, VirtSockId, bool),
}

enum BlockingWriteHandle {
    Pipe(PipeWriter, bool),
    EventFd(Arc<EventFd>, bool),
    UnixSocket(UnixSocketEnd, bool),
}

/// Thread-safe, cloneable canonical host-backed virtual filesystem with zero `..` escape,
/// virtual `/proc`/`/sys`/`/dev` overlay, stacked Landlock domains, and shared FD table
/// accessible from `hypercage-uring` `SQPOLL` and async worker threads.
#[derive(Clone)]
pub struct JailedFs {
    inner: Arc<Mutex<JailedFsCore>>,
}

impl JailedFs {
    pub fn new(
        root_dir: &Path,
        root_writable: bool,
        ro_binds: &[MountSpec],
        stdio_mode: StdioMode,
    ) -> io::Result<Self> {
        Ok(Self {
            inner: Arc::new(Mutex::new(JailedFsCore::new(
                root_dir,
                root_writable,
                ro_binds,
                stdio_mode,
            )?)),
        })
    }

    pub fn new_with_cwd(
        root_dir: &Path,
        root_writable: bool,
        ro_binds: &[MountSpec],
        initial_cwd: PathBuf,
        stdio_mode: StdioMode,
    ) -> io::Result<Self> {
        Ok(Self {
            inner: Arc::new(Mutex::new(JailedFsCore::new_with_cwd(
                root_dir,
                root_writable,
                ro_binds,
                initial_cwd,
                stdio_mode,
            )?)),
        })
    }

    pub(crate) fn downgrade_core(&self) -> Weak<Mutex<JailedFsCore>> {
        Arc::downgrade(&self.inner)
    }

    pub fn set_fuse_broker(&mut self, broker: Arc<FuseBroker>) {
        self.inner.lock().unwrap().set_fuse_broker(broker);
    }

    pub fn set_host_lock_backend(&mut self, backend: Arc<dyn HostFileLockBackend>) {
        self.inner.lock().unwrap().set_host_lock_backend(backend);
    }

    pub fn fuse_broker(&self) -> Option<Arc<FuseBroker>> {
        self.inner.lock().unwrap().fuse_broker().cloned()
    }

    pub fn set_virt_net(&mut self, net_ctx: VirtNetContext) {
        self.inner.lock().unwrap().set_virt_net(net_ctx);
    }

    pub fn virt_net(&self) -> Option<VirtNetContext> {
        self.inner.lock().unwrap().virt_net().cloned()
    }

    pub fn register_char_device(
        &mut self,
        guest_path: impl Into<PathBuf>,
        factory: Arc<dyn VirtualDeviceFactory>,
    ) {
        self.inner
            .lock()
            .unwrap()
            .register_char_device(guest_path, factory);
    }

    pub fn root_dir(&self) -> PathBuf {
        self.inner.lock().unwrap().root_dir().to_path_buf()
    }

    pub fn ro_binds(&self) -> Vec<MountSpec> {
        self.inner.lock().unwrap().ro_binds().to_vec()
    }

    pub fn cwd(&self) -> PathBuf {
        self.inner.lock().unwrap().cwd().to_path_buf()
    }

    pub fn fd_count(&self) -> usize {
        self.inner.lock().unwrap().fd_count()
    }

    pub fn list_open_fds(&self) -> Vec<(i32, String)> {
        self.inner.lock().unwrap().list_open_fds()
    }

    pub fn is_valid_fd(&self, fd: i32) -> bool {
        self.inner.lock().unwrap().is_valid_fd(fd)
    }

    pub fn clone_regular_file_for_mmap(&self, fd: i32) -> Option<(Arc<File>, bool)> {
        self.inner.lock().unwrap().clone_regular_file_for_mmap(fd)
    }

    pub fn clone_regular_file_with_path_for_mmap(
        &self,
        fd: i32,
    ) -> Option<(Arc<File>, PathBuf, bool)> {
        self.inner
            .lock()
            .unwrap()
            .clone_regular_file_with_path_for_mmap(fd)
    }

    /// Return `(file, file_len, tail_bytes)` for an immutable read-only regular file
    /// (currently `/nix/store/*` read-only files) so `MAP_PRIVATE` `mmap` can directly
    /// overlay clean host page-cache pages without copying the entire shared library.
    pub fn private_readonly_file_for_mmap(
        &self,
        fd: i32,
        offset: u64,
        len: u64,
    ) -> Option<(Arc<File>, u64, Vec<u8>)> {
        let (file, host_path) = {
            let g = self.inner.lock().unwrap();
            match &g.fds.get(&fd)?.entry {
                FdEntry::RegularFile {
                    file,
                    host_path,
                    writable: false,
                    ..
                } => (Arc::clone(file), host_path.clone()),
                _ => return None,
            }
        };
        if !host_path.starts_with("/nix/store/") {
            return None;
        }
        let file_len = file.metadata().ok()?.len();
        let avail = file_len.saturating_sub(offset);
        let aligned_len = len.checked_add(4095)? & !4095u64;
        let direct_pages = (avail & !4095u64).min(aligned_len);
        if direct_pages == 0 {
            return None;
        }
        let tail_start_off = offset.saturating_add(direct_pages);
        let tail_avail = file_len.saturating_sub(tail_start_off).min(4096) as usize;
        let mut tail = vec![0u8; tail_avail];
        if tail_avail > 0 {
            let n = file.read_at(&mut tail, tail_start_off).ok()?;
            tail.truncate(n);
        }
        Some((file, file_len, tail))
    }

    pub fn fd_host_path(&self, fd: i32) -> Option<PathBuf> {
        self.inner.lock().unwrap().fd_host_path(fd)
    }

    pub fn landlock_domain_count(&self) -> usize {
        self.inner.lock().unwrap().landlock_domain_count()
    }

    pub fn flush_stdio(&mut self) {
        self.inner.lock().unwrap().flush_stdio();
    }

    pub fn set_capability_policy(&mut self, policy: CapabilityPolicy) {
        self.inner.lock().unwrap().set_capability_policy(policy);
    }

    pub fn capability_policy(&self) -> CapabilityPolicy {
        self.inner.lock().unwrap().capability_policy().clone()
    }

    pub fn prepare_capture_for_fork(&mut self) {
        self.inner.lock().unwrap().prepare_capture_for_fork();
    }

    /// Prepare capture buffers and hold `JailedFs`'s mutex + `EventBus` lock across host `fork()`
    /// so no peer guest thread can leave either lock poisoned/held in the forked child.
    pub fn with_fork_quiesce<R>(&mut self, f: impl FnOnce() -> R) -> R {
        let mut core = self.inner.lock().unwrap();
        core.prepare_capture_for_fork();
        let bus = Arc::clone(&core.event_bus);
        bus.with_locked(f)
    }

    pub fn take_captured_stdout(&mut self) -> Vec<u8> {
        let mut g = self.inner.lock().unwrap();
        if let Some(ref f) = g.capture_stdout_file {
            let mut buf = Vec::new();
            let _ = (&*f).seek(SeekFrom::Start(0));
            let _ = (&*f).read_to_end(&mut buf);
            let _ = f.set_len(0);
            buf
        } else {
            std::mem::take(&mut g.captured_stdout)
        }
    }

    pub fn take_captured_stderr(&mut self) -> Vec<u8> {
        let mut g = self.inner.lock().unwrap();
        if let Some(ref f) = g.capture_stderr_file {
            let mut buf = Vec::new();
            let _ = (&*f).seek(SeekFrom::Start(0));
            let _ = (&*f).read_to_end(&mut buf);
            let _ = f.set_len(0);
            buf
        } else {
            std::mem::take(&mut g.captured_stderr)
        }
    }

    pub fn shutdown_all_io_urings(&self) {
        let rings = self.inner.lock().unwrap().collect_all_io_urings();
        for r in rings {
            r.shutdown();
        }
    }

    pub fn close_cloexec_fds(&mut self) {
        let (rings, epoll_cleanups) = {
            let mut g = self.inner.lock().unwrap();
            let to_close: Vec<i32> = g
                .fds
                .iter()
                .filter_map(|(&fd, slot)| if slot.cloexec { Some(fd) } else { None })
                .collect();
            let mut removed = Vec::new();
            let mut ep_clean = Vec::new();
            for fd in to_close {
                if let Ok((r, eps)) = g.close_returning_ring(fd) {
                    if let Some(ring) = r {
                        removed.push(ring);
                    }
                    if !eps.is_empty() {
                        ep_clean.push((fd, eps));
                    }
                }
            }
            (removed, ep_clean)
        };
        for (fd, eps) in epoll_cleanups {
            for ep in eps {
                ep.remove_closed_fd(fd);
            }
        }
        for r in rings {
            r.shutdown();
        }
    }

    pub fn close_range(&mut self, first: u32, last: u32) {
        let _ = self.close_range_with_flags(first, last, 0);
    }

    pub fn close_range_with_flags(
        &mut self,
        first: u32,
        last: u32,
        flags: u32,
    ) -> Result<(), i32> {
        if first > last {
            return Err(EINVAL);
        }
        if (flags & !(CLOSE_RANGE_UNSHARE | CLOSE_RANGE_CLOEXEC)) != 0 {
            return Err(EINVAL);
        }
        if (flags & CLOSE_RANGE_CLOEXEC) != 0 {
            let mut g = self.inner.lock().unwrap();
            for (&fd, slot) in g.fds.iter_mut() {
                if fd >= 0 {
                    let u = fd as u32;
                    if u >= first && u <= last {
                        slot.cloexec = true;
                    }
                }
            }
            return Ok(());
        }
        let (rings, epoll_cleanups) = {
            let mut g = self.inner.lock().unwrap();
            let to_close: Vec<i32> = g
                .fds
                .keys()
                .copied()
                .filter(|&fd| {
                    if fd < 0 {
                        false
                    } else {
                        let u = fd as u32;
                        u >= first && u <= last
                    }
                })
                .collect();
            let mut removed = Vec::new();
            let mut ep_clean = Vec::new();
            for fd in to_close {
                if let Ok((r, eps)) = g.close_returning_ring(fd) {
                    if let Some(ring) = r {
                        removed.push(ring);
                    }
                    if !eps.is_empty() {
                        ep_clean.push((fd, eps));
                    }
                }
            }
            (removed, ep_clean)
        };
        for (fd, eps) in epoll_cleanups {
            for ep in eps {
                ep.remove_closed_fd(fd);
            }
        }
        for r in rings {
            r.shutdown();
        }
        Ok(())
    }

    pub fn create_anon_shared_file(&self, size: u64) -> Option<Arc<File>> {
        self.inner.lock().unwrap().create_anon_shared_file(size)
    }

    pub fn memfd_seals_arc(&self, fd: i32) -> Option<Arc<Mutex<u32>>> {
        self.inner.lock().unwrap().memfd_seals_arc(fd)
    }

    pub fn cwd_string(&self) -> String {
        self.inner.lock().unwrap().cwd_string()
    }

    pub fn is_pipe_fd(&self, fd: i32) -> bool {
        self.inner.lock().unwrap().is_pipe_fd(fd)
    }

    pub fn pipe_read_ino(&self, fd: i32) -> Option<u64> {
        self.inner.lock().unwrap().pipe_read_ino(fd)
    }

    pub fn pipe_write_ino(&self, fd: i32) -> Option<u64> {
        self.inner.lock().unwrap().pipe_write_ino(fd)
    }

    pub fn is_append_fd(&self, fd: i32) -> bool {
        self.inner.lock().unwrap().is_append_fd(fd)
    }

    pub fn memfd_create(&mut self, name: &str, flags: u32) -> Result<i32, i32> {
        self.inner.lock().unwrap().memfd_create(name, flags)
    }

    pub fn pidfd_open(
        &mut self,
        pid: i32,
        flags: u32,
        exited: Arc<AtomicBool>,
    ) -> Result<i32, i32> {
        self.inner.lock().unwrap().pidfd_open(pid, flags, exited)
    }

    pub fn pidfd_pid(&self, fd: i32) -> Result<i32, i32> {
        self.inner.lock().unwrap().pidfd_pid(fd)
    }

    pub fn pidfd_pid_for_signal(&self, fd: i32) -> Result<i32, i32> {
        self.inner.lock().unwrap().pidfd_pid_for_signal(fd)
    }

    pub fn is_path_only_fd(&self, fd: i32) -> bool {
        self.inner.lock().unwrap().is_path_only_fd(fd)
    }

    pub fn alloc_unix_client_socket(
        &mut self,
        is_dgram: bool,
        nonblocking: bool,
        cloexec: bool,
    ) -> Result<i32, i32> {
        self.inner
            .lock()
            .unwrap()
            .alloc_unix_client_socket(is_dgram, nonblocking, cloexec)
    }

    /// Connect an `AF_UNIX` client socket to a host Unix socket path after checking
    /// `CapabilityPolicy` portal rules (`--allow-vulkan-unsafe`, `--allow-wayland`, etc.).
    pub fn unix_socket_connect_host(&self, fd: i32, raw_path: &str) -> Result<(), i32> {
        let (sock, host_path, want_passcred, backend) = {
            let g = self.inner.lock().unwrap();
            let slot = g.fds.get(&fd).ok_or(EBADF)?;
            let FdEntry::UnixSocket(ref u) = slot.entry else {
                return Err(EBADF);
            };
            let vpath = g.normalize_at(AT_FDCWD, raw_path)?;
            g.capability_policy.check_path(&vpath)?;
            let host_path = match g.resolve_vpath(&vpath, false) {
                Ok((_, hp, _)) => hp,
                Err(_) if g.capability_policy.classify_portal_path(&vpath).is_some() => vpath,
                Err(e) => return Err(e),
            };
            (
                u.try_clone(),
                host_path,
                u.passcred(),
                g.host_lock_backend.clone(),
            )
        };
        sock.connect_host(&host_path)?;
        if want_passcred {
            if let (Some(raw_fd), Some(bk)) = (sock.host_client_raw_fd(), backend) {
                let _ = bk.unix_set_passcred(raw_fd, true);
            }
        }
        Ok(())
    }

    pub fn unix_socket_set_passcred(&self, sockfd: i32, enabled: bool) -> Result<(), i32> {
        let (raw_opt, backend) = {
            let g = self.inner.lock().unwrap();
            let slot = g.fds.get(&sockfd).ok_or(EBADF)?;
            let FdEntry::UnixSocket(ref u) = slot.entry else {
                return Err(EBADF);
            };
            u.set_passcred(enabled);
            (u.host_client_raw_fd(), g.host_lock_backend.clone())
        };
        if let (Some(raw_fd), Some(bk)) = (raw_opt, backend) {
            let _ = bk.unix_set_passcred(raw_fd, enabled);
        }
        Ok(())
    }

    /// If `sockfd` is a host-connected `AF_UNIX` client socket, send `data` and optional
    /// host `SCM_RIGHTS` FDs via `HostFileLockBackend::unix_sendmsg_fds`.
    pub fn unix_socket_sendmsg_host(
        &self,
        sockfd: i32,
        data: &[u8],
        guest_fds: &[i32],
        flags: u32,
    ) -> Option<Result<usize, i32>> {
        let (raw_sock, backend, raw_fds, nonblocking) = {
            let g = self.inner.lock().unwrap();
            let slot = g.fds.get(&sockfd)?;
            let FdEntry::UnixSocket(ref u) = slot.entry else {
                return None;
            };
            if !u.is_host_client() {
                return None;
            }
            let Some(raw_sock) = u.host_client_raw_fd() else {
                return Some(Err(hypercage_abi::errno::ENOTCONN));
            };
            let Some(ref bk) = g.host_lock_backend else {
                return Some(Err(ENOSYS));
            };
            let mut raw_fds = Vec::with_capacity(guest_fds.len());
            for &gfd in guest_fds {
                match g.fds.get(&gfd).map(|s| &s.entry) {
                    Some(FdEntry::RegularFile { file, .. }) => raw_fds.push(file.as_raw_fd()),
                    Some(FdEntry::MemFd {
                        file: Some(file), ..
                    }) => raw_fds.push(file.as_raw_fd()),
                    Some(FdEntry::UnixSocket(other)) => {
                        if let Some(rfd) = other.host_client_raw_fd() {
                            raw_fds.push(rfd);
                        } else {
                            return Some(Err(EBADF));
                        }
                    }
                    _ => return Some(Err(EBADF)),
                }
            }
            let nb = (slot.status_flags & O_NONBLOCK) != 0
                || (flags & hypercage_abi::syscall::MSG_DONTWAIT) != 0;
            (raw_sock, Arc::clone(bk), raw_fds, nb)
        };
        let eff_flags = if nonblocking {
            flags | hypercage_abi::syscall::MSG_DONTWAIT
        } else {
            flags
        };
        loop {
            match backend.unix_sendmsg_fds(raw_sock, data, &raw_fds, eff_flags) {
                Err(e) if e == EAGAIN && !nonblocking => {
                    std::thread::sleep(Duration::from_millis(1));
                }
                other => return Some(other),
            }
        }
    }

    /// If `sockfd` is a host-connected `AF_UNIX` client socket, receive `buf`, any
    /// host `SCM_RIGHTS` FDs, and optional `SCM_CREDENTIALS` via
    /// `HostFileLockBackend::unix_recvmsg_ancillary`, installing received host FDs
    /// (e.g. `sv-gpu-server` control shm & AMD RADV dma-buf FDs) into the guest FD table.
    #[allow(clippy::type_complexity)]
    pub fn unix_socket_recvmsg_host(
        &self,
        sockfd: i32,
        buf: &mut [u8],
        flags: u32,
        cloexec: bool,
    ) -> Option<Result<(usize, bool, Vec<i32>, Option<(i32, u32, u32)>), i32>> {
        let (raw_sock, backend, nonblocking) = {
            let g = self.inner.lock().unwrap();
            let slot = g.fds.get(&sockfd)?;
            let FdEntry::UnixSocket(ref u) = slot.entry else {
                return None;
            };
            if !u.is_host_client() {
                return None;
            }
            let Some(raw_sock) = u.host_client_raw_fd() else {
                return Some(Err(hypercage_abi::errno::ENOTCONN));
            };
            let Some(ref bk) = g.host_lock_backend else {
                return Some(Err(ENOSYS));
            };
            let nb = (slot.status_flags & O_NONBLOCK) != 0
                || (flags & hypercage_abi::syscall::MSG_DONTWAIT) != 0;
            (raw_sock, Arc::clone(bk), nb)
        };
        let eff_flags = if nonblocking {
            flags | hypercage_abi::syscall::MSG_DONTWAIT
        } else {
            flags
        };
        let (n, truncated, files, cred) = loop {
            match backend.unix_recvmsg_ancillary(raw_sock, buf, eff_flags) {
                Ok(quad) => break quad,
                Err(e) if e == EAGAIN && !nonblocking => {
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(e) => return Some(Err(e)),
            }
        };
        let mut installed = Vec::with_capacity(files.len());
        if !files.is_empty() {
            let mut g = self.inner.lock().unwrap();
            let fd_flags = O_RDWR | if cloexec { O_CLOEXEC } else { 0 };
            for (idx, file) in files.into_iter().enumerate() {
                let vpath = PathBuf::from(format!("/anon_scm_rights_{idx}"));
                let slot = FdSlot::new(
                    FdEntry::RegularFile {
                        file: Arc::new(file),
                        virtual_path: vpath.clone(),
                        host_path: vpath,
                        writable: true,
                    },
                    cloexec,
                    fd_flags & !O_CLOEXEC,
                );
                if let Ok(new_fd) = g.alloc_fd_from(0, slot) {
                    installed.push(new_fd);
                }
            }
        }
        Some(Ok((n, truncated, installed, cred)))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn openat2_with_resolve(
        &mut self,
        dirfd: i32,
        raw_path: &str,
        flags: i32,
        mode: u32,
        umask: u32,
        resolve: u64,
        proc_snap: &ProcSnapshot,
    ) -> Result<i32, i32> {
        self.inner.lock().unwrap().openat2_with_resolve(
            dirfd, raw_path, flags, mode, umask, resolve, proc_snap,
        )
    }

    pub fn fallocate(&mut self, fd: i32, mode: i32, offset: i64, len: i64) -> Result<(), i32> {
        self.inner.lock().unwrap().fallocate(fd, mode, offset, len)
    }

    pub fn fd_virtual_path(&self, fd: i32) -> Option<String> {
        self.inner.lock().unwrap().fd_virtual_path(fd)
    }

    pub fn fd_is_writable(&self, fd: i32) -> bool {
        self.inner.lock().unwrap().fd_is_writable(fd)
    }

    pub fn is_dev_zero_fd(&self, fd: i32) -> bool {
        self.inner.lock().unwrap().is_dev_zero_fd(fd)
    }

    pub fn set_nofile_limit(&mut self, limit: u64) {
        self.inner.lock().unwrap().set_nofile_limit(limit);
    }

    pub fn resolve(&self, dirfd: i32, raw_path: &str) -> Result<(PathBuf, PathBuf, bool), i32> {
        self.inner.lock().unwrap().resolve(dirfd, raw_path)
    }

    pub fn openat(
        &mut self,
        dirfd: i32,
        raw_path: &str,
        flags: i32,
        proc_snap: &ProcSnapshot,
    ) -> Result<i32, i32> {
        self.inner
            .lock()
            .unwrap()
            .openat(dirfd, raw_path, flags, proc_snap)
    }

    pub fn openat_with_mode(
        &mut self,
        dirfd: i32,
        raw_path: &str,
        flags: i32,
        mode: u32,
        umask: u32,
        proc_snap: &ProcSnapshot,
    ) -> Result<i32, i32> {
        self.inner
            .lock()
            .unwrap()
            .openat_with_mode(dirfd, raw_path, flags, mode, umask, proc_snap)
    }

    pub fn close(&mut self, fd: i32) -> Result<(), i32> {
        let (ring, epolls) = self.inner.lock().unwrap().close_returning_ring(fd)?;
        for ep in epolls {
            ep.remove_closed_fd(fd);
        }
        if let Some(r) = ring {
            r.shutdown();
        }
        Ok(())
    }

    pub fn dup(&mut self, oldfd: i32) -> Result<i32, i32> {
        self.inner.lock().unwrap().dup(oldfd)
    }

    pub fn dup2(&mut self, oldfd: i32, newfd: i32, cloexec: bool) -> Result<i32, i32> {
        self.inner.lock().unwrap().dup2(oldfd, newfd, cloexec)
    }

    pub fn fcntl(&mut self, fd: i32, cmd: u64, arg: u64) -> Result<i64, i32> {
        self.inner.lock().unwrap().fcntl(fd, cmd, arg)
    }

    pub fn fcntl_lock(
        &mut self,
        fd: i32,
        cmd: u64,
        req: LinuxFlock,
        caller_pid: i32,
    ) -> Result<Option<LinuxFlock>, i32> {
        // When a host lock backend is active and `fd` is a host RegularFile,
        // delegate directly to the host kernel inode lock table AFTER releasing
        // the `JailedFsCore` mutex so blocking `F_SETLKW` never stalls peer threads.
        let host_call = {
            let core = self.inner.lock().unwrap();
            let Some(slot) = core.fds.get(&fd) else {
                return Err(EBADF);
            };
            if !matches!(i32::from(req.l_whence), SEEK_SET | SEEK_CUR | SEEK_END)
                || !matches!(req.l_type, F_RDLCK | F_WRLCK | F_UNLCK)
            {
                return Err(EINVAL);
            }
            if let Some(ref backend) = core.host_lock_backend {
                match &slot.entry {
                    FdEntry::RegularFile { file, writable, .. } => {
                        let is_set = matches!(
                            cmd,
                            F_SETLK | F_SETLKW | F_OFD_SETLK | F_OFD_SETLKW
                        );
                        if is_set && req.l_type == F_WRLCK && !*writable {
                            return Err(EBADF);
                        }
                        Some((Arc::clone(file), Arc::clone(backend)))
                    }
                    _ => None,
                }
            } else {
                None
            }
        };
        if let Some((file, backend)) = host_call {
            return backend.fcntl_lock(&file, cmd, req);
        }
        self.inner
            .lock()
            .unwrap()
            .fcntl_lock(fd, cmd, req, caller_pid)
    }

    pub fn flock(&mut self, fd: i32, operation: u32) -> Result<(), i32> {
        let host_call = {
            let core = self.inner.lock().unwrap();
            if let Some(ref backend) = core.host_lock_backend {
                match core.fds.get(&fd) {
                    Some(slot) => match &slot.entry {
                        FdEntry::RegularFile { file, .. } => {
                            Some((Arc::clone(file), Arc::clone(backend)))
                        }
                        _ => None,
                    },
                    None => return Err(EBADF),
                }
            } else {
                None
            }
        };
        if let Some((file, backend)) = host_call {
            return backend.flock(&file, operation);
        }
        self.inner.lock().unwrap().flock(fd, operation)
    }

    pub fn fionread(&self, fd: i32) -> Result<i32, i32> {
        self.inner.lock().unwrap().fionread(fd)
    }

    pub fn is_unix_socket(&self, fd: i32) -> bool {
        self.inner.lock().unwrap().is_unix_socket(fd)
    }

    pub fn unix_socket_is_dgram(&self, fd: i32) -> Option<bool> {
        self.inner.lock().unwrap().unix_socket_is_dgram(fd)
    }

    pub fn set_cloexec(&mut self, fd: i32, cloexec: bool) -> Result<(), i32> {
        self.inner.lock().unwrap().set_cloexec(fd, cloexec)
    }

    pub fn set_nonblocking(&mut self, fd: i32, nonblocking: bool) -> Result<(), i32> {
        self.inner.lock().unwrap().set_nonblocking(fd, nonblocking)
    }

    pub fn ioctl_char_dev(&mut self, fd: i32, req: u64, arg: u64) -> Option<Result<i64, i32>> {
        self.inner.lock().unwrap().ioctl_char_dev(fd, req, arg)
    }

    pub fn read(&mut self, fd: i32, buf: &mut [u8]) -> Result<usize, i32> {
        self.read_with_tid(fd, 0, buf)
    }

    pub fn read_with_tid(&mut self, fd: i32, tid: u32, buf: &mut [u8]) -> Result<usize, i32> {
        self.read_interruptible(fd, tid, buf, || false)
    }

    pub fn read_interruptible<F>(
        &mut self,
        fd: i32,
        tid: u32,
        buf: &mut [u8],
        should_interrupt: F,
    ) -> Result<usize, i32>
    where
        F: Fn() -> bool,
    {
        // Extract blocking IPC handles before dropping the `JailedFsCore` mutex so peer
        // threads can concurrently write/close without deadlocking on the FD table lock!
        let blocking = self.inner.lock().unwrap().extract_blocking_read_handle(fd);
        if let Some(handle) = blocking {
            return match handle {
                BlockingReadHandle::Pipe(r, nb) => r.read_interruptible(buf, nb, should_interrupt),
                BlockingReadHandle::EventFd(e, nb) => e.read(buf, nb),
                BlockingReadHandle::TimerFd(t, nb) => {
                    t.read_interruptible(buf, nb, should_interrupt)
                }
                BlockingReadHandle::SignalFd(s, nb) => {
                    s.read_interruptible(tid, buf, nb, should_interrupt)
                }
                BlockingReadHandle::UnixSocket(u, nb) => {
                    u.read_interruptible(buf, nb, should_interrupt)
                }
                BlockingReadHandle::Inotify(i, nb) => i.read(buf, nb),
                BlockingReadHandle::VirtSocket(net, sid, nb) => {
                    let (data, _) =
                        net.recvfrom_wait_interruptible(sid, buf.len(), nb, false, should_interrupt)?;
                    let n = data.len().min(buf.len());
                    buf[..n].copy_from_slice(&data[..n]);
                    Ok(n)
                }
            };
        }
        self.inner.lock().unwrap().read(fd, buf)
    }

    pub fn write(&mut self, fd: i32, data: &[u8], cap_effective: u64) -> Result<usize, i32> {
        self.write_interruptible(fd, data, cap_effective, || false)
    }

    pub fn write_interruptible<F>(
        &mut self,
        fd: i32,
        data: &[u8],
        cap_effective: u64,
        should_interrupt: F,
    ) -> Result<usize, i32>
    where
        F: Fn() -> bool,
    {
        let blocking = self.inner.lock().unwrap().extract_blocking_write_handle(fd);
        if let Some(handle) = blocking {
            return match handle {
                BlockingWriteHandle::Pipe(w, nb) => {
                    w.write_interruptible(data, nb, should_interrupt)
                }
                BlockingWriteHandle::EventFd(e, nb) => e.write(data, nb),
                BlockingWriteHandle::UnixSocket(u, nb) => {
                    u.write_interruptible(data, nb, should_interrupt)
                }
            };
        }
        self.inner.lock().unwrap().write(fd, data, cap_effective)
    }

    pub fn event_bus(&self) -> Arc<EventBus> {
        self.inner.lock().unwrap().event_bus()
    }

    pub fn reset_after_fork(&mut self) -> Arc<EventBus> {
        self.inner.lock().unwrap().reset_event_bus_after_fork()
    }

    pub fn rebind_signalfds_after_fork(&mut self, new_signals: Arc<SignalState>) {
        self.inner.lock().unwrap().rebind_signalfds(new_signals);
    }

    pub fn pipe2(&mut self, flags: i32) -> Result<(i32, i32), i32> {
        self.inner.lock().unwrap().pipe2(flags)
    }

    pub fn eventfd2(&mut self, initval: u32, flags: i32) -> Result<i32, i32> {
        self.inner.lock().unwrap().eventfd2(initval, flags)
    }

    pub fn timerfd_create(&mut self, clock_id: i32, flags: i32) -> Result<i32, i32> {
        self.inner.lock().unwrap().timerfd_create(clock_id, flags)
    }

    pub fn timerfd_settime(
        &self,
        fd: i32,
        flags: i32,
        new_spec: &LinuxItimerspec,
        mono_now: Duration,
    ) -> Result<LinuxItimerspec, i32> {
        let tfd = self.inner.lock().unwrap().timerfd_get(fd)?;
        tfd.settime(flags, new_spec, mono_now)
    }

    pub fn timerfd_gettime(&self, fd: i32) -> Result<LinuxItimerspec, i32> {
        let tfd = self.inner.lock().unwrap().timerfd_get(fd)?;
        Ok(tfd.gettime())
    }

    pub fn signalfd4(
        &mut self,
        fd: i32,
        mask: u64,
        flags: i32,
        signals: Arc<SignalState>,
    ) -> Result<i32, i32> {
        self.inner
            .lock()
            .unwrap()
            .signalfd4(fd, mask, flags, signals)
    }

    pub fn unix_socketpair(
        &mut self,
        is_dgram: bool,
        nonblocking: bool,
        cloexec: bool,
    ) -> Result<(i32, i32), i32> {
        self.inner
            .lock()
            .unwrap()
            .unix_socketpair(is_dgram, nonblocking, cloexec)
    }

    pub fn unix_socket_send(&self, fd: i32, data: &[u8], dontwait: bool) -> Option<Result<usize, i32>> {
        let (sock, nb) = {
            let g = self.inner.lock().unwrap();
            let slot = g.fds.get(&fd)?;
            let FdEntry::UnixSocket(ref u) = slot.entry else {
                return None;
            };
            (u.try_clone(), (slot.status_flags & O_NONBLOCK) != 0 || dontwait)
        };
        Some(sock.write(data, nb))
    }

    pub fn unix_socket_recv(&self, fd: i32, buf: &mut [u8], dontwait: bool) -> Option<Result<usize, i32>> {
        self.unix_socket_recv_ex(fd, buf, dontwait, false, false)
            .map(|r| r.map(|(n, _)| n))
    }

    pub fn unix_socket_recv_ex(
        &self,
        fd: i32,
        buf: &mut [u8],
        dontwait: bool,
        peek: bool,
        trunc: bool,
    ) -> Option<Result<(usize, bool), i32>> {
        let (sock, nb) = {
            let g = self.inner.lock().unwrap();
            let slot = g.fds.get(&fd)?;
            let FdEntry::UnixSocket(ref u) = slot.entry else {
                return None;
            };
            (u.try_clone(), (slot.status_flags & O_NONBLOCK) != 0 || dontwait)
        };
        Some(sock.read_with_flags(buf, nb, peek, trunc, || false))
    }

    pub fn unix_socket_push_rights(&self, sockfd: i32, fds: &[i32]) -> Result<(), i32> {
        let g = self.inner.lock().unwrap();
        let sock = match g.fds.get(&sockfd).map(|s| &s.entry) {
            Some(FdEntry::UnixSocket(u)) => u.try_clone(),
            _ => return Err(EBADF),
        };
        let mut boxed: Vec<Box<dyn Any + Send>> = Vec::with_capacity(fds.len());
        for &f in fds {
            let dup = g.fds.get(&f).ok_or(EBADF)?.try_dup(false)?;
            boxed.push(Box::new(dup));
        }
        drop(g);
        sock.push_rights(boxed);
        Ok(())
    }

    pub fn unix_socket_pop_rights(
        &self,
        sockfd: i32,
        peek: bool,
        cloexec: bool,
    ) -> Vec<i32> {
        let sock = {
            let g = self.inner.lock().unwrap();
            let Some(FdEntry::UnixSocket(u)) = g.fds.get(&sockfd).map(|s| &s.entry) else {
                return Vec::new();
            };
            u.try_clone()
        };
        let Some(items) = sock.pop_rights(peek) else {
            return Vec::new();
        };
        let mut g = self.inner.lock().unwrap();
        let mut installed = Vec::with_capacity(items.len());
        for item in items {
            if let Ok(mut slot) = item.downcast::<FdSlot>() {
                slot.cloexec = cloexec;
                if let Ok(new_fd) = g.alloc_fd_from(0, *slot) {
                    installed.push(new_fd);
                }
            }
        }
        installed
    }

    pub fn unix_socket_shutdown(&self, fd: i32, how: i32) -> Option<Result<(), i32>> {
        let sock = {
            let g = self.inner.lock().unwrap();
            let slot = g.fds.get(&fd)?;
            let FdEntry::UnixSocket(ref u) = slot.entry else {
                return None;
            };
            u.try_clone()
        };
        Some(sock.shutdown(how))
    }

    pub fn inotify_init1(&mut self, flags: i32) -> Result<i32, i32> {
        self.inner.lock().unwrap().inotify_init1(flags)
    }

    pub fn inotify_add_watch(
        &self,
        fd: i32,
        raw_path: &str,
        mask: u32,
        proc_snap: &ProcSnapshot,
    ) -> Result<i32, i32> {
        self.inner
            .lock()
            .unwrap()
            .inotify_add_watch(fd, raw_path, mask, proc_snap)
    }

    pub fn inotify_rm_watch(&self, fd: i32, wd: i32) -> Result<(), i32> {
        self.inner.lock().unwrap().inotify_rm_watch(fd, wd)
    }

    pub fn epoll_create1(&mut self, flags: i32) -> Result<i32, i32> {
        self.inner.lock().unwrap().epoll_create1(flags)
    }

    pub fn epoll_ctl(
        &self,
        epfd: i32,
        op: i32,
        target_fd: i32,
        events: u32,
        data: u64,
    ) -> Result<(), i32> {
        // Validate and clone `Arc<EpollInstance>` under `JailedFsCore`, then DROP the
        // FD-table lock before acquiring `ep.inner` so lock order strictly matches
        // `epoll_pwait` (`ep.inner` -> `fs.inner`) with zero AB-BA deadlock hazard.
        let (ep, bus) = self
            .inner
            .lock()
            .unwrap()
            .prepare_epoll_ctl(epfd, op, target_fd)?;
        let res = match op {
            EPOLL_CTL_ADD => ep.add(target_fd, events, data),
            EPOLL_CTL_MOD => ep.modify(target_fd, events, data),
            EPOLL_CTL_DEL => ep.delete(target_fd),
            _ => Err(EINVAL),
        };
        if res.is_ok() && matches!(op, EPOLL_CTL_ADD | EPOLL_CTL_MOD) {
            bus.notify();
        }
        res
    }

    pub fn epoll_get(&self, epfd: i32) -> Result<Arc<EpollInstance>, i32> {
        self.inner.lock().unwrap().epoll_get(epfd)
    }

    pub fn poll_fd_readiness(&self, fd: i32, tid: u32) -> Option<(u32, Option<Instant>)> {
        self.inner.lock().unwrap().poll_fd_readiness(fd, tid)
    }

    pub fn poll_fd_readiness_with_seq(
        &self,
        fd: i32,
        tid: u32,
    ) -> Option<(u32, u64, Option<Instant>)> {
        self.inner
            .lock()
            .unwrap()
            .poll_fd_readiness_with_seq(fd, tid)
    }

    pub fn lseek(&mut self, fd: i32, offset: i64, whence: i32) -> Result<u64, i32> {
        self.inner.lock().unwrap().lseek(fd, offset, whence)
    }

    pub fn read_file_at(&mut self, fd: i32, offset: u64, len: usize) -> Result<Vec<u8>, i32> {
        self.inner.lock().unwrap().read_file_at(fd, offset, len)
    }

    pub fn write_file_at(&mut self, fd: i32, offset: u64, data: &[u8]) -> Result<usize, i32> {
        self.inner.lock().unwrap().write_file_at(fd, offset, data)
    }

    pub fn fstat(&self, fd: i32) -> Result<LinuxStat, i32> {
        self.inner.lock().unwrap().fstat(fd)
    }

    pub fn stat_path_ex(
        &self,
        dirfd: i32,
        raw_path: &str,
        nofollow: bool,
        proc_snap: &ProcSnapshot,
    ) -> Result<LinuxStat, i32> {
        self.inner
            .lock()
            .unwrap()
            .stat_path_ex(dirfd, raw_path, nofollow, proc_snap)
    }

    pub fn statfs_path(
        &self,
        dirfd: i32,
        raw_path: &str,
        proc_snap: &ProcSnapshot,
    ) -> Result<LinuxStatfs, i32> {
        self.inner
            .lock()
            .unwrap()
            .statfs_path(dirfd, raw_path, proc_snap)
    }

    pub fn fstatfs(&self, fd: i32) -> Result<LinuxStatfs, i32> {
        self.inner.lock().unwrap().fstatfs(fd)
    }

    pub fn readlink(
        &self,
        dirfd: i32,
        raw_path: &str,
        proc_snap: &ProcSnapshot,
    ) -> Result<String, i32> {
        self.inner
            .lock()
            .unwrap()
            .readlink(dirfd, raw_path, proc_snap)
    }

    pub fn chdir(&mut self, raw_path: &str, proc_snap: &ProcSnapshot) -> Result<(), i32> {
        self.inner.lock().unwrap().chdir(raw_path, proc_snap)
    }

    pub fn fchdir(&mut self, fd: i32) -> Result<(), i32> {
        self.inner.lock().unwrap().fchdir(fd)
    }

    pub fn access(
        &self,
        dirfd: i32,
        raw_path: &str,
        mode: i32,
        proc_snap: &ProcSnapshot,
    ) -> Result<(), i32> {
        self.inner
            .lock()
            .unwrap()
            .access(dirfd, raw_path, mode, proc_snap)
    }

    pub fn fchmod(&mut self, fd: i32, mode: u32) -> Result<(), i32> {
        self.inner.lock().unwrap().fchmod(fd, mode)
    }

    pub fn fchmodat(
        &mut self,
        dirfd: i32,
        raw_path: &str,
        mode: u32,
        flags: i32,
    ) -> Result<(), i32> {
        self.inner
            .lock()
            .unwrap()
            .fchmodat(dirfd, raw_path, mode, flags)
    }

    pub fn truncate_path(&mut self, dirfd: i32, raw_path: &str, length: u64) -> Result<(), i32> {
        self.inner
            .lock()
            .unwrap()
            .truncate_path(dirfd, raw_path, length)
    }

    pub fn utimensat(
        &mut self,
        dirfd: i32,
        raw_path: Option<&str>,
        atime: Option<SystemTime>,
        mtime: Option<SystemTime>,
        nofollow: bool,
    ) -> Result<(), i32> {
        self.inner
            .lock()
            .unwrap()
            .utimensat(dirfd, raw_path, atime, mtime, nofollow)
    }

    pub fn chroot(&mut self, raw_path: &str) -> Result<FsPathRule, i32> {
        self.inner.lock().unwrap().chroot(raw_path)
    }

    pub fn getdents64(&mut self, fd: i32, max_bytes: usize) -> Result<Vec<u8>, i32> {
        self.inner.lock().unwrap().getdents64(fd, max_bytes)
    }

    pub fn mkdirat(
        &mut self,
        dirfd: i32,
        raw_path: &str,
        mode: u32,
        umask: u32,
    ) -> Result<(), i32> {
        self.inner
            .lock()
            .unwrap()
            .mkdirat(dirfd, raw_path, mode, umask)
    }

    pub fn prepare_mknodat(
        &mut self,
        dirfd: i32,
        raw_path: &str,
        mode: u32,
        umask: u32,
    ) -> Result<Option<(PathBuf, u32)>, i32> {
        self.inner
            .lock()
            .unwrap()
            .prepare_mknodat(dirfd, raw_path, mode, umask)
    }

    pub fn unlinkat(&mut self, dirfd: i32, raw_path: &str, flags: i32) -> Result<(), i32> {
        self.inner.lock().unwrap().unlinkat(dirfd, raw_path, flags)
    }

    pub fn renameat2(
        &mut self,
        olddirfd: i32,
        old_raw: &str,
        newdirfd: i32,
        new_raw: &str,
        flags: u32,
    ) -> Result<(), i32> {
        self.inner
            .lock()
            .unwrap()
            .renameat2(olddirfd, old_raw, newdirfd, new_raw, flags)
    }

    pub fn linkat(
        &mut self,
        olddirfd: i32,
        old_raw: &str,
        newdirfd: i32,
        new_raw: &str,
        flags: i32,
    ) -> Result<(), i32> {
        self.inner
            .lock()
            .unwrap()
            .linkat(olddirfd, old_raw, newdirfd, new_raw, flags)
    }

    pub fn check_chown_allowed(
        &self,
        uid: u32,
        gid: u32,
        cur_uid: u32,
        cur_gid: u32,
    ) -> Result<(), i32> {
        self.inner
            .lock()
            .unwrap()
            .check_chown_allowed(uid, gid, cur_uid, cur_gid)
    }

    pub fn symlinkat(
        &mut self,
        target: &str,
        newdirfd: i32,
        link_raw: &str,
    ) -> Result<(), i32> {
        self.inner
            .lock()
            .unwrap()
            .symlinkat(target, newdirfd, link_raw)
    }

    pub fn fsync(&mut self, fd: i32, datasync: bool) -> Result<(), i32> {
        self.inner.lock().unwrap().fsync(fd, datasync)
    }

    pub fn ftruncate(&mut self, fd: i32, length: u64) -> Result<(), i32> {
        self.inner.lock().unwrap().ftruncate(fd, length)
    }

    pub fn fuse_device_parts(
        &self,
        fd: i32,
    ) -> Option<(Arc<FuseTransport>, Arc<PassthroughTable>, Arc<FuseVfs>)> {
        self.inner.lock().unwrap().fuse_device_parts(fd)
    }

    pub fn clone_fuse_device_fd(&mut self, dst_fd: i32, src_fd: i32) -> Result<(), i32> {
        self.inner
            .lock()
            .unwrap()
            .clone_fuse_device_fd(dst_fd, src_fd)
    }

    pub fn clone_backing_file(&self, fd: i32) -> Result<Arc<dyn BackingFile>, i32> {
        self.inner.lock().unwrap().clone_backing_file(fd)
    }

    pub fn mount_fuse(&mut self, target_raw: &str, opts: &str) -> Result<(), i32> {
        self.inner.lock().unwrap().mount_fuse(target_raw, opts)
    }

    pub fn umount_fuse(&mut self, target_raw: &str) -> Result<(), i32> {
        self.inner.lock().unwrap().umount_fuse(target_raw)
    }

    pub fn io_uring_setup(
        &mut self,
        entries: u32,
        params_in: &IoUringParams,
        backend: Arc<dyn UringBackend>,
    ) -> Result<(i32, [u8; IoUringParams::SIZE]), i32> {
        self.inner
            .lock()
            .unwrap()
            .io_uring_setup(entries, params_in, backend)
    }

    pub fn is_io_uring_fd(&self, fd: i32) -> bool {
        self.inner.lock().unwrap().is_io_uring_fd(fd)
    }

    pub fn io_uring_get(&self, fd: i32) -> Option<Arc<IoUringEngine>> {
        self.inner.lock().unwrap().io_uring_get(fd)
    }

    pub fn alloc_virt_socket_fd(
        &mut self,
        sock_id: VirtSockId,
        nonblocking: bool,
        cloexec: bool,
    ) -> Result<i32, i32> {
        self.inner
            .lock()
            .unwrap()
            .alloc_virt_socket_fd(sock_id, nonblocking, cloexec)
    }

    pub fn virt_socket_info(&self, fd: i32) -> Option<(VirtSockId, bool)> {
        self.inner.lock().unwrap().virt_socket_info(fd)
    }

    pub fn create_landlock_ruleset(&mut self, handled_access_fs: u64) -> Result<i32, i32> {
        self.inner
            .lock()
            .unwrap()
            .create_landlock_ruleset(handled_access_fs)
    }

    pub fn create_landlock_ruleset_ex(
        &mut self,
        handled_access_fs: u64,
        handled_access_net: u64,
    ) -> Result<i32, i32> {
        self.inner
            .lock()
            .unwrap()
            .create_landlock_ruleset_ex(handled_access_fs, handled_access_net)
    }

    pub fn add_landlock_path_rule(
        &mut self,
        ruleset_fd: i32,
        parent_fd: i32,
        allowed_access: u64,
    ) -> Result<(), i32> {
        self.inner
            .lock()
            .unwrap()
            .add_landlock_path_rule(ruleset_fd, parent_fd, allowed_access)
    }

    pub fn enforce_landlock_ruleset(
        &mut self,
        ruleset_fd: i32,
    ) -> Result<(u64, Vec<FsPathRule>), i32> {
        self.inner
            .lock()
            .unwrap()
            .enforce_landlock_ruleset(ruleset_fd)
    }

    pub fn enforce_landlock_ruleset_ex(
        &mut self,
        ruleset_fd: i32,
    ) -> Result<(u64, u64, Vec<FsPathRule>), i32> {
        self.inner
            .lock()
            .unwrap()
            .enforce_landlock_ruleset_ex(ruleset_fd)
    }
}

fn seek_cursor(cur: i64, len: i64, offset: i64, whence: i32) -> Result<u64, i32> {
    let target = match whence {
        SEEK_SET => offset,
        SEEK_CUR => cur.checked_add(offset).ok_or(EINVAL)?,
        SEEK_END => len.checked_add(offset).ok_or(EINVAL)?,
        _ => return Err(EINVAL),
    };
    if target < 0 {
        return Err(EINVAL);
    }
    Ok(target as u64)
}

fn encode_dirents(
    list: &[(u64, u8, String)],
    cursor: &mut usize,
    max_bytes: usize,
) -> Result<Vec<u8>, i32> {
    let mut out = Vec::new();
    while *cursor < list.len() {
        let (ino, dtype, ref name) = list[*cursor];
        let name_bytes = name.as_bytes();
        let raw_len = 19 + name_bytes.len() + 1;
        let reclen = (raw_len + 7) & !7;
        if out.len() + reclen > max_bytes {
            if out.is_empty() {
                return Err(EINVAL);
            }
            break;
        }
        let d_off = (*cursor + 1) as i64;
        out.extend_from_slice(&ino.to_le_bytes());
        out.extend_from_slice(&d_off.to_le_bytes());
        out.extend_from_slice(&(reclen as u16).to_le_bytes());
        out.push(dtype);
        out.extend_from_slice(name_bytes);
        out.push(0);
        while out.len() % 8 != 0 {
            out.push(0);
        }
        *cursor += 1;
    }
    Ok(out)
}

/// Normalize a virtual path lexically, clamping `..` strictly at `/`.
pub fn normalize_virtual_path(base: &Path, rel: &Path) -> PathBuf {
    let mut parts: Vec<String> = Vec::new();
    let combined = if rel.is_absolute() {
        rel.to_path_buf()
    } else {
        base.join(rel)
    };
    for comp in combined.components() {
        match comp {
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir => {
                parts.pop();
            }
            Component::Normal(s) => {
                parts.push(s.to_string_lossy().into_owned());
            }
            Component::Prefix(_) => {}
        }
    }
    let mut out = PathBuf::from("/");
    for p in parts {
        out.push(p);
    }
    out
}

fn meta_to_linux_stat(m: &Metadata) -> LinuxStat {
    LinuxStat {
        st_dev: m.dev(),
        st_ino: m.ino(),
        st_nlink: m.nlink(),
        st_mode: m.mode(),
        st_uid: m.uid(),
        st_gid: m.gid(),
        pad0: 0,
        st_rdev: m.rdev(),
        st_size: m.size() as i64,
        st_blksize: m.blksize() as i64,
        st_blocks: m.blocks() as i64,
        st_atime: m.atime(),
        st_atime_nsec: m.atime_nsec(),
        st_mtime: m.mtime(),
        st_mtime_nsec: m.mtime_nsec(),
        st_ctime: m.ctime(),
        st_ctime_nsec: m.ctime_nsec(),
    }
}

/// Convert a FUSE daemon's `FUSE_STATFS` reply into a Linux `struct statfs` (`FUSE_SUPER_MAGIC`),
/// falling back cleanly to default FUSE statistics if the daemon returns `-ENOSYS`.
fn fuse_statfs_to_linux(vfs: &FuseVfs, ino: u64) -> Result<LinuxStatfs, i32> {
    const FUSE_SUPER_MAGIC: i64 = 0x6573_5546;
    match vfs.statfs(ino) {
        Ok(out) => {
            let bsize = if out.st.bsize > 0 {
                i64::from(out.st.bsize)
            } else {
                4096
            };
            let frsize = if out.st.frsize > 0 {
                i64::from(out.st.frsize)
            } else {
                bsize
            };
            let namelen = if out.st.namelen > 0 {
                i64::from(out.st.namelen)
            } else {
                255
            };
            Ok(LinuxStatfs {
                f_type: FUSE_SUPER_MAGIC,
                f_bsize: bsize,
                f_blocks: out.st.blocks,
                f_bfree: out.st.bfree,
                f_bavail: out.st.bavail,
                f_files: out.st.files,
                f_ffree: out.st.ffree,
                f_fsid: [0, 0],
                f_namelen: namelen,
                f_frsize: frsize,
                f_flags: 0,
            })
        }
        Err(FuseError::Errno(e)) if e == ENOSYS => Ok(LinuxStatfs {
            f_type: FUSE_SUPER_MAGIC,
            ..LinuxStatfs::hypercage_default()
        }),
        Err(e) => Err(e.to_errno()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn virtual_path_traversal_clamped_at_root() {
        assert_eq!(
            normalize_virtual_path(Path::new("/sub/dir"), Path::new("../../../../etc/passwd")),
            PathBuf::from("/etc/passwd")
        );
        assert_eq!(
            normalize_virtual_path(Path::new("/"), Path::new("../..")),
            PathBuf::from("/")
        );
    }
}
