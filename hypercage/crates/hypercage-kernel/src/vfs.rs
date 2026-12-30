//! Safe canonical jailed/transparent VFS (`JailedFs`), virtual FD table,
//! Rust-synthesized `/proc`/`/sys`/`/dev` overlay, and stacked virtual Landlock enforcement.

use std::any::Any;
use std::collections::{BTreeMap, VecDeque};
use std::fs::{DirBuilder, File, FileTimes, Metadata, OpenOptions, Permissions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{
    DirBuilderExt, FileExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt,
};
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use hypercage_abi::errno::{
    self, E2BIG, EACCES, EAGAIN, EBADF, EBADFD, EBUSY, EEXIST, EFBIG, EINVAL, EIO, EISDIR, ELOOP,
    EMFILE, ENODATA, ENODEV, ENOENT, ENOMSG, ENOSPC, ENOSYS, ENOTDIR, ENOTEMPTY, ENOTSOCK, ENOTTY,
    ENXIO, EOPNOTSUPP, EPERM, ERANGE, EROFS, ESPIPE, ESTALE, EXDEV,
};
use hypercage_abi::ratchet::FsPathRule;
use hypercage_abi::structs::{LinuxFlock, LinuxItimerspec, LinuxStat, LinuxStatfs};
use hypercage_abi::HostFileLockBackend;
use hypercage_abi::syscall::{
    AT_EMPTY_PATH, AT_FDCWD, AT_NO_AUTOMOUNT, AT_RECURSIVE, AT_REMOVEDIR, AT_SYMLINK_FOLLOW,
    AT_SYMLINK_NOFOLLOW, CLOSE_RANGE_CLOEXEC, CLOSE_RANGE_UNSHARE, DN_ACCESS, DN_ATTRIB,
    DN_CREATE, DN_DELETE, DN_MODIFY, DN_MULTISHOT, DN_RENAME, EFD_CLOEXEC, EFD_NONBLOCK,
    EFD_SEMAPHORE, EPOLL_CLOEXEC, EPOLL_CTL_ADD, EPOLL_CTL_DEL, EPOLL_CTL_MOD, EXT4_SUPER_MAGIC,
    FALLOC_FL_KEEP_SIZE, FALLOC_FL_PUNCH_HOLE, FALLOC_FL_ZERO_RANGE, FD_CLOEXEC,
    FSCONFIG_CMD_CREATE, FSCONFIG_CMD_CREATE_EXCL, FSCONFIG_CMD_RECONFIGURE, FSCONFIG_SET_BINARY,
    FSCONFIG_SET_FD, FSCONFIG_SET_FLAG, FSCONFIG_SET_PATH, FSCONFIG_SET_PATH_EMPTY,
    FSCONFIG_SET_STRING, FSMOUNT_CLOEXEC, FSOPEN_CLOEXEC, FSPICK_CLOEXEC, FSPICK_EMPTY_PATH,
    FSPICK_NO_AUTOMOUNT, FSPICK_SYMLINK_NOFOLLOW, F_ADD_SEALS, F_CREATED_QUERY, F_DUPFD,
    F_DUPFD_CLOEXEC, F_GETFD, F_GETFL, F_GETLEASE, F_GETLK, F_GETOWN, F_GETSIG, F_GET_SEALS,
    F_NOTIFY, F_OFD_GETLK, F_OFD_SETLK, F_OFD_SETLKW, F_RDLCK, F_SEAL_FUTURE_WRITE, F_SEAL_GROW,
    F_SEAL_SEAL, F_SEAL_SHRINK, F_SEAL_WRITE, F_SETFD, F_SETFL, F_SETLEASE, F_SETLK, F_SETLKW,
    F_SETOWN, F_SETSIG, F_UNLCK, F_WRLCK, IN_ACCESS, IN_ATTRIB, IN_CLOEXEC, IN_CLOSE_NOWRITE,
    IN_CLOSE_WRITE, IN_CREATE, IN_DELETE, IN_DELETE_SELF, IN_DONT_FOLLOW, IN_ISDIR, IN_MODIFY,
    IN_MOVED_FROM, IN_MOVED_TO, IN_MOVE_SELF, IN_NONBLOCK, IN_ONLYDIR, IN_OPEN,
    LANDLOCK_ACCESS_FS_ABI_V5, LANDLOCK_ACCESS_FS_ALL_READ, LANDLOCK_ACCESS_FS_ALL_WRITE,
    LANDLOCK_ACCESS_FS_EXECUTE, LANDLOCK_ACCESS_FS_FILE_ONLY, LANDLOCK_ACCESS_FS_IOCTL_DEV,
    LANDLOCK_ACCESS_FS_MAKE_BLOCK, LANDLOCK_ACCESS_FS_MAKE_CHAR, LANDLOCK_ACCESS_FS_MAKE_DIR,
    LANDLOCK_ACCESS_FS_MAKE_FIFO, LANDLOCK_ACCESS_FS_MAKE_REG, LANDLOCK_ACCESS_FS_MAKE_SOCK,
    LANDLOCK_ACCESS_FS_MAKE_SYM, LANDLOCK_ACCESS_FS_READ_DIR, LANDLOCK_ACCESS_FS_READ_FILE,
    LANDLOCK_ACCESS_FS_REFER, LANDLOCK_ACCESS_FS_REMOVE_DIR, LANDLOCK_ACCESS_FS_REMOVE_FILE,
    LANDLOCK_ACCESS_FS_TRUNCATE, LANDLOCK_ACCESS_FS_WRITE_FILE, LANDLOCK_ACCESS_NET_ABI_V4,
    LANDLOCK_SCOPE_ABI_V6, LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET, LANDLOCK_SCOPE_SIGNAL, LOCK_EX,
    LOCK_NB, LOCK_SH, LOCK_UN, MFD_ALLOW_SEALING, MFD_CLOEXEC, MFD_EXEC, MFD_NOEXEC_SEAL,
    MOUNT_ATTR_IDMAP, MOUNT_ATTR_NOATIME, MOUNT_ATTR_NODEV, MOUNT_ATTR_NODIRATIME,
    MOUNT_ATTR_NOEXEC, MOUNT_ATTR_NOSUID, MOUNT_ATTR_NOSYMFOLLOW, MOUNT_ATTR_RDONLY,
    MOUNT_ATTR_RELATIME, MOUNT_ATTR_STRICTATIME, MOUNT_ATTR__ATIME, MOVE_MOUNT_BENEATH,
    MOVE_MOUNT_F_AUTOMOUNTS, MOVE_MOUNT_F_EMPTY_PATH, MOVE_MOUNT_F_SYMLINKS, MOVE_MOUNT_SET_GROUP,
    MOVE_MOUNT_T_AUTOMOUNTS, MOVE_MOUNT_T_EMPTY_PATH, MOVE_MOUNT_T_SYMLINKS, MS_BIND, MS_MOVE,
    MS_NOATIME, MS_NODEV, MS_NODIRATIME, MS_NOEXEC, MS_NOSUID, MS_NOSYMFOLLOW, MS_PRIVATE,
    MS_RDONLY, MS_REC, MS_RELATIME, MS_REMOUNT, MS_SHARED, MS_SLAVE, MS_STRICTATIME,
    MS_SYNCHRONOUS, MS_UNBINDABLE, OPEN_TREE_CLOEXEC, OPEN_TREE_CLONE, O_ACCMODE, O_APPEND,
    O_ASYNC, O_CLOEXEC, O_CREAT, O_DIRECTORY, O_EXCL, O_NOFOLLOW, O_NONBLOCK, O_PATH, O_RDONLY,
    O_RDWR, O_TRUNC, O_WRONLY, PIDFD_NONBLOCK, POLLIN, POLLOUT, PROC_SUPER_MAGIC, RENAME_EXCHANGE,
    RENAME_NOREPLACE, RENAME_WHITEOUT, RESOLVE_BENEATH, RESOLVE_CACHED, RESOLVE_IN_ROOT,
    RESOLVE_NO_MAGICLINKS, RESOLVE_NO_SYMLINKS, RESOLVE_NO_XDEV, R_OK, SEEK_CUR, SEEK_DATA,
    SEEK_END, SEEK_HOLE, SEEK_SET, SFD_CLOEXEC, SFD_NONBLOCK, ST_NOATIME, ST_NODEV, ST_NODIRATIME,
    ST_NOEXEC, ST_NOSUID, ST_NOSYMFOLLOW, ST_RDONLY, ST_RELATIME, ST_SYNCHRONOUS, SYSFS_MAGIC,
    S_IFBLK, S_IFCHR, S_IFIFO, S_IFMT, S_IFREG, S_IFSOCK, TFD_CLOEXEC, TFD_NONBLOCK, TMPFS_MAGIC,
    W_OK, XATTR_CREATE, XATTR_REPLACE, X_OK,
};
use hypercage_container::fs as sysfs;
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
    create_pipe_pair_with_backend, create_unix_socketpair_typed, EpollInstance, EventFd,
    InotifyInstance, PidFd, PipeReader, PipeWriter, SignalFd, TimerFd, UnixSocketEnd,
};
use crate::net::VirtNetContext;
use crate::sync::{EventBus, SignalState};
use crate::virtfs::{
    lookup_virtual_path, stat_for_virtual_target, ProcSnapshot, ProcWritableKind, UserNsState,
    VirtualCharDevice, VirtualDeviceFactory, VirtualFsState, VirtualTarget, VirtualTimeState,
};

/// Linux `FS_IOC_GETFLAGS` / `FS_IOC_SETFLAGS` inode flag bits.
pub const FS_IMMUTABLE_FL: u32 = 0x0000_0010;
pub const FS_APPEND_FL: u32 = 0x0000_0020;

/// Per-mount propagation mode for `/proc/self/mountinfo` and `mount_setattr(2)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MountPropagation {
    #[default]
    Private,
    Shared(u32),
    Slave(u32),
    SharedAndSlave(u32, u32),
    Unbindable,
}

/// Per-mountpoint metadata tracked for `statfs(2)`, `mount03`, `/proc/self/mountinfo`,
/// and the modern Linux Mount API (`fsopen`/`fsconfig`/`fsmount`/`fspick`/`open_tree`/`move_mount`/`mount_setattr`).
#[derive(Debug, Clone)]
pub struct MountAttrMeta {
    pub flags: u64,
    pub propagation: MountPropagation,
    pub mount_id: u32,
}

impl Default for MountAttrMeta {
    fn default() -> Self {
        Self {
            flags: MS_RELATIME,
            propagation: MountPropagation::Private,
            mount_id: 1,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FsContextMode {
    Creating,
    Created,
    Reconfiguring(PathBuf),
}

/// In-VMM filesystem context fd state created by `fsopen(2)` or `fspick(2)`.
#[derive(Debug, Clone)]
pub struct FsContextState {
    pub fsname: String,
    pub mode: FsContextMode,
    pub source: Option<String>,
    pub flags: u64,
    pub size_limit: Option<usize>,
    pub total_opt_bytes: usize,
}

/// In-VMM mount-tree fd state created by `fsmount(2)` or `open_tree(2)`.
#[derive(Debug, Clone)]
pub struct MountTreeState {
    pub host_path: PathBuf,
    pub source_vpath: PathBuf,
    pub fstype: String,
    pub flags: u64,
    pub size_limit: Option<usize>,
    pub propagation: MountPropagation,
    pub detached: bool,
    pub attached: bool,
    pub is_dir: bool,
    /// True when cloned from a host-locked read-only mount (`--ro-root` / `--ro-bind`);
    /// guest `mount_setattr`/`move_mount` may never clear `MS_RDONLY`.
    pub locked_ro: bool,
}

/// Hard cap on guest-created dynamic mounts (bind, move_mount, overlay, in-memory tmpfs).
pub const MAX_GUEST_MOUNTS: usize = 4096;
/// Separate cap on host-backed ephemeral tmpfs/`fsmount` directories to prevent
/// host `/dev/shm` inode exhaustion even when dynamic mount tables grow large.
pub const MAX_EPHEMERAL_TMPFS_DIRS: usize = 256;

/// File handle metadata recorded by `name_to_handle_at(2)`.
#[derive(Debug, Clone)]
pub struct FileHandleRecord {
    pub vpath: PathBuf,
    pub mount_id: u32,
    pub is_symlink: bool,
}

fn mount_flags_to_statfs_flags(flags: u64) -> i64 {
    const ST_VALID: i64 = 0x0020;
    let mut out = ST_VALID;
    if (flags & MS_RDONLY) != 0 {
        out |= ST_RDONLY;
    }
    if (flags & MS_NOSUID) != 0 {
        out |= ST_NOSUID;
    }
    if (flags & MS_NODEV) != 0 {
        out |= ST_NODEV;
    }
    if (flags & MS_NOEXEC) != 0 {
        out |= ST_NOEXEC;
    }
    if (flags & MS_SYNCHRONOUS) != 0 {
        out |= ST_SYNCHRONOUS;
    }
    if (flags & MS_NOATIME) != 0 {
        out |= ST_NOATIME;
    }
    if (flags & MS_NODIRATIME) != 0 {
        out |= ST_NODIRATIME;
    }
    if (flags & MS_RELATIME) != 0 {
        out |= ST_RELATIME;
    }
    if (flags & MS_NOSYMFOLLOW) != 0 {
        out |= ST_NOSYMFOLLOW;
    }
    out
}

fn mount_attr_bits_to_ms_flags(attr_bits: u64) -> u64 {
    let mut ms = 0u64;
    if (attr_bits & MOUNT_ATTR_RDONLY) != 0 {
        ms |= MS_RDONLY;
    }
    if (attr_bits & MOUNT_ATTR_NOSUID) != 0 {
        ms |= MS_NOSUID;
    }
    if (attr_bits & MOUNT_ATTR_NODEV) != 0 {
        ms |= MS_NODEV;
    }
    if (attr_bits & MOUNT_ATTR_NOEXEC) != 0 {
        ms |= MS_NOEXEC;
    }
    if (attr_bits & MOUNT_ATTR_NODIRATIME) != 0 {
        ms |= MS_NODIRATIME;
    }
    if (attr_bits & MOUNT_ATTR_NOSYMFOLLOW) != 0 {
        ms |= MS_NOSYMFOLLOW;
    }
    match attr_bits & MOUNT_ATTR__ATIME {
        MOUNT_ATTR_NOATIME => ms |= MS_NOATIME,
        MOUNT_ATTR_STRICTATIME => ms |= MS_STRICTATIME,
        _ => {}
    }
    ms
}

fn apply_mount_setattr_bits(cur_flags: u64, attr_set: u64, attr_clr: u64) -> Result<u64, i32> {
    let valid_mask = MOUNT_ATTR_RDONLY
        | MOUNT_ATTR_NOSUID
        | MOUNT_ATTR_NODEV
        | MOUNT_ATTR_NOEXEC
        | MOUNT_ATTR__ATIME
        | MOUNT_ATTR_NODIRATIME
        | MOUNT_ATTR_IDMAP
        | MOUNT_ATTR_NOSYMFOLLOW;
    if ((attr_set | attr_clr) & !valid_mask) != 0 {
        return Err(EINVAL);
    }
    let atime_clr = attr_clr & MOUNT_ATTR__ATIME;
    let atime_set = attr_set & MOUNT_ATTR__ATIME;
    if atime_clr != 0 && atime_clr != MOUNT_ATTR__ATIME {
        return Err(EINVAL);
    }
    if atime_set != 0 && atime_clr == 0 {
        return Err(EINVAL);
    }
    if !matches!(
        atime_set,
        MOUNT_ATTR_RELATIME | MOUNT_ATTR_NOATIME | MOUNT_ATTR_STRICTATIME
    ) {
        return Err(EINVAL);
    }
    let mut next = cur_flags;
    if (attr_clr & MOUNT_ATTR_RDONLY) != 0 {
        next &= !MS_RDONLY;
    }
    if (attr_clr & MOUNT_ATTR_NOSUID) != 0 {
        next &= !MS_NOSUID;
    }
    if (attr_clr & MOUNT_ATTR_NODEV) != 0 {
        next &= !MS_NODEV;
    }
    if (attr_clr & MOUNT_ATTR_NOEXEC) != 0 {
        next &= !MS_NOEXEC;
    }
    if (attr_clr & MOUNT_ATTR_NODIRATIME) != 0 {
        next &= !MS_NODIRATIME;
    }
    if (attr_clr & MOUNT_ATTR_NOSYMFOLLOW) != 0 {
        next &= !MS_NOSYMFOLLOW;
    }
    if atime_clr == MOUNT_ATTR__ATIME {
        next &= !(MS_NOATIME | MS_RELATIME | MS_STRICTATIME);
        match atime_set {
            MOUNT_ATTR_NOATIME => next |= MS_NOATIME,
            MOUNT_ATTR_STRICTATIME => next |= MS_STRICTATIME,
            MOUNT_ATTR_RELATIME => next |= MS_RELATIME,
            _ => {}
        }
    }
    next |= mount_attr_bits_to_ms_flags(attr_set & !MOUNT_ATTR__ATIME);
    Ok(next)
}

fn format_mount_opts(flags: u64) -> String {
    let mut parts: Vec<&'static str> = Vec::with_capacity(8);
    parts.push(if (flags & MS_RDONLY) != 0 { "ro" } else { "rw" });
    if (flags & MS_NOSUID) != 0 {
        parts.push("nosuid");
    }
    if (flags & MS_NODEV) != 0 {
        parts.push("nodev");
    }
    if (flags & MS_NOEXEC) != 0 {
        parts.push("noexec");
    }
    if (flags & MS_NOATIME) != 0 {
        parts.push("noatime");
    }
    if (flags & MS_NODIRATIME) != 0 {
        parts.push("nodiratime");
    }
    if (flags & MS_RELATIME) != 0 && (flags & (MS_NOATIME | MS_STRICTATIME)) == 0 {
        parts.push("relatime");
    }
    if (flags & MS_NOSYMFOLLOW) != 0 {
        parts.push("nosymfollow");
    }
    parts.join(",")
}

fn format_propagation_fields(prop: MountPropagation) -> String {
    match prop {
        MountPropagation::Private => String::new(),
        MountPropagation::Shared(g) => format!(" shared:{g}"),
        MountPropagation::Slave(m) => format!(" master:{m}"),
        MountPropagation::SharedAndSlave(g, m) => format!(" shared:{g} master:{m}"),
        MountPropagation::Unbindable => " unbindable".to_string(),
    }
}

fn is_supported_fsopen_type(fsname: &str) -> bool {
    matches!(
        fsname,
        "tmpfs" | "ramfs" | "shm" | "proc" | "sysfs" | "devtmpfs" | "devpts" | "overlay"
            | "cgroup" | "cgroup2" | "bpf" | "mqueue" | "fuse"
    ) || fsname.starts_with("fuse.")
}

const FUSE_INIT_WAIT_TIMEOUT: Duration = Duration::from_secs(5);

/// FDs reserved for host VMM internals (`/dev/kvm`, signal pipes, reactor, sockets).
pub const VMM_FD_RESERVE: u64 = 256;
/// Minimum dynamic guest FD budget even under tight host `RLIMIT_NOFILE`.
pub const MIN_HOST_FD_BUDGET: u64 = 1024;
/// Upper bound on guest FD numbers (matching Linux `sysctl_nr_open`).
pub const HARD_MAX_FDS: i32 = 1_048_576;

/// Compute the live host-backed guest FD ceiling from `RLIMIT_NOFILE`,
/// reserving `VMM_FD_RESERVE` FDs for host VMM internals.
pub fn dynamic_max_fds_from_host() -> i32 {
    let (host_cur, _host_max) = hypercage_container::host_nofile_limits();
    host_cur
        .saturating_sub(VMM_FD_RESERVE)
        .clamp(MIN_HOST_FD_BUDGET, HARD_MAX_FDS as u64) as i32
}

/// Additional read-only bind mount visible inside the sandbox.
#[derive(Debug, Clone)]
pub struct MountSpec {
    pub host_path: PathBuf,
    pub guest_path: PathBuf,
}

#[derive(Debug, Clone)]
pub(crate) struct BindMount {
    pub(crate) host_path: PathBuf,
    pub(crate) guest_path: PathBuf,
    pub(crate) writable: bool,
    pub(crate) is_old_root: bool,
    /// Dirfd anchor (`O_PATH | O_DIRECTORY | O_CLOEXEC` on Linux,
    /// `O_RDONLY | O_DIRECTORY | O_CLOEXEC` on macOS) for directory bind mounts.
    pub(crate) host_dir_fd: Option<Arc<OwnedFd>>,
    /// Parent dirfd + verified leaf component for single-file bind mounts
    /// (e.g. `/etc/resolv.conf`).
    pub(crate) host_file_anchor: Option<sysfs::HostFileAnchor>,
}

impl BindMount {
    pub(crate) fn new(
        host_path: PathBuf,
        guest_path: PathBuf,
        writable: bool,
        is_old_root: bool,
    ) -> Self {
        let (host_dir_fd, host_file_anchor) = match sysfs::open_mount_anchor(&host_path) {
            Ok(sysfs::HostMountAnchor::Dir(fd)) => (Some(fd), None),
            Ok(sysfs::HostMountAnchor::SingleFile(fa)) => (None, Some(fa)),
            Err(_) => (None, None),
        };
        Self {
            host_path,
            guest_path,
            writable,
            is_old_root,
            host_dir_fd,
            host_file_anchor,
        }
    }

    pub(crate) fn with_dir_fd(
        host_path: PathBuf,
        guest_path: PathBuf,
        writable: bool,
        is_old_root: bool,
        dir_fd: Arc<OwnedFd>,
    ) -> Self {
        Self {
            host_path,
            guest_path,
            writable,
            is_old_root,
            host_dir_fd: Some(dir_fd),
            host_file_anchor: None,
        }
    }
}

/// Dirfd-anchored host resolution result returned by `JailedFsCore::resolve_vpath_anchored`.
#[derive(Clone)]
struct ResolvedHostAnchor {
    anchor_fd: Arc<OwnedFd>,
    rel: String,
    vpath: PathBuf,
    host_path: PathBuf,
    writable: bool,
}

/// Ephemeral in-memory tmpfs directory created under `/dev/shm` for `--tmpfs <path>`
/// mounts so forked container children share one writable in-memory tmpfs even under
/// `--ro-root --sandbox --drop-caps --seccomp-vmm`. Cleaned up only by the creator PID.
#[derive(Debug)]
pub(crate) struct EphemeralTmpfsDir {
    pub(crate) path: PathBuf,
    creator_pid: u32,
}

impl Drop for EphemeralTmpfsDir {
    fn drop(&mut self) {
        if std::process::id() == self.creator_pid {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }
}

#[derive(Debug)]
enum TmpfsNode {
    Dir {
        ino: u64,
        mode: u32,
        atime: SystemTime,
        mtime: SystemTime,
    },
    File {
        ino: u64,
        data: Arc<Mutex<Vec<u8>>>,
        mode: u32,
        atime: SystemTime,
        mtime: SystemTime,
    },
    Symlink {
        ino: u64,
        target: String,
        atime: SystemTime,
        mtime: SystemTime,
    },
    Dev {
        ino: u64,
        mode: u32,
        rdev: u64,
        atime: SystemTime,
        mtime: SystemTime,
    },
}

fn proc_ns_inode_for_path(vpath: &Path) -> Option<u64> {
    let s = vpath.to_str()?;
    let rest = s.strip_prefix("/proc/")?;
    let (pid_part, ns_name) = rest.split_once("/ns/")?;
    if ns_name.is_empty() || ns_name.contains('/') {
        return None;
    }
    let kind_idx = match ns_name {
        "pid" => 0u64,
        "uts" => 1,
        "user" => 2,
        "mnt" => 3,
        "net" => 4,
        "ipc" => 5,
        "cgroup" => 6,
        _ => return None,
    };
    if pid_part == "self" || pid_part == "thread-self" {
        Some(match ns_name {
            "pid" => 4_026_531_836,
            "user" => 4_026_531_837,
            "uts" => 4_026_531_838,
            "ipc" => 4_026_531_839,
            "mnt" => 4_026_531_840,
            "net" => 4_026_531_992,
            "cgroup" => 4_026_531_835,
            _ => 4_026_531_836 + kind_idx,
        })
    } else if let Ok(cpid) = pid_part.parse::<u64>() {
        Some(4_026_532_000 + cpid * 16 + kind_idx)
    } else {
        None
    }
}

#[inline]
fn is_clean_absolute_path(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.len() < 2 || bytes[0] != b'/' || bytes[bytes.len() - 1] == b'/' {
        return false;
    }
    let mut prev_slash = true;
    for &b in &bytes[1..] {
        if prev_slash && (b == b'/' || b == b'.') {
            return false;
        }
        prev_slash = b == b'/';
    }
    true
}

#[inline]
fn is_direct_virtual_fast_path(raw: &str) -> bool {
    matches!(raw, "/dev/null" | "/dev/zero" | "/dev/full" | "/dev/urandom")
        || (raw.starts_with("/proc/")
            && !raw.contains("/root")
            && !raw.contains("/cwd")
            && !raw.contains("/fd")
            && !raw.ends_with("/exe"))
}

/// Pure-Rust in-memory `tmpfs` mount working even under `--sandbox --drop-caps --seccomp-vmm --ro-root`.
#[derive(Debug)]
pub struct TmpfsMount {
    writable: bool,
    has_symlinks: bool,
    max_bytes: Option<usize>,
    used_bytes: usize,
    next_ino: u64,
    dev_id: u64,
    nodes: BTreeMap<PathBuf, TmpfsNode>,
}

fn parse_tmpfs_size_opt(opts: &str) -> Option<usize> {
    for part in opts.split(',') {
        let part = part.trim();
        let Some(raw) = part.strip_prefix("size=") else {
            continue;
        };
        let raw = raw.trim();
        if raw.is_empty() {
            continue;
        }
        let (num_str, mult) = match raw.as_bytes().last().copied() {
            Some(b'k' | b'K') => (&raw[..raw.len() - 1], 1024usize),
            Some(b'm' | b'M') => (&raw[..raw.len() - 1], 1024 * 1024),
            Some(b'g' | b'G') => (&raw[..raw.len() - 1], 1024 * 1024 * 1024),
            _ => (raw, 1usize),
        };
        if let Ok(n) = num_str.parse::<usize>() {
            return Some(n.saturating_mul(mult));
        }
    }
    None
}

impl TmpfsMount {
    fn new(writable: bool) -> Self {
        Self::new_with_limit(writable, None)
    }

    fn new_with_limit(writable: bool, max_bytes: Option<usize>) -> Self {
        static NEXT_DEV: AtomicU64 = AtomicU64::new(100);
        let dev_id = NEXT_DEV.fetch_add(1, Ordering::Relaxed);
        let now = SystemTime::now();
        let mut nodes = BTreeMap::new();
        nodes.insert(
            PathBuf::from("/"),
            TmpfsNode::Dir {
                ino: 1,
                mode: 0o1777,
                atime: now,
                mtime: now,
            },
        );
        Self {
            writable,
            has_symlinks: false,
            max_bytes,
            used_bytes: 0,
            next_ino: 2,
            dev_id,
            nodes,
        }
    }

    fn adjust_used_bytes(&mut self, old_len: usize, new_len: usize) {
        if new_len >= old_len {
            self.used_bytes = self.used_bytes.saturating_add(new_len - old_len);
        } else {
            self.used_bytes = self.used_bytes.saturating_sub(old_len - new_len);
        }
    }

    fn check_grow_capacity(&self, extra_bytes: usize) -> Result<(), i32> {
        if let Some(limit) = self.max_bytes {
            if self.used_bytes.saturating_add(extra_bytes) > limit {
                return Err(ENOSPC);
            }
        }
        Ok(())
    }

    fn alloc_ino(&mut self) -> u64 {
        let i = self.next_ino;
        self.next_ino += 1;
        i
    }

    fn stat_node(&self, rel: &Path) -> Result<LinuxStat, i32> {
        let node = self.nodes.get(rel).ok_or(ENOENT)?;
        Ok(self.node_to_stat(node))
    }

    fn node_to_stat(&self, node: &TmpfsNode) -> LinuxStat {
        let to_ts = |t: SystemTime| -> (i64, i64) {
            match t.duration_since(UNIX_EPOCH) {
                Ok(d) => (d.as_secs() as i64, i64::from(d.subsec_nanos())),
                Err(_) => (0, 0),
            }
        };
        match node {
            TmpfsNode::Dir {
                ino,
                mode,
                atime,
                mtime,
            } => {
                let (as_, an) = to_ts(*atime);
                let (ms, mn) = to_ts(*mtime);
                LinuxStat {
                    st_dev: self.dev_id,
                    st_ino: *ino,
                    st_nlink: 2,
                    st_mode: 0o040000 | (*mode & 0o7777),
                    st_size: 4096,
                    st_blksize: 4096,
                    st_atime: as_,
                    st_atime_nsec: an,
                    st_mtime: ms,
                    st_mtime_nsec: mn,
                    st_ctime: ms,
                    st_ctime_nsec: mn,
                    ..Default::default()
                }
            }
            TmpfsNode::File {
                ino,
                data,
                mode,
                atime,
                mtime,
            } => {
                let len = data.lock().unwrap().len() as u64;
                let (as_, an) = to_ts(*atime);
                let (ms, mn) = to_ts(*mtime);
                LinuxStat {
                    st_dev: self.dev_id,
                    st_ino: *ino,
                    st_nlink: 1,
                    st_mode: 0o100000 | (*mode & 0o7777),
                    st_size: len as i64,
                    st_blksize: 4096,
                    st_blocks: ((len + 511) / 512) as i64,
                    st_atime: as_,
                    st_atime_nsec: an,
                    st_mtime: ms,
                    st_mtime_nsec: mn,
                    st_ctime: ms,
                    st_ctime_nsec: mn,
                    ..Default::default()
                }
            }
            TmpfsNode::Symlink {
                ino,
                target,
                atime,
                mtime,
            } => {
                let (as_, an) = to_ts(*atime);
                let (ms, mn) = to_ts(*mtime);
                LinuxStat {
                    st_dev: self.dev_id,
                    st_ino: *ino,
                    st_nlink: 1,
                    st_mode: 0o120777,
                    st_size: target.len() as i64,
                    st_blksize: 4096,
                    st_atime: as_,
                    st_atime_nsec: an,
                    st_mtime: ms,
                    st_mtime_nsec: mn,
                    st_ctime: ms,
                    st_ctime_nsec: mn,
                    ..Default::default()
                }
            }
            TmpfsNode::Dev {
                ino,
                mode,
                rdev,
                atime,
                mtime,
            } => {
                let (as_, an) = to_ts(*atime);
                let (ms, mn) = to_ts(*mtime);
                LinuxStat {
                    st_dev: self.dev_id,
                    st_ino: *ino,
                    st_nlink: 1,
                    st_mode: *mode,
                    st_rdev: *rdev,
                    st_size: 0,
                    st_blksize: 4096,
                    st_atime: as_,
                    st_atime_nsec: an,
                    st_mtime: ms,
                    st_mtime_nsec: mn,
                    st_ctime: ms,
                    st_ctime_nsec: mn,
                    ..Default::default()
                }
            }
        }
    }

    fn list_dir(&self, rel: &Path) -> Result<Vec<(u64, u8, String)>, i32> {
        let Some(TmpfsNode::Dir { ino, .. }) = self.nodes.get(rel) else {
            return Err(if self.nodes.contains_key(rel) {
                ENOTDIR
            } else {
                ENOENT
            });
        };
        let mut out = vec![(*ino, 4, ".".to_string()), (1, 4, "..".to_string())];
        for (k, node) in &self.nodes {
            if k == rel {
                continue;
            }
            if k.parent() == Some(rel) {
                if let Some(name) = k.file_name() {
                    let (n_ino, dt) = match node {
                        TmpfsNode::Dir { ino, .. } => (*ino, 4u8),
                        TmpfsNode::File { ino, .. } => (*ino, 8u8),
                        TmpfsNode::Symlink { ino, .. } => (*ino, 10u8),
                        TmpfsNode::Dev { ino, mode, .. } => {
                            let dt = match *mode & S_IFMT {
                                S_IFBLK => 6u8,
                                S_IFCHR => 2u8,
                                S_IFIFO => 1u8,
                                _ => 0u8,
                            };
                            (*ino, dt)
                        }
                    };
                    out.push((n_ino, dt, name.to_string_lossy().into_owned()));
                }
            }
        }
        Ok(out)
    }

    fn parent_is_dir(&self, rel: &Path) -> Result<(), i32> {
        let parent = rel.parent().ok_or(EINVAL)?;
        match self.nodes.get(parent) {
            Some(TmpfsNode::Dir { .. }) => Ok(()),
            Some(_) => Err(ENOTDIR),
            None => Err(ENOENT),
        }
    }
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
    pub scoped: u64,
    pub rules: Vec<(PathBuf, PathBuf, u64)>, // (virtual_path, host_path, allowed_access)
    pub net_rules: Vec<(u16, u64)>,          // (port, allowed_access)
}

/// Enforced virtual Landlock domain stacked monotonically inside `JailedFs`.
#[derive(Debug, Clone)]
pub struct EnforcedLandlockDomain {
    pub domain_id: u64,
    pub handled_access_fs: u64,
    pub handled_access_net: u64,
    pub scoped: u64,
    pub rules: Vec<(PathBuf, u64)>, // (virtual_path, allowed_access)
    pub net_rules: Vec<(u16, u64)>, // (port, allowed_access)
}

/// Returns `true` (access MUST be denied with `EPERM`) when `caller_layers` has any
/// Landlock ABI v6 domain layer enforcing `scope_bit` (`LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET`
/// or `LANDLOCK_SCOPE_SIGNAL`) that is NOT an ancestor of `target_layers`.
pub fn landlock_domain_is_scoped(
    caller_layers: &[(u64, u64)],
    target_layers: &[(u64, u64)],
    scope_bit: u64,
) -> bool {
    for &(cid, cscoped) in caller_layers {
        if (cscoped & scope_bit) != 0 && !target_layers.iter().any(|&(tid, _)| tid == cid) {
            return true;
        }
    }
    false
}

/// Deterministic FNV-1a 64-bit hash for abstract `AF_UNIX` socket names.
pub fn fnv1a_bytes(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

/// Pure-safe cross-process/in-process registry tracking Landlock ABI v6 domain
/// hierarchies (`(domain_id, scoped_mask)`) for processes and bound abstract `AF_UNIX` sockets.
pub trait LandlockScopeRegistry: Send + Sync {
    fn register_process_domains(&self, guest_pid: i32, layers: &[(u64, u64)]);
    fn lookup_process_domains(&self, guest_pid: i32) -> Option<Vec<(u64, u64)>>;
    fn unregister_process(&self, guest_pid: i32);
    fn register_abstract_unix(&self, name_hash: u64, owner_pid: i32, layers: &[(u64, u64)]);
    fn lookup_abstract_unix(&self, name_hash: u64) -> Option<Vec<(u64, u64)>>;
    fn unregister_abstract_unix_owner(&self, owner_pid: i32);
}

/// Default in-process `LandlockScopeRegistry` (used in unit tests and single-process VMs).
#[derive(Default)]
pub struct InProcessLandlockScopeRegistry {
    procs: Mutex<BTreeMap<i32, Vec<(u64, u64)>>>,
    abstract_unix: Mutex<BTreeMap<u64, (i32, Vec<(u64, u64)>)>>,
}

impl InProcessLandlockScopeRegistry {
    pub fn new() -> Self {
        Self::default()
    }
}

impl LandlockScopeRegistry for InProcessLandlockScopeRegistry {
    fn register_process_domains(&self, guest_pid: i32, layers: &[(u64, u64)]) {
        self.procs
            .lock()
            .unwrap()
            .insert(guest_pid, layers.to_vec());
    }

    fn lookup_process_domains(&self, guest_pid: i32) -> Option<Vec<(u64, u64)>> {
        self.procs.lock().unwrap().get(&guest_pid).cloned()
    }

    fn unregister_process(&self, guest_pid: i32) {
        self.procs.lock().unwrap().remove(&guest_pid);
        self.unregister_abstract_unix_owner(guest_pid);
    }

    fn register_abstract_unix(&self, name_hash: u64, owner_pid: i32, layers: &[(u64, u64)]) {
        self.abstract_unix
            .lock()
            .unwrap()
            .insert(name_hash, (owner_pid, layers.to_vec()));
    }

    fn lookup_abstract_unix(&self, name_hash: u64) -> Option<Vec<(u64, u64)>> {
        self.abstract_unix
            .lock()
            .unwrap()
            .get(&name_hash)
            .map(|(_, layers)| layers.clone())
    }

    fn unregister_abstract_unix_owner(&self, owner_pid: i32) {
        self.abstract_unix
            .lock()
            .unwrap()
            .retain(|_, (owner, _)| *owner != owner_pid);
    }
}

impl EnforcedLandlockDomain {
    fn granted_fs(&self, virtual_path: &Path) -> u64 {
        let mut granted = 0u64;
        for (rule_path, allowed) in &self.rules {
            if virtual_path == rule_path || virtual_path.starts_with(rule_path) {
                granted |= *allowed;
            }
        }
        granted
    }

    fn permits(&self, virtual_path: &Path, required_access: u64) -> bool {
        let checked = required_access & self.handled_access_fs;
        if checked == 0 {
            return true;
        }
        let granted = self.granted_fs(virtual_path);
        (checked & !granted) == 0
    }

    fn permits_net(&self, port: u16, required_access: u64) -> bool {
        let checked = required_access & self.handled_access_net;
        if checked == 0 {
            return true;
        }
        let mut granted = 0u64;
        for &(rule_port, allowed) in &self.net_rules {
            if rule_port == port {
                granted |= allowed;
            }
        }
        (checked & !granted) == 0
    }
}

/// Per-PTY kernel state shared between `/dev/ptmx` master and `/dev/pts/<idx>` slave.
#[derive(Debug, Clone)]
pub struct VirtualPtyState {
    pub winsize: [u16; 4],
    pub termios: [u8; 60],
    pub fg_pgrp: u32,
    pub locked: bool,
}

impl VirtualPtyState {
    pub fn default_linux(locked: bool) -> Self {
        let mut termios = [0u8; 60];
        termios[0..4].copy_from_slice(&0x0500u32.to_le_bytes()); // ICRNL | IXON
        termios[4..8].copy_from_slice(&0x0005u32.to_le_bytes()); // OPOST | ONLCR
        termios[8..12].copy_from_slice(&0x00bfu32.to_le_bytes()); // B38400 | CS8 | CREAD
        termios[12..16].copy_from_slice(&0x8a3bu32.to_le_bytes()); // ISIG | ICANON | ECHO | ...
        // Standard Linux `c_cc` defaults (starts at offset 17 in struct termios).
        termios[17] = 3; // VINTR (^C)
        termios[18] = 28; // VQUIT (^\)
        termios[19] = 127; // VERASE (DEL)
        termios[20] = 21; // VKILL (^U)
        termios[21] = 4; // VEOF (^D)
        termios[22] = 0; // VTIME
        termios[23] = 1; // VMIN
        termios[25] = 17; // VSTART (^Q)
        termios[26] = 19; // VSTOP (^S)
        termios[27] = 26; // VSUSP (^Z)
        termios[29] = 18; // VREPRINT (^R)
        termios[30] = 15; // VDISCARD (^O)
        termios[31] = 23; // VWERASE (^W)
        termios[32] = 22; // VLNEXT (^V)
        Self {
            winsize: [24, 80, 0, 0],
            termios,
            fg_pgrp: 0,
            locked,
        }
    }

    pub fn encode_fork_meta(&self, idx: u8) -> (String, String) {
        let vpath = format!(
            "{}:{}:{}:{}:{}:{}:{}",
            idx,
            self.winsize[0],
            self.winsize[1],
            self.winsize[2],
            self.winsize[3],
            self.fg_pgrp,
            u8::from(self.locked),
        );
        let mut hpath = String::with_capacity(self.termios.len() * 2);
        for b in self.termios {
            use std::fmt::Write as _;
            let _ = write!(&mut hpath, "{b:02x}");
        }
        (vpath, hpath)
    }

    pub fn decode_fork_meta(vpath: &str, hpath: &str) -> Option<(u8, Self)> {
        let mut parts = vpath.split(':');
        let idx = parts.next()?.parse::<u8>().ok()?;
        let row = parts.next()?.parse::<u16>().ok()?;
        let col = parts.next()?.parse::<u16>().ok()?;
        let xpix = parts.next()?.parse::<u16>().ok()?;
        let ypix = parts.next()?.parse::<u16>().ok()?;
        let fg_pgrp = parts.next()?.parse::<u32>().ok()?;
        let locked = parts.next()?.parse::<u8>().ok()? != 0;
        let mut st = Self::default_linux(locked);
        st.winsize = [row, col, xpix, ypix];
        st.fg_pgrp = fg_pgrp;
        if hpath.len() == 120 {
            let bytes = hpath.as_bytes();
            let mut parsed = [0u8; 60];
            let mut ok = true;
            for i in 0..60 {
                if let Ok(hex) = std::str::from_utf8(&bytes[i * 2..i * 2 + 2]) {
                    if let Ok(v) = u8::from_str_radix(hex, 16) {
                        parsed[i] = v;
                        continue;
                    }
                }
                ok = false;
                break;
            }
            if ok {
                st.termios = parsed;
            }
        }
        Some((idx, st))
    }
}

struct VirtualPtyEntry {
    state: Arc<Mutex<VirtualPtyState>>,
    pending_slave: Arc<Mutex<Option<UnixSocketEnd>>>,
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
        inode_key: Arc<OnceLock<(u64, u64)>>,
        ofd_id: u64,
    },
    Directory {
        virtual_path: PathBuf,
        host_path: PathBuf,
        dir_fd: Option<Arc<OwnedFd>>,
        entries: Option<Vec<(u64, u8, String)>>,
        cursor: usize,
    },
    PathOnly {
        virtual_path: PathBuf,
        host_path: PathBuf,
        path_fd: Option<Arc<OwnedFd>>,
        nofollow: bool,
    },
    LandlockRuleset(PendingLandlockRuleset),
    VirtualReadOnly {
        virtual_path: PathBuf,
        content: Vec<u8>,
        cursor: usize,
    },
    VirtualProcWritable {
        kind: ProcWritableKind,
        virtual_path: PathBuf,
        cursor: usize,
        writable: bool,
    },
    VirtualDirectory {
        virtual_path: PathBuf,
        entries: Vec<(u64, u8, String)>,
        cursor: usize,
        proc_pid_exited: Option<(Arc<AtomicBool>, u64)>,
    },
    VirtualDevNull,
    VirtualDevZero,
    VirtualDevUrandom,
    VirtualDevFull,
    VirtualDevLoopControl,
    VirtualDevLoop(u8),
    VirtualDevUserfaultFd,
    VirtualDevPty {
        idx: u8,
        is_master: bool,
        state: Arc<Mutex<VirtualPtyState>>,
        end: UnixSocketEnd,
    },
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
    TmpfsFile {
        mount: Arc<Mutex<TmpfsMount>>,
        rel_path: PathBuf,
        virtual_path: PathBuf,
        ino: u64,
        data: Arc<Mutex<Vec<u8>>>,
        offset: u64,
        writable: bool,
        append: bool,
    },
    TmpfsDirectory {
        mount: Arc<Mutex<TmpfsMount>>,
        rel_path: PathBuf,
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
    BpfObj {
        id: u32,
    },
    PosixMq {
        queue: Arc<crate::sysvipc::PosixMqQueue>,
        flags: i32,
    },
    NetlinkSocket {
        protocol: i32,
        pid: u32,
        groups: u32,
        pending: Arc<Mutex<std::collections::VecDeque<Vec<u8>>>>,
        blocking_wait: Arc<AtomicBool>,
    },
    UserfaultFd(Arc<crate::uffd::UserfaultFd>),
    FsContext(Arc<Mutex<FsContextState>>),
    MountTree(Arc<Mutex<MountTreeState>>),
}

struct FdSlot {
    entry: FdEntry,
    cloexec: bool,
    status_flags: i32,
    created: bool,
    lease: i16,
    lease_breaking: bool,
    lease_break_wants_write: bool,
    lease_break_started: Option<std::time::Instant>,
    owner_type: i32,
    owner_pid: i32,
    sig: i32,
    /// Dnotify event mask (`F_NOTIFY`) for directory descriptors.
    dnotify_mask: u32,
    /// Open file description identity preserved across `dup`/`dup2`/`dup3`/`fork` (for `kcmp(KCMP_FILE)`).
    slot_ofd_id: u64,
    /// Inherited `O_ASYNC` (`F_SETOWN`/`F_SETSIG`) owner of the peer `PipeRead` end across `fork()`.
    async_peer_owner: Option<(i32, i32, u32)>,
}

impl FdSlot {
    fn new(entry: FdEntry, cloexec: bool, status_flags: i32) -> Self {
        Self {
            entry,
            cloexec,
            status_flags,
            created: false,
            lease: F_UNLCK,
            lease_breaking: false,
            lease_break_wants_write: false,
            lease_break_started: None,
            owner_type: 1, // F_OWNER_PID
            owner_pid: 0,
            sig: 0,
            dnotify_mask: 0,
            slot_ofd_id: InProcessPosixLockTable::next_ofd_id(),
            async_peer_owner: None,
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
                inode_key,
                ofd_id,
            } => FdEntry::RegularFile {
                file: Arc::new(file.try_clone().map_err(|e| errno::from_io_error(&e))?),
                virtual_path: virtual_path.clone(),
                host_path: host_path.clone(),
                writable: *writable,
                inode_key: Arc::clone(inode_key),
                ofd_id: *ofd_id,
            },
            FdEntry::Directory {
                virtual_path,
                host_path,
                dir_fd,
                entries,
                cursor,
            } => FdEntry::Directory {
                virtual_path: virtual_path.clone(),
                host_path: host_path.clone(),
                dir_fd: dir_fd.clone(),
                entries: entries.clone(),
                cursor: *cursor,
            },
            FdEntry::PathOnly {
                virtual_path,
                host_path,
                path_fd,
                nofollow,
            } => FdEntry::PathOnly {
                virtual_path: virtual_path.clone(),
                host_path: host_path.clone(),
                path_fd: path_fd.clone(),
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
            FdEntry::VirtualProcWritable {
                kind,
                virtual_path,
                cursor,
                writable,
            } => FdEntry::VirtualProcWritable {
                kind: *kind,
                virtual_path: virtual_path.clone(),
                cursor: *cursor,
                writable: *writable,
            },
            FdEntry::VirtualDirectory {
                virtual_path,
                entries,
                cursor,
                proc_pid_exited,
            } => FdEntry::VirtualDirectory {
                virtual_path: virtual_path.clone(),
                entries: entries.clone(),
                cursor: *cursor,
                proc_pid_exited: proc_pid_exited.clone(),
            },
            FdEntry::VirtualDevNull => FdEntry::VirtualDevNull,
            FdEntry::VirtualDevZero => FdEntry::VirtualDevZero,
            FdEntry::VirtualDevUrandom => FdEntry::VirtualDevUrandom,
            FdEntry::VirtualDevFull => FdEntry::VirtualDevFull,
            FdEntry::VirtualDevLoopControl => FdEntry::VirtualDevLoopControl,
            FdEntry::VirtualDevLoop(idx) => FdEntry::VirtualDevLoop(*idx),
            FdEntry::VirtualDevUserfaultFd => FdEntry::VirtualDevUserfaultFd,
            FdEntry::VirtualDevPty {
                idx,
                is_master,
                state,
                end,
            } => FdEntry::VirtualDevPty {
                idx: *idx,
                is_master: *is_master,
                state: Arc::clone(state),
                end: end.try_clone(),
            },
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
            FdEntry::TmpfsFile {
                mount,
                rel_path,
                virtual_path,
                ino,
                data,
                offset,
                writable,
                append,
            } => FdEntry::TmpfsFile {
                mount: Arc::clone(mount),
                rel_path: rel_path.clone(),
                virtual_path: virtual_path.clone(),
                ino: *ino,
                data: Arc::clone(data),
                offset: *offset,
                writable: *writable,
                append: *append,
            },
            FdEntry::TmpfsDirectory {
                mount,
                rel_path,
                virtual_path,
                entries,
                cursor,
            } => FdEntry::TmpfsDirectory {
                mount: Arc::clone(mount),
                rel_path: rel_path.clone(),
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
            FdEntry::UserfaultFd(u) => {
                u.on_dup();
                FdEntry::UserfaultFd(Arc::clone(u))
            }
            FdEntry::FsContext(c) => FdEntry::FsContext(Arc::clone(c)),
            FdEntry::MountTree(m) => FdEntry::MountTree(Arc::clone(m)),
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
            FdEntry::BpfObj { id } => FdEntry::BpfObj { id: *id },
            FdEntry::PosixMq { queue, flags } => FdEntry::PosixMq {
                queue: Arc::clone(queue),
                flags: *flags,
            },
            FdEntry::NetlinkSocket {
                protocol,
                pid,
                groups,
                pending,
                blocking_wait,
            } => FdEntry::NetlinkSocket {
                protocol: *protocol,
                pid: *pid,
                groups: *groups,
                pending: Arc::clone(pending),
                blocking_wait: Arc::clone(blocking_wait),
            },
        };
        Ok(Self {
            entry,
            cloexec,
            status_flags: self.status_flags,
            created: self.created,
            lease: self.lease,
            lease_breaking: self.lease_breaking,
            lease_break_wants_write: self.lease_break_wants_write,
            lease_break_started: self.lease_break_started,
            owner_type: self.owner_type,
            owner_pid: self.owner_pid,
            sig: self.sig,
            dnotify_mask: self.dnotify_mask,
            slot_ofd_id: self.slot_ofd_id,
            async_peer_owner: self.async_peer_owner,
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
    PipeRead {
        reader: PipeReader,
        nonblocking: bool,
    },
    PipeWrite {
        writer: PipeWriter,
        nonblocking: bool,
    },
    VirtualPollable,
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

/// Process-global POSIX byte-range lock table isolating distinct HyperCage VMs
/// running concurrently inside the same host process (e.g. `HyperCageDaemon` or
/// multi-VM SQLite WAL stress). Without this table, Linux POSIX `fcntl(F_SETLK)`
/// keys locks by host PID and allows concurrent VMs in one host process to steal
/// or drop each other's byte-range locks!
struct InProcessPosixLockTable {
    locks: Mutex<BTreeMap<(u64, u64), Vec<PosixByteLock>>>,
    cvar: Condvar,
    waiters: AtomicU32,
}

impl InProcessPosixLockTable {
    fn global() -> &'static Self {
        static TABLE: OnceLock<InProcessPosixLockTable> = OnceLock::new();
        TABLE.get_or_init(|| Self {
            locks: Mutex::new(BTreeMap::new()),
            cvar: Condvar::new(),
            waiters: AtomicU32::new(0),
        })
    }

    fn next_owner_id() -> u64 {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        NEXT.fetch_add(1, Ordering::Relaxed)
    }

    fn next_ofd_id() -> u64 {
        0x8000_0000_0000_0000u64 | Self::next_owner_id()
    }

    fn clear_after_fork(&self) {
        let mut map = self.locks.lock().unwrap();
        map.clear();
    }

    fn overlaps(a_start: u64, a_end: u64, b_start: u64, b_end: u64) -> bool {
        a_start < b_end && b_start < a_end
    }

    fn conflicts(
        existing: &PosixByteLock,
        owner_id: u64,
        want_type: i16,
        start: u64,
        end: u64,
    ) -> bool {
        existing.owner_id != owner_id
            && Self::overlaps(existing.start, existing.end, start, end)
            && (existing.lock_type == F_WRLCK || want_type == F_WRLCK)
    }

    fn check_conflict(
        &self,
        key: (u64, u64),
        owner_id: u64,
        want_type: i16,
        start: u64,
        end: u64,
    ) -> Option<LinuxFlock> {
        let map = self.locks.lock().unwrap();
        let list = map.get(&key)?;
        for lk in list {
            if Self::conflicts(lk, owner_id, want_type, start, end) {
                return Some(LinuxFlock {
                    l_type: lk.lock_type,
                    l_whence: SEEK_SET as i16,
                    l_start: lk.start as i64,
                    l_len: if lk.end == u64::MAX {
                        0
                    } else {
                        (lk.end - lk.start) as i64
                    },
                    l_pid: lk.pid,
                });
            }
        }
        None
    }

    fn apply_owner_range(
        list: &mut Vec<PosixByteLock>,
        owner_id: u64,
        pid: i32,
        lock_type: i16,
        start: u64,
        end: u64,
    ) {
        // Zero-allocation fast paths for uncontended / SQLite byte-range locking.
        if list.is_empty() {
            if lock_type != F_UNLCK {
                list.push(PosixByteLock {
                    owner_id,
                    pid,
                    lock_type,
                    start,
                    end,
                });
            }
            return;
        }
        if list.len() == 1 && list[0].owner_id == owner_id && list[0].start == start && list[0].end == end {
            if lock_type == F_UNLCK {
                list.clear();
            } else {
                list[0].lock_type = lock_type;
                list[0].pid = pid;
            }
            return;
        }
        if lock_type == F_UNLCK {
            let needs_split = list.iter().any(|lk| {
                lk.owner_id == owner_id
                    && Self::overlaps(lk.start, lk.end, start, end)
                    && (lk.start < start || lk.end > end)
            });
            if !needs_split {
                list.retain(|lk| {
                    lk.owner_id != owner_id || !Self::overlaps(lk.start, lk.end, start, end)
                });
                return;
            }
        } else {
            let any_overlap = list
                .iter()
                .any(|lk| lk.owner_id == owner_id && Self::overlaps(lk.start, lk.end, start, end));
            if !any_overlap {
                list.push(PosixByteLock {
                    owner_id,
                    pid,
                    lock_type,
                    start,
                    end,
                });
                return;
            }
        }
        let mut updated = Vec::with_capacity(list.len() + 2);
        for lk in list.drain(..) {
            if lk.owner_id != owner_id || !Self::overlaps(lk.start, lk.end, start, end) {
                updated.push(lk);
                continue;
            }
            if lk.start < start {
                updated.push(PosixByteLock {
                    end: start,
                    ..lk.clone()
                });
            }
            if lk.end > end {
                updated.push(PosixByteLock {
                    start: end,
                    ..lk
                });
            }
        }
        if lock_type != F_UNLCK {
            updated.push(PosixByteLock {
                owner_id,
                pid,
                lock_type,
                start,
                end,
            });
        }
        *list = updated;
    }

    /// Acquire or unlock `[start, end)` on `key`. Returns `Ok(has_other_owners)` where
    /// `has_other_owners` is true if another in-process VM holds locks on `key`.
    #[allow(clippy::too_many_arguments)]
    fn set_lock(
        &self,
        key: (u64, u64),
        owner_id: u64,
        pid: i32,
        lock_type: i16,
        start: u64,
        end: u64,
        wait: bool,
    ) -> Result<bool, i32> {
        let mut map = self.locks.lock().unwrap();
        if lock_type == F_UNLCK {
            let mut has_other = false;
            let mut should_remove = false;
            let map_len = map.len();
            if let Some(list) = map.get_mut(&key) {
                Self::apply_owner_range(list, owner_id, pid, F_UNLCK, start, end);
                const OFD_OWNER_BIT: u64 = 0x8000_0000_0000_0000;
                // Each OFD file description has its own independent lock in the host kernel,
                // so unlocking an OFD lock must always propagate to the host FD. Only
                // process-scoped POSIX locks share a host PID owner across in-process VMs.
                has_other = if (owner_id & OFD_OWNER_BIT) != 0 {
                    false
                } else {
                    list.iter()
                        .any(|l| l.owner_id != owner_id && (l.owner_id & OFD_OWNER_BIT) == 0)
                };
                // Keep small hot-inode Vec slots warm (zero realloc on SQLite lock/unlock cycles);
                // `release_owner_inode`/`release_all_for_owner` prune empty entries on close/drop.
                should_remove = list.is_empty() && map_len > 64;
            }
            if should_remove {
                map.remove(&key);
            }
            if self.waiters.load(Ordering::Acquire) > 0 {
                self.cvar.notify_all();
            }
            return Ok(has_other);
        }
        loop {
            let blocked = map.get(&key).is_some_and(|list| {
                list.iter()
                    .any(|lk| Self::conflicts(lk, owner_id, lock_type, start, end))
            });
            if !blocked {
                let list = map.entry(key).or_default();
                Self::apply_owner_range(list, owner_id, pid, lock_type, start, end);
                let has_other = list.iter().any(|l| l.owner_id != owner_id);
                return Ok(has_other);
            }
            if !wait {
                return Err(EAGAIN);
            }
            self.waiters.fetch_add(1, Ordering::AcqRel);
            let (g, _) = self
                .cvar
                .wait_timeout(map, Duration::from_millis(5))
                .unwrap();
            self.waiters.fetch_sub(1, Ordering::AcqRel);
            map = g;
        }
    }

    /// Release all locks held by `owner_id` on `key`, returning whether another
    /// in-process VM still holds locks on `key`.
    fn release_owner_inode(&self, owner_id: u64, key: (u64, u64)) -> bool {
        let mut map = self.locks.lock().unwrap();
        let mut changed = false;
        let mut has_other = false;
        if let Some(list) = map.get_mut(&key) {
            let before = list.len();
            list.retain(|lk| lk.owner_id != owner_id);
            changed = list.len() != before;
            has_other = !list.is_empty();
            if list.is_empty() {
                map.remove(&key);
            }
        }
        if changed && self.waiters.load(Ordering::Acquire) > 0 {
            self.cvar.notify_all();
        }
        has_other
    }

    fn release_all_for_owner(&self, owner_id: u64) {
        let mut map = self.locks.lock().unwrap();
        let mut changed = false;
        map.retain(|_, list| {
            let before = list.len();
            list.retain(|lk| lk.owner_id != owner_id);
            if list.len() != before {
                changed = true;
            }
            !list.is_empty()
        });
        if changed && self.waiters.load(Ordering::Acquire) > 0 {
            self.cvar.notify_all();
        }
    }
}

fn resolve_flock_range(file: &File, req: &LinuxFlock) -> Result<(u64, u64), i32> {
    let mut f = file;
    let base: i64 = match i32::from(req.l_whence) {
        SEEK_SET => 0,
        SEEK_CUR => f.stream_position().unwrap_or(0) as i64,
        SEEK_END => file.metadata().map(|m| m.len()).unwrap_or(0) as i64,
        _ => return Err(EINVAL),
    };
    let start_i64 = base.checked_add(req.l_start).ok_or(EINVAL)?;
    let (s, e) = if req.l_len == 0 {
        if start_i64 < 0 {
            return Err(EINVAL);
        }
        (start_i64 as u64, u64::MAX)
    } else if req.l_len > 0 {
        if start_i64 < 0 {
            return Err(EINVAL);
        }
        let end_i64 = start_i64.saturating_add(req.l_len);
        (start_i64 as u64, end_i64 as u64)
    } else {
        let s_i64 = start_i64.checked_add(req.l_len).ok_or(EINVAL)?;
        if s_i64 < 0 || start_i64 < 0 {
            return Err(EINVAL);
        }
        (s_i64 as u64, start_i64 as u64)
    };
    Ok((s, e))
}

#[derive(Debug, Clone)]
struct FlockEntry {
    fd: i32,
    exclusive: bool,
}

/// Effective guest filesystem credentials used for Linux DAC, `S_ISGID`, and
/// sticky-bit (`S_ISVTX`) enforcement inside `JailedFs`.
#[derive(Debug, Clone)]
pub(crate) struct VfsCreds {
    pub fsuid: u32,
    pub fsgid: u32,
    pub cap_effective: u64,
    pub groups: Vec<u32>,
    pub enforced: bool,
}

impl VfsCreds {
    #[inline]
    fn has_cap(&self, bit: u32) -> bool {
        !self.enforced || (self.cap_effective & (1u64 << bit)) != 0
    }

    #[inline]
    fn has_dac_override(&self) -> bool {
        self.has_cap(1) // CAP_DAC_OVERRIDE
    }

    #[inline]
    fn has_dac_read_search(&self) -> bool {
        self.has_cap(2) // CAP_DAC_READ_SEARCH
    }

    #[inline]
    fn has_fowner(&self) -> bool {
        self.has_cap(3) // CAP_FOWNER
    }

    #[inline]
    fn has_fsetid(&self) -> bool {
        self.has_cap(4) // CAP_FSETID
    }

    #[inline]
    fn has_mknod(&self) -> bool {
        self.has_cap(27) // CAP_MKNOD
    }

    #[inline]
    fn in_group(&self, gid: u32) -> bool {
        self.fsgid == gid || self.groups.contains(&gid)
    }
}

pub(crate) struct JailedFsCore {
    root_dir: PathBuf,
    root_dir_fd: Arc<OwnedFd>,
    root_owner_uid: Option<u32>,
    root_owner_gid: Option<u32>,
    host_euid: u32,
    host_egid: u32,
    initial_owner_uid: u32,
    initial_owner_gid: u32,
    guest_dac_enforced: bool,
    guest_groups: Arc<Mutex<Vec<u32>>>,
    guest_cap_effective: Arc<AtomicU64>,
    cwd_outside_chroot: bool,
    nosymfollow_mounts: std::collections::BTreeSet<PathBuf>,
    /// Host-policy read-only mountpoints (`--ro-root` `/`, initial `--ro-bind`) whose
    /// `MS_RDONLY` lock guest syscalls (`mount`, `fspick`, `mount_setattr`, `move_mount`)
    /// may never clear.
    locked_ro_mounts: std::collections::BTreeSet<PathBuf>,
    root_writable: bool,
    ro_binds: Vec<MountSpec>,
    bind_mounts: Vec<BindMount>,
    tmpfs_mounts: BTreeMap<PathBuf, Arc<Mutex<TmpfsMount>>>,
    overlay_mounts: BTreeMap<PathBuf, Arc<Mutex<hypercage_container::OverlayFs>>>,
    shared_tmpfs_paths: Vec<PathBuf>,
    ephemeral_dirs: Vec<EphemeralTmpfsDir>,
    virtual_mounts: BTreeMap<PathBuf, String>,
    virtual_overlay_disabled: bool,
    cwd: PathBuf,
    fds: BTreeMap<i32, FdSlot>,
    next_fd: i32,
    nofile_limit: i32,
    max_host_fds: i32,
    landlock_domains: Vec<EnforcedLandlockDomain>,
    capability_policy: CapabilityPolicy,
    stdio_mode: StdioMode,
    pub virt: VirtualFsState,
    fuse_broker: Option<Arc<FuseBroker>>,
    fuse_daemon_listeners: BTreeMap<PathBuf, Arc<crate::fuse_dev::FuseDaemonSocketListener>>,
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
    xattrs: BTreeMap<PathBuf, BTreeMap<String, Vec<u8>>>,
    host_lock_backend: Option<Arc<dyn HostFileLockBackend>>,
    vm_lock_owner_id: u64,
    has_posix_locks: bool,
    virt_owners: BTreeMap<PathBuf, (u32, u32)>,
    virt_modes: BTreeMap<PathBuf, u32>,
    virt_devs: BTreeMap<PathBuf, (u32, u64)>,
    punched_holes: BTreeMap<PathBuf, Vec<(u64, u64)>>,
    tmpfs_quota: BTreeMap<PathBuf, (usize, usize)>,
    mount_gen: u64,
    inotify_forward: Option<Arc<dyn Fn(&str, u32, u32) + Send + Sync>>,
    on_inotify_watch_added: Option<Arc<dyn Fn() + Send + Sync>>,
    /// When the current binary was executed from a sealed `memfd` (`crun`/`runc` self-clone),
    /// remember its seal mask and bytes so `open("/proc/self/exe")` returns a sealed `MemFd`.
    exec_memfd: Option<(u32, Arc<Mutex<Vec<u8>>>)>,
    /// Canonical host paths of currently executing binaries (for Linux `ETXTBSY` enforcement).
    active_exec_paths: std::collections::BTreeSet<PathBuf>,
    /// Synthetic file handle table for `name_to_handle_at` / `open_by_handle_at`.
    file_handles: BTreeMap<u64, FileHandleRecord>,
    next_file_handle_id: u64,
    /// Per-mount flags & propagation metadata (`mount03`, `mount_setattr`, `/proc/self/mountinfo`).
    mount_attrs: BTreeMap<PathBuf, MountAttrMeta>,
    next_mount_id: u32,
    next_peer_group_id: u32,
    /// Mounts stacked beneath an existing mount via `move_mount(..., MOVE_MOUNT_BENEATH)`.
    beneath_mounts: BTreeMap<PathBuf, Vec<(BindMount, MountAttrMeta)>>,
    /// Per-path virtual `FS_IOC_{GET,SET}FLAGS` (`FS_IMMUTABLE_FL` / `FS_APPEND_FL`).
    inode_flags: BTreeMap<PathBuf, u32>,
    /// Last claimed event sequence per target FD for `EPOLLEXCLUSIVE` single-waiter delivery.
    epoll_exclusive_claimed: BTreeMap<i32, u64>,
    /// Parent `JailedFsCore` to mirror `chroot`/`chdir`/`pivot_root` updates into when a
    /// waitable `CLONE_VM | CLONE_FS` child runs with an isolated FD table (`!CLONE_FILES`).
    shared_fs_peer: Option<Arc<Mutex<JailedFsCore>>>,
    /// Snapshot of parent's `fd -> slot_ofd_id` captured on `fork()` for `kcmp(ppid, pid, KCMP_FILE, ...)`.
    parent_fork_ofd_ids: BTreeMap<i32, u64>,
    /// Queued dnotify `(watch_fd, signum)` deliveries waiting for `dispatch.rs` to enqueue.
    pending_dnotify: Vec<(i32, u32)>,
    /// Host `st_mode` values probed once for inherited fd 0/1/2 before Landlock locks `/proc`,
    /// so piped stdin/stdout/stderr accurately report `S_IFIFO` (e.g. for Bun/Node `stream-json`).
    host_stdio_modes: [u32; 3],
    /// Active virtual `/dev/ptmx` <-> `/dev/pts/<idx>` PTY pairs keyed by PTY index (`0..16`).
    ptys: BTreeMap<u8, VirtualPtyEntry>,
    /// True when outer host VMM seccomp-bpf (`--seccomp-vmm`) is active, routing guest-internal
    /// abstract `AF_UNIX` sockets through the pure-Rust in-VMM registry without host `SYS_BIND`.
    seccomp_vmm: bool,
    /// Per-sandbox pure-Rust in-VMM abstract `AF_UNIX` socket registry.
    abstract_unix_registry: Arc<crate::ipc::AbstractUnixRegistry>,
    /// Shared Landlock ABI v6 domain-hierarchy registry (cross-fork `memfd` on KVM).
    landlock_scope_registry: Arc<dyn LandlockScopeRegistry>,
    /// Current guest PID owning this `JailedFsCore` (for Landlock ABI v6 domain tracking).
    owner_guest_pid: i32,
}

impl Drop for JailedFsCore {
    fn drop(&mut self) {
        if self.has_posix_locks {
            InProcessPosixLockTable::global().release_all_for_owner(self.vm_lock_owner_id);
        }
    }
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

fn next_ephemeral_shm_nonce_hex(seq: u64) -> String {
    let mut bytes = [0u8; 16];
    let got_urandom = File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut bytes))
        .is_ok();
    if !got_urandom {
        use std::collections::hash_map::RandomState;
        use std::hash::{BuildHasher, Hasher};
        let mut h1 = RandomState::new().build_hasher();
        h1.write_u64(seq);
        h1.write_u32(std::process::id());
        let a = h1.finish();
        let mut h2 = RandomState::new().build_hasher();
        h2.write_u64(a ^ 0x9e37_79b9_7f4a_7c15);
        let b = h2.finish();
        bytes[..8].copy_from_slice(&a.to_le_bytes());
        bytes[8..].copy_from_slice(&b.to_le_bytes());
    }
    let mut out = String::with_capacity(32);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Create a unique `0o700` ephemeral host `/dev/shm` directory under `parent` using a
/// random nonce, non-recursive `DirBuilder::create` (`AlreadyExists` retry loop), and
/// `symlink_metadata` verification (`!is_symlink`, `is_dir`, `uid == host_euid`,
/// `mode & 0o077 == 0`), returning an RAII [`EphemeralTmpfsDir`] cleaned up on creator drop.
fn create_private_ephemeral_shm_dir(parent: &Path) -> Option<(PathBuf, EphemeralTmpfsDir)> {
    if !parent.is_dir() {
        return None;
    }
    static NEXT_AUTO_SHM: AtomicU64 = AtomicU64::new(1);
    let pid = std::process::id();
    let (host_euid, _) = hypercage_container::host_euid_egid();
    for _ in 0..32 {
        let seq = NEXT_AUTO_SHM.fetch_add(1, Ordering::Relaxed);
        let nonce = next_ephemeral_shm_nonce_hex(seq);
        let candidate = parent.join(format!(".hc-shm-{pid}-{seq}-{nonce}"));
        match DirBuilder::new().mode(0o700).create(&candidate) {
            Ok(()) => {
                let _ = std::fs::set_permissions(&candidate, Permissions::from_mode(0o700));
                let Ok(meta) = std::fs::symlink_metadata(&candidate) else {
                    let _ = std::fs::remove_dir(&candidate);
                    continue;
                };
                let ft = meta.file_type();
                if ft.is_symlink()
                    || !ft.is_dir()
                    || meta.uid() != host_euid
                    || (meta.mode() & 0o077) != 0
                {
                    if !ft.is_symlink() && ft.is_dir() {
                        let _ = std::fs::remove_dir(&candidate);
                    }
                    continue;
                }
                let canonical = std::fs::canonicalize(&candidate).unwrap_or(candidate);
                let guard = EphemeralTmpfsDir {
                    path: canonical.clone(),
                    creator_pid: pid,
                };
                return Some((canonical, guard));
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(_) => return None,
        }
    }
    None
}

/// Unified `/dev/shm` auto-backing helper for both macOS and Linux read-only sandboxes.
///
/// Whenever `/dev/shm` is not already mounted (via `bind_mounts` or `tmpfs_mounts`) and
/// (when `root_writable` is true) the rootfs does not already provide a writable
/// `/dev/shm` directory, allocates a unique `0o700` per-sandbox host directory using a
/// random nonce, `AlreadyExists` retry loop, `symlink_metadata` non-symlink/ownership
/// verification, and [`EphemeralTmpfsDir`] RAII cleanup on creator drop.
pub(crate) fn auto_back_dev_shm_mount(
    canonical_root: &Path,
    root_writable: bool,
    bind_mounts: &mut Vec<BindMount>,
    shared_tmpfs_paths: &mut Vec<PathBuf>,
    ephemeral_dirs: &mut Vec<EphemeralTmpfsDir>,
    tmpfs_mounts: &mut BTreeMap<PathBuf, Arc<Mutex<TmpfsMount>>>,
) {
    let dev_shm = PathBuf::from("/dev/shm");
    if bind_mounts.iter().any(|b| b.guest_path == dev_shm)
        || tmpfs_mounts.contains_key(&dev_shm)
    {
        return;
    }
    if root_writable {
        let root_dev_shm = if canonical_root == Path::new("/") {
            PathBuf::from("/dev/shm")
        } else {
            canonical_root.join("dev/shm")
        };
        let (host_euid, host_egid) = hypercage_container::host_euid_egid();
        let existing_writable_dir = root_dev_shm.is_dir()
            && !root_dev_shm.starts_with("/nix/store")
            && std::fs::metadata(&root_dev_shm)
                .map(|m| {
                    let mode = m.mode();
                    !m.permissions().readonly()
                        && (host_euid == 0
                            || (m.uid() == host_euid && (mode & 0o200) != 0)
                            || (m.gid() == host_egid && (mode & 0o020) != 0)
                            || (mode & 0o002) != 0)
                })
                .unwrap_or(false);
        if existing_writable_dir {
            return;
        }
    }
    let preferred_parents: [PathBuf; 2] = if cfg!(target_os = "linux") {
        [PathBuf::from("/dev/shm"), std::env::temp_dir()]
    } else {
        [PathBuf::from("/tmp"), std::env::temp_dir()]
    };
    for parent in &preferred_parents {
        if let Some((canonical, guard)) = create_private_ephemeral_shm_dir(parent) {
            bind_mounts.push(BindMount::new(canonical, dev_shm.clone(), true, false));
            shared_tmpfs_paths.push(dev_shm);
            ephemeral_dirs.push(guard);
            return;
        }
    }
    tmpfs_mounts.insert(dev_shm, Arc::new(Mutex::new(TmpfsMount::new(true))));
}

/// Resolve a writable, short (< 100 bytes for macOS 104-byte `sun_path` limit) host Unix
/// socket path backing a Linux abstract AF_UNIX address `\0<name>`.
fn resolve_abstract_unix_sock_path(
    g: &JailedFsCore,
    is_dgram: bool,
    name: &[u8],
    create_dir: bool,
) -> PathBuf {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in name {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    let ty = if is_dgram { 'd' } else { 's' };
    let fname = format!(".hc_abs_{ty}_{h:016x}.sock");
    // macOS sockaddr_un.sun_path is 104 bytes (103 chars + NUL); enforce < 100 bytes.
    const MAX_SUN_PATH_LEN: usize = 100;

    // 1. Prefer the guest's writable `/tmp` mount (including `--bind HOST:/tmp:rw`)
    //    when host-writable and short enough for `sun_path`.
    let (_base, tmp_cand, tmp_writable) = g.map_vpath_to_host_mount(Path::new("/tmp"));
    let cand_full = tmp_cand.join(&fname);
    if tmp_writable
        && cand_full.as_os_str().len() < MAX_SUN_PATH_LEN
        && !tmp_cand.starts_with("/nix/store")
    {
        let usable = if tmp_cand.is_dir() {
            std::fs::metadata(&tmp_cand)
                .map(|m| !m.permissions().readonly())
                .unwrap_or(false)
        } else if create_dir {
            std::fs::create_dir_all(&tmp_cand).is_ok()
        } else {
            false
        };
        if usable {
            return cand_full;
        }
    }

    // 2. Fallback: short deterministic per-sandbox host directory under `/tmp` so both
    //    parent and `posix_spawn` fork children share the exact same abstract namespace
    //    while staying strictly under 100 bytes (typically 49 bytes) even on RO Nix sysroots!
    let mut ns_h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in g.root_dir.to_string_lossy().as_bytes() {
        ns_h ^= u64::from(b);
        ns_h = ns_h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    if tmp_writable {
        for &b in tmp_cand.to_string_lossy().as_bytes() {
            ns_h ^= u64::from(b);
            ns_h = ns_h.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
    let short_dir = PathBuf::from(format!("/tmp/.hc_a_{:08x}", ns_h as u32));
    if create_dir {
        let _ = DirBuilder::new().mode(0o700).recursive(true).create(&short_dir);
    }
    short_dir.join(&fname)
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
        let root_dir_fd = Arc::new(
            sysfs::open_dir_anchor(&canonical_root)
                .map_err(io::Error::from_raw_os_error)?,
        );
        let mut canonical_binds = Vec::with_capacity(ro_binds.len());
        let mut bind_mounts = Vec::with_capacity(ro_binds.len());
        for b in ro_binds {
            let hp = std::fs::canonicalize(&b.host_path)?;
            let gp = normalize_virtual_path(Path::new("/"), &b.guest_path);
            canonical_binds.push(MountSpec {
                host_path: hp.clone(),
                guest_path: gp.clone(),
            });
            bind_mounts.push(BindMount::new(hp, gp, false, false));
        }

        let mut tmpfs_mounts: BTreeMap<PathBuf, Arc<Mutex<TmpfsMount>>> = BTreeMap::new();
        let mut shared_tmpfs_paths = Vec::new();
        let mut ephemeral_dirs = Vec::new();

        // Auto-back `/dev/shm` using the unified nonce + O_EXCL retry + symlink_metadata
        // + EphemeralTmpfsDir helper:
        // - macOS: both transparent `/` and rooted `--sysroot` modes (macOS lacks native `/dev/shm`).
        // - Linux: all rooted `--sysroot` / `--sandbox` modes (`canonical_root != "/"`), letting
        //   `auto_back_dev_shm_mount`'s `existing_writable_dir && !starts_with("/nix/store")` guard
        //   preserve writable container `/dev/shm` directories while backing read-only or `/nix/store`
        //   sysroots even when `root_writable` is true (Wave 96.4 RC #13).
        #[cfg(target_os = "macos")]
        auto_back_dev_shm_mount(
            &canonical_root,
            root_writable,
            &mut bind_mounts,
            &mut shared_tmpfs_paths,
            &mut ephemeral_dirs,
            &mut tmpfs_mounts,
        );
        #[cfg(target_os = "linux")]
        if canonical_root != Path::new("/") {
            auto_back_dev_shm_mount(
                &canonical_root,
                root_writable,
                &mut bind_mounts,
                &mut shared_tmpfs_paths,
                &mut ephemeral_dirs,
                &mut tmpfs_mounts,
            );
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

        let (root_owner_uid, root_owner_gid) = std::fs::metadata(&canonical_root)
            .map(|m| (Some(m.uid()), Some(m.gid())))
            .unwrap_or((None, None));
        let (host_euid, host_egid) = hypercage_container::host_euid_egid();
        let probe_stdio_mode = |fd_idx: u32| -> u32 {
            if matches!(stdio_mode, StdioMode::InheritHost) {
                std::fs::metadata(format!("/proc/self/fd/{fd_idx}"))
                    .map(|m| normalize_host_stdio_mode(m.mode()))
                    .unwrap_or(0o020666)
            } else {
                0o020666
            }
        };
        let host_stdio_modes = [probe_stdio_mode(0), probe_stdio_mode(1), probe_stdio_mode(2)];
        let mut locked_ro_mounts = std::collections::BTreeSet::new();
        if !root_writable {
            locked_ro_mounts.insert(PathBuf::from("/"));
        }
        for b in &canonical_binds {
            locked_ro_mounts.insert(b.guest_path.clone());
        }
        let mut initial_mount_attrs = BTreeMap::new();
        initial_mount_attrs.insert(
            PathBuf::from("/"),
            MountAttrMeta {
                flags: if root_writable {
                    MS_RELATIME
                } else {
                    MS_RELATIME | MS_RDONLY
                },
                propagation: MountPropagation::Shared(1),
                mount_id: 1,
            },
        );
        let mut next_mount_id = 10u32;
        for b in &bind_mounts {
            initial_mount_attrs.insert(
                b.guest_path.clone(),
                MountAttrMeta {
                    flags: if b.writable {
                        MS_RELATIME
                    } else {
                        MS_RELATIME | MS_RDONLY
                    },
                    propagation: MountPropagation::Private,
                    mount_id: next_mount_id,
                },
            );
            next_mount_id += 1;
        }
        for b in &canonical_binds {
            initial_mount_attrs.insert(
                b.guest_path.clone(),
                MountAttrMeta {
                    flags: MS_RELATIME | MS_RDONLY,
                    propagation: MountPropagation::Private,
                    mount_id: next_mount_id,
                },
            );
            next_mount_id += 1;
        }
        for mp in tmpfs_mounts.keys() {
            initial_mount_attrs.insert(
                mp.clone(),
                MountAttrMeta {
                    flags: MS_RELATIME,
                    propagation: MountPropagation::Private,
                    mount_id: next_mount_id,
                },
            );
            next_mount_id += 1;
        }
        Ok(Self {
            root_dir: canonical_root,
            root_dir_fd,
            root_owner_uid,
            root_owner_gid,
            host_euid,
            host_egid,
            initial_owner_uid: 0,
            initial_owner_gid: 0,
            guest_dac_enforced: false,
            guest_groups: Arc::new(Mutex::new(Vec::new())),
            guest_cap_effective: Arc::new(AtomicU64::new(u64::MAX)),
            cwd_outside_chroot: false,
            nosymfollow_mounts: std::collections::BTreeSet::new(),
            locked_ro_mounts,
            root_writable,
            ro_binds: canonical_binds,
            bind_mounts,
            tmpfs_mounts,
            overlay_mounts: BTreeMap::new(),
            shared_tmpfs_paths,
            ephemeral_dirs,
            virtual_mounts: BTreeMap::new(),
            virtual_overlay_disabled: false,
            cwd: norm_cwd,
            fds,
            next_fd: 3,
            nofile_limit: 1024,
            max_host_fds: dynamic_max_fds_from_host(),
            landlock_domains: Vec::new(),
            capability_policy: CapabilityPolicy::transparent_default(),
            stdio_mode,
            virt: VirtualFsState::default(),
            fuse_broker: None,
            fuse_daemon_listeners: BTreeMap::new(),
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
            xattrs: BTreeMap::new(),
            host_lock_backend: None,
            vm_lock_owner_id: InProcessPosixLockTable::next_owner_id(),
            has_posix_locks: false,
            virt_owners: BTreeMap::new(),
            virt_modes: BTreeMap::new(),
            virt_devs: BTreeMap::new(),
            punched_holes: BTreeMap::new(),
            tmpfs_quota: BTreeMap::new(),
            mount_gen: 0,
            inotify_forward: None,
            on_inotify_watch_added: None,
            exec_memfd: None,
            active_exec_paths: std::collections::BTreeSet::new(),
            file_handles: BTreeMap::new(),
            next_file_handle_id: 1,
            mount_attrs: initial_mount_attrs,
            next_mount_id,
            next_peer_group_id: 2,
            beneath_mounts: BTreeMap::new(),
            inode_flags: BTreeMap::new(),
            epoll_exclusive_claimed: BTreeMap::new(),
            shared_fs_peer: None,
            parent_fork_ofd_ids: BTreeMap::new(),
            pending_dnotify: Vec::new(),
            host_stdio_modes,
            ptys: BTreeMap::new(),
            seccomp_vmm: false,
            abstract_unix_registry: Arc::new(crate::ipc::AbstractUnixRegistry::new()),
            landlock_scope_registry: Arc::new(InProcessLandlockScopeRegistry::new()),
            owner_guest_pid: 1000,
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

    /// Snapshot live guest filesystem credentials (`fsuid`, `fsgid`, `groups`, `cap_effective`).
    fn current_vfs_creds(&self) -> VfsCreds {
        let (fsuid, fsgid) = {
            let u = self.virt.user_ns.lock().unwrap();
            (u.fsuid, u.fsgid)
        };
        let cap_effective = self.guest_cap_effective.load(Ordering::Acquire);
        let groups = self.guest_groups.lock().unwrap().clone();
        VfsCreds {
            fsuid,
            fsgid,
            cap_effective,
            groups,
            enforced: self.guest_dac_enforced,
        }
    }

    fn is_shared_tmpfs_root(&self, vpath: &Path) -> bool {
        self.shared_tmpfs_paths.iter().any(|mp| mp == vpath)
    }

    fn is_under_shared_tmpfs(&self, vpath: &Path) -> bool {
        self.shared_tmpfs_paths
            .iter()
            .any(|mp| vpath != mp && vpath.starts_with(mp))
    }

    fn is_under_writable_bind_mount(&self, vpath: &Path) -> bool {
        self.bind_mounts
            .iter()
            .any(|b| b.writable && (vpath == b.guest_path || vpath.starts_with(&b.guest_path)))
    }

    fn effective_host_owner_raw(&self, vpath: &Path, raw_uid: u32, raw_gid: u32) -> (u32, u32) {
        if let Some(&(u, g)) = self.virt_owners.get(vpath) {
            return (u, g);
        }
        // Ephemeral host-backed shared tmpfs roots (e.g. `/dev/shm`, host dir `0o700`
        // owned by `host_euid`) present as standard Linux root-owned (`0:0`) `0o1777`
        // sticky tmpfs roots so both `uid=0` and unprivileged `uid=1000` guests pass DAC.
        if self.is_shared_tmpfs_root(vpath) {
            return (0, 0);
        }
        let mut uid = raw_uid;
        let mut gid = raw_gid;
        let remap_host_euid = self.is_under_shared_tmpfs(vpath)
            || (self.root_dir != Path::new("/") && self.is_under_writable_bind_mount(vpath));
        if self.root_dir != Path::new("/") {
            if self.root_owner_uid == Some(uid) || (remap_host_euid && uid == self.host_euid) {
                uid = self.initial_owner_uid;
            }
            if self.root_owner_gid == Some(gid) || (remap_host_euid && gid == self.host_egid) {
                gid = self.initial_owner_gid;
            }
        } else if remap_host_euid {
            if uid == self.host_euid {
                uid = self.initial_owner_uid;
            }
            if gid == self.host_egid {
                gid = self.initial_owner_gid;
            }
        }
        (uid, gid)
    }

    fn effective_host_mode_raw(&self, vpath: &Path, raw: u32) -> u32 {
        if (raw & S_IFMT) != 0o120000 {
            if let Some(&vm) = self.virt_modes.get(vpath) {
                return (raw & S_IFMT) | (vm & 0o7777);
            }
            // Virtualize ephemeral `/dev/shm` (and other host-backed shared tmpfs mount
            // roots) as sticky world-writable `0o1777` in guest metadata while keeping the
            // host backing directory strictly `0o700` on disk.
            if (raw & S_IFMT) == 0o040000 && self.is_shared_tmpfs_root(vpath) {
                return (raw & S_IFMT) | 0o1777;
            }
        }
        raw
    }

    /// Compute effective guest `(uid, gid)` for a host-backed inode.
    /// In transparent mode (`root_dir == "/"`), host metadata UID/GID are preserved directly
    /// (unless overridden in `virt_owners` or inside an ephemeral `shared_tmpfs_paths` mount).
    /// In jailed mode (`root_dir != "/"`), files owned by the host jail owner — or by the host
    /// process `euid`/`egid` on writable ephemeral/bind mounts — are mapped to the guest's
    /// `initial_owner_{uid,gid}`. Ephemeral `/dev/shm` roots are virtualized as `0:0`.
    fn effective_host_owner(&self, vpath: &Path, meta: &Metadata) -> (u32, u32) {
        self.effective_host_owner_raw(vpath, meta.uid(), meta.gid())
    }

    /// Compute effective guest mode bits (`0o7777` + file type) for a host-backed inode.
    fn effective_host_mode(&self, vpath: &Path, meta: &Metadata) -> u32 {
        self.effective_host_mode_raw(vpath, meta.mode())
    }

    /// Compute effective guest `(uid, gid)` for a host-backed inode from `HostStat`.
    fn effective_host_owner_stat(&self, vpath: &Path, st: &sysfs::HostStat) -> (u32, u32) {
        self.effective_host_owner_raw(vpath, st.uid, st.gid)
    }

    /// Compute effective guest mode bits (`0o7777` + file type) from `HostStat`.
    fn effective_host_mode_stat(&self, vpath: &Path, st: &sysfs::HostStat) -> u32 {
        self.effective_host_mode_raw(vpath, st.mode)
    }

    /// Compute effective guest `(uid, gid, mode, is_dir)` for a virtual path on either
    /// in-memory `tmpfs` or host filesystem. Returns `None` if the path does not exist.
    fn lookup_effective_inode_meta(
        &self,
        vpath: &Path,
        nofollow: bool,
    ) -> Option<(u32, u32, u32, bool)> {
        if let Some((_mp, mount, rel)) = self.resolve_tmpfs_mount(vpath) {
            let m = mount.lock().unwrap();
            let node = m.nodes.get(&rel)?;
            let st = m.node_to_stat(node);
            let (uid, gid) = self
                .virt_owners
                .get(vpath)
                .copied()
                .unwrap_or((self.initial_owner_uid, self.initial_owner_gid));
            let is_dir = (st.st_mode & S_IFMT) == 0o040000;
            return Some((uid, gid, st.st_mode, is_dir));
        }
        if let Some(&(mode, _rdev)) = self.virt_devs.get(vpath) {
            let (uid, gid) = self
                .virt_owners
                .get(vpath)
                .copied()
                .unwrap_or((self.initial_owner_uid, self.initial_owner_gid));
            return Some((uid, gid, mode, false));
        }
        let anchored = self.resolve_vpath_anchored(vpath, nofollow).ok()?;
        let st = sysfs::stat_beneath_root(anchored.anchor_fd.as_fd(), &anchored.rel, !nofollow).ok()?;
        let key_vp = if nofollow { vpath } else { &anchored.vpath };
        let (uid, gid) = self.effective_host_owner_stat(key_vp, &st);
        let mode = self.effective_host_mode_stat(key_vp, &st);
        Some((uid, gid, mode, st.is_dir()))
    }

    /// Standard Linux `generic_permission` DAC check for a single inode.
    #[allow(clippy::too_many_arguments)]
    fn check_inode_dac(
        inode_uid: u32,
        inode_gid: u32,
        inode_mode: u32,
        is_dir: bool,
        creds: &VfsCreds,
        need_r: bool,
        need_w: bool,
        need_x: bool,
    ) -> Result<(), i32> {
        if !creds.enforced {
            return Ok(());
        }
        if creds.has_dac_override() {
            if is_dir || !need_x || (inode_mode & 0o111) != 0 {
                return Ok(());
            }
            return Err(EACCES);
        }
        let read_search = creds.has_dac_read_search();
        let eff_r = need_r && !read_search;
        let eff_x = need_x && !(is_dir && read_search);
        let eff_w = need_w;
        if !eff_r && !eff_w && !eff_x {
            return Ok(());
        }
        let perm_bits = if creds.fsuid == inode_uid {
            (inode_mode >> 6) & 0o7
        } else if creds.in_group(inode_gid) {
            (inode_mode >> 3) & 0o7
        } else {
            inode_mode & 0o7
        };
        if (eff_r && (perm_bits & 4) == 0)
            || (eff_w && (perm_bits & 2) == 0)
            || (eff_x && (perm_bits & 1) == 0)
        {
            return Err(EACCES);
        }
        Ok(())
    }

    /// Enforce top-down search (`X`) permission on all strict ancestor directories of `vpath`.
    fn check_path_traversal(&self, vpath: &Path, creds: &VfsCreds) -> Result<(), i32> {
        if !creds.enforced || creds.has_dac_override() || creds.has_dac_read_search() {
            return Ok(());
        }
        let Some(parent) = vpath.parent() else {
            return Ok(());
        };
        if parent == Path::new("") || parent == Path::new("/") {
            return Ok(());
        }
        // Skip purely virtual `/proc` and `/sys` prefixes (synthesized in Rust).
        let s = parent.to_string_lossy();
        if s == "/proc" || s.starts_with("/proc/") || s == "/sys" || s.starts_with("/sys/") {
            return Ok(());
        }
        let mut cur = PathBuf::from("/");
        for comp in parent.components() {
            match comp {
                Component::RootDir => {}
                Component::Normal(seg) => {
                    cur.push(seg);
                    if let Some((uid, gid, mode, is_dir)) =
                        self.lookup_effective_inode_meta(&cur, false)
                    {
                        if !is_dir {
                            return Err(ENOTDIR);
                        }
                        Self::check_inode_dac(uid, gid, mode, true, creds, false, false, true)?;
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Enforce parent directory traversal + `W + X` permission and (when `target_uid` is
    /// `Some`) sticky-bit (`S_ISVTX`) ownership rules for `unlink`/`rmdir`/`rename`.
    fn check_parent_write_and_sticky(
        &self,
        target_vpath: &Path,
        target_uid: Option<u32>,
        creds: &VfsCreds,
    ) -> Result<(), i32> {
        if !creds.enforced {
            return Ok(());
        }
        self.check_path_traversal(target_vpath, creds)?;
        let parent_vp = target_vpath.parent().unwrap_or(Path::new("/"));
        let Some((puid, pgid, pmode, is_dir)) = self.lookup_effective_inode_meta(parent_vp, false)
        else {
            return Ok(());
        };
        if !is_dir {
            return Err(ENOTDIR);
        }
        Self::check_inode_dac(puid, pgid, pmode, true, creds, false, true, true)?;
        if let Some(tuid) = target_uid {
            if (pmode & 0o1000) != 0
                && !creds.has_fowner()
                && creds.fsuid != puid
                && creds.fsuid != tuid
            {
                return Err(EPERM);
            }
        }
        Ok(())
    }

    /// Compute `(new_uid, new_gid, final_mode)` for newly created files, directories, and
    /// device nodes, implementing Linux `S_ISGID` group inheritance, directory `S_ISGID`
    /// propagation, and non-member `S_ISGID` stripping (`inode_init_owner`).
    fn compute_create_owner_and_mode(
        &self,
        parent_vpath: &Path,
        requested_mode: u32,
        umask: u32,
        is_dir: bool,
        creds: &VfsCreds,
    ) -> (u32, u32, u32) {
        let mut final_mode = (requested_mode & 0o7777) & !umask;
        let new_uid = creds.fsuid;
        let mut new_gid = creds.fsgid;
        if let Some((_puid, pgid, pmode, true)) =
            self.lookup_effective_inode_meta(parent_vpath, false)
        {
            if (pmode & 0o2000) != 0 {
                new_gid = pgid;
                if is_dir {
                    final_mode |= 0o2000;
                } else if (final_mode & 0o2000) != 0
                    && !creds.has_fsetid()
                    && !creds.in_group(new_gid)
                {
                    final_mode &= !0o2000;
                }
            }
        }
        if !is_dir
            && (final_mode & 0o2000) != 0
            && !creds.has_fsetid()
            && !creds.in_group(new_gid)
        {
            final_mode &= !0o2000;
        }
        (new_uid, new_gid, final_mode)
    }

    fn migrate_virt_metadata_on_rename(&mut self, old_vp: &Path, new_vp: &Path) {
        if old_vp == new_vp {
            return;
        }
        let move_map = |map: &mut BTreeMap<PathBuf, (u32, u32)>| {
            let moved: Vec<(PathBuf, (u32, u32))> = map
                .keys()
                .filter(|k| *k == old_vp || k.starts_with(old_vp))
                .cloned()
                .collect::<Vec<_>>()
                .into_iter()
                .filter_map(|k| map.remove(&k).map(|v| (k, v)))
                .collect();
            for (k, v) in moved {
                let dst = if k == old_vp {
                    new_vp.to_path_buf()
                } else if let Ok(rel) = k.strip_prefix(old_vp) {
                    new_vp.join(rel)
                } else {
                    continue;
                };
                map.insert(dst, v);
            }
        };
        move_map(&mut self.virt_owners);
        let moved_modes: Vec<(PathBuf, u32)> = self
            .virt_modes
            .keys()
            .filter(|k| *k == old_vp || k.starts_with(old_vp))
            .cloned()
            .collect::<Vec<_>>()
            .into_iter()
            .filter_map(|k| self.virt_modes.remove(&k).map(|v| (k, v)))
            .collect();
        for (k, v) in moved_modes {
            let dst = if k == old_vp {
                new_vp.to_path_buf()
            } else if let Ok(rel) = k.strip_prefix(old_vp) {
                new_vp.join(rel)
            } else {
                continue;
            };
            self.virt_modes.insert(dst, v);
        }
        if let Some(dev) = self.virt_devs.remove(old_vp) {
            self.virt_devs.insert(new_vp.to_path_buf(), dev);
        }
    }

    fn remove_virt_metadata(&mut self, vp: &Path) {
        self.virt_owners.remove(vp);
        self.virt_modes.remove(vp);
        self.virt_devs.remove(vp);
    }

    fn is_under_nosymfollow(&self, vpath: &Path) -> bool {
        self.nosymfollow_mounts
            .iter()
            .any(|mp| vpath == mp || vpath.starts_with(mp))
    }

    /// Check Linux `execve` DAC permissions: ancestor search + regular file execute bit.
    fn effective_mount_point(&self, vpath: &Path) -> PathBuf {
        self.mount_attrs
            .keys()
            .chain(self.bind_mounts.iter().map(|b| &b.guest_path))
            .chain(self.ro_binds.iter().map(|b| &b.guest_path))
            .chain(self.tmpfs_mounts.keys())
            .filter(|mp| vpath == mp.as_path() || vpath.starts_with(mp))
            .max_by_key(|mp| mp.as_os_str().len())
            .cloned()
            .unwrap_or_else(|| PathBuf::from("/"))
    }

    fn is_locked_ro_mount(&self, vpath: &Path) -> bool {
        let mut best_len: usize = 0;
        let mut best_locked: Option<bool> = None;
        for b in &self.bind_mounts {
            if vpath == b.guest_path.as_path() || vpath.starts_with(&b.guest_path) {
                let len = b.guest_path.as_os_str().len();
                if len >= best_len {
                    best_len = len;
                    best_locked = Some(self.locked_ro_mounts.contains(&b.guest_path));
                }
            }
        }
        for b in &self.ro_binds {
            if vpath == b.guest_path.as_path() || vpath.starts_with(&b.guest_path) {
                let len = b.guest_path.as_os_str().len();
                if len >= best_len {
                    best_len = len;
                    best_locked = Some(self.locked_ro_mounts.contains(&b.guest_path));
                }
            }
        }
        for mp in self.tmpfs_mounts.keys() {
            if vpath == mp.as_path() || vpath.starts_with(mp) {
                let len = mp.as_os_str().len();
                if len > best_len {
                    best_len = len;
                    best_locked = Some(self.locked_ro_mounts.contains(mp));
                }
            }
        }
        if let Some(locked) = best_locked {
            return locked;
        }
        !self.root_writable || self.locked_ro_mounts.contains(Path::new("/"))
    }

    fn total_dynamic_mount_count(&self) -> usize {
        let beneath: usize = self.beneath_mounts.values().map(Vec::len).sum();
        self.bind_mounts
            .len()
            .saturating_add(self.tmpfs_mounts.len())
            .saturating_add(beneath)
    }

    fn effective_mount_flags(&self, vpath: &Path) -> u64 {
        let mp = self.effective_mount_point(vpath);
        let mut flags = self
            .mount_attrs
            .get(&mp)
            .map(|m| m.flags)
            .unwrap_or(MS_RELATIME);
        if self.is_under_nosymfollow(vpath) {
            flags |= MS_NOSYMFOLLOW;
        }
        if self.is_locked_ro_mount(vpath) {
            flags |= MS_RDONLY;
        } else if let Ok((_, _, writable)) = self.resolve_vpath(vpath, true) {
            if !writable {
                flags |= MS_RDONLY;
            }
        }
        flags
    }

    fn effective_mount_id(&self, vpath: &Path) -> u32 {
        let mp = self.effective_mount_point(vpath);
        self.mount_attrs.get(&mp).map(|m| m.mount_id).unwrap_or(1)
    }

    pub fn is_under_nosuid(&self, vpath: &Path) -> bool {
        (self.effective_mount_flags(vpath) & MS_NOSUID) != 0
    }

    fn alloc_mount_id(&mut self) -> u32 {
        let id = self.next_mount_id.max(10);
        self.next_mount_id = id.wrapping_add(1).max(10);
        id
    }

    fn alloc_peer_group_id(&mut self) -> u32 {
        let id = self.next_peer_group_id.max(2);
        self.next_peer_group_id = id.wrapping_add(1).max(2);
        id
    }

    fn parent_propagation_for(&self, vpath: &Path) -> MountPropagation {
        let parent = vpath.parent().unwrap_or(Path::new("/"));
        let mp = self.effective_mount_point(parent);
        self.mount_attrs
            .get(&mp)
            .map(|m| m.propagation)
            .unwrap_or(MountPropagation::Private)
    }

    fn set_mount_propagation(&mut self, target_vpath: &Path, prop_flag: u64, recursive: bool) {
        let targets: Vec<PathBuf> = if recursive {
            let mut list: Vec<PathBuf> = self
                .mount_attrs
                .keys()
                .filter(|mp| mp.as_path() == target_vpath || mp.starts_with(target_vpath))
                .cloned()
                .collect();
            if !list.iter().any(|p| p == target_vpath) {
                list.push(target_vpath.to_path_buf());
            }
            list
        } else {
            vec![target_vpath.to_path_buf()]
        };
        for mp in targets {
            let cur_prop = self
                .mount_attrs
                .get(&mp)
                .map(|m| m.propagation)
                .unwrap_or(MountPropagation::Private);
            let new_prop = match prop_flag {
                MS_PRIVATE => MountPropagation::Private,
                MS_UNBINDABLE => MountPropagation::Unbindable,
                MS_SHARED => match cur_prop {
                    MountPropagation::Shared(g) => MountPropagation::Shared(g),
                    MountPropagation::SharedAndSlave(g, m) => MountPropagation::SharedAndSlave(g, m),
                    MountPropagation::Slave(m) => {
                        let g = self.alloc_peer_group_id();
                        MountPropagation::SharedAndSlave(g, m)
                    }
                    _ => MountPropagation::Shared(self.alloc_peer_group_id()),
                },
                MS_SLAVE => match cur_prop {
                    MountPropagation::Shared(g) => MountPropagation::Slave(g),
                    MountPropagation::SharedAndSlave(_, m) => MountPropagation::Slave(m),
                    MountPropagation::Slave(m) => MountPropagation::Slave(m),
                    _ => MountPropagation::Private,
                },
                _ => cur_prop,
            };
            let mount_id = self
                .mount_attrs
                .get(&mp)
                .map(|m| m.mount_id)
                .unwrap_or_else(|| self.alloc_mount_id());
            let entry = self
                .mount_attrs
                .entry(mp)
                .or_insert_with(|| MountAttrMeta {
                    flags: MS_RELATIME,
                    propagation: new_prop,
                    mount_id,
                });
            entry.propagation = new_prop;
        }
    }

    fn inode_flags_for(&self, vpath: &Path) -> u32 {
        self.inode_flags.get(vpath).copied().unwrap_or(0)
    }

    fn check_not_immutable_or_append(&self, vpath: &Path, allow_append_only: bool) -> Result<(), i32> {
        let fl = self.inode_flags_for(vpath);
        if (fl & FS_IMMUTABLE_FL) != 0 {
            return Err(EPERM);
        }
        if !allow_append_only && (fl & FS_APPEND_FL) != 0 {
            return Err(EPERM);
        }
        Ok(())
    }

    pub fn check_exec_access(&self, vpath: &Path, _host_path: &Path) -> Result<(), i32> {
        if (self.effective_mount_flags(vpath) & MS_NOEXEC) != 0 {
            return Err(EACCES);
        }
        let creds = self.current_vfs_creds();
        if !creds.enforced {
            return Ok(());
        }
        self.check_path_traversal(vpath, &creds)?;
        let anchored = self.resolve_vpath_anchored(vpath, false)?;
        let st = sysfs::stat_beneath_root(anchored.anchor_fd.as_fd(), &anchored.rel, true)?;
        if st.is_dir() {
            return Err(EACCES);
        }
        let (uid, gid) = self.effective_host_owner_stat(vpath, &st);
        let mode = self.effective_host_mode_stat(vpath, &st);
        if (mode & 0o111) == 0 {
            return Err(EACCES);
        }
        Self::check_inode_dac(uid, gid, mode, false, &creds, false, false, true)
    }

    /// Synthesize dynamic `/proc/mounts` reflecting active tmpfs, bind, and virtual mounts.
    fn render_proc_mounts(&self) -> Vec<u8> {
        use std::fmt::Write;
        let mut out = String::from(
            "rootfs / rootfs rw 0 0\n\
             proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0\n\
             sysfs /sys sysfs ro,nosuid,nodev,noexec 0 0\n\
             tmpfs /tmp tmpfs rw,nosuid,nodev 0 0\n\
             tmpfs /dev/shm tmpfs rw,nosuid,nodev 0 0\n",
        );
        for (mp, m) in &self.tmpfs_mounts {
            let mut flags = self
                .mount_attrs
                .get(mp)
                .map(|a| a.flags)
                .unwrap_or(MS_RELATIME);
            if !m.lock().unwrap().writable {
                flags |= MS_RDONLY;
            }
            if self.nosymfollow_mounts.contains(mp) {
                flags |= MS_NOSYMFOLLOW;
            }
            let opts = format_mount_opts(flags);
            let _ = writeln!(out, "tmpfs {} tmpfs {opts} 0 0", mp.display());
        }
        for mp in &self.shared_tmpfs_paths {
            if mp == Path::new("/dev/shm") || mp == Path::new("/tmp") {
                continue;
            }
            let mut flags = self
                .mount_attrs
                .get(mp)
                .map(|a| a.flags)
                .unwrap_or(MS_RELATIME);
            if self
                .bind_mounts
                .iter()
                .find(|b| &b.guest_path == mp)
                .is_some_and(|b| !b.writable)
            {
                flags |= MS_RDONLY;
            }
            if self.nosymfollow_mounts.contains(mp) {
                flags |= MS_NOSYMFOLLOW;
            }
            let opts = format_mount_opts(flags);
            let _ = writeln!(out, "tmpfs {} tmpfs {opts} 0 0", mp.display());
        }
        for b in &self.bind_mounts {
            if self.shared_tmpfs_paths.contains(&b.guest_path)
                || b.guest_path == Path::new("/dev/shm")
            {
                continue;
            }
            let mut flags = self
                .mount_attrs
                .get(&b.guest_path)
                .map(|a| a.flags)
                .unwrap_or(MS_RELATIME);
            if !b.writable {
                flags |= MS_RDONLY;
            }
            if self.nosymfollow_mounts.contains(&b.guest_path) {
                flags |= MS_NOSYMFOLLOW;
            }
            let opts = format_mount_opts(flags);
            let _ = writeln!(
                out,
                "{} {} none {opts},bind 0 0",
                b.host_path.display(),
                b.guest_path.display()
            );
        }
        for (mp, fstype) in &self.virtual_mounts {
            if !self.tmpfs_mounts.contains_key(mp) {
                let flags = self
                    .mount_attrs
                    .get(mp)
                    .map(|a| a.flags)
                    .unwrap_or(MS_RELATIME);
                let opts = format_mount_opts(flags);
                let _ = writeln!(out, "{fstype} {} {fstype} {opts} 0 0", mp.display());
            }
        }
        out.into_bytes()
    }

    fn charge_tmpfs_quota(&mut self, vpath: &Path, bytes: usize) -> Result<(), i32> {
        if bytes == 0 || self.tmpfs_quota.is_empty() {
            return Ok(());
        }
        let mp = self
            .tmpfs_quota
            .keys()
            .filter(|m| vpath == m.as_path() || vpath.starts_with(m))
            .max_by_key(|m| m.as_os_str().len())
            .cloned();
        if let Some(mp) = mp {
            if let Some((used, limit)) = self.tmpfs_quota.get_mut(&mp) {
                if used.saturating_add(bytes) > *limit {
                    return Err(ENOSPC);
                }
                *used = used.saturating_add(bytes);
            }
        }
        Ok(())
    }

    fn release_tmpfs_quota(&mut self, vpath: &Path, bytes: usize) {
        if bytes == 0 || self.tmpfs_quota.is_empty() {
            return;
        }
        let mp = self
            .tmpfs_quota
            .keys()
            .filter(|m| vpath == m.as_path() || vpath.starts_with(m))
            .max_by_key(|m| m.as_os_str().len())
            .cloned();
        if let Some(mp) = mp {
            if let Some((used, _)) = self.tmpfs_quota.get_mut(&mp) {
                *used = used.saturating_sub(bytes);
            }
        }
    }

    /// Synthesize dynamic `/proc/self/mountinfo` reflecting active mounts.
    fn render_proc_mountinfo(&self) -> Vec<u8> {
        use std::fmt::Write;
        use std::os::unix::fs::MetadataExt;
        // Report real host device `major:minor` for mount ID 1 so `statx01` matches
        // `stx_mnt_id == 1` + `stx_dev_major:stx_dev_minor` against `/proc/self/mountinfo`.
        let host_dev = std::fs::metadata(&self.cwd)
            .or_else(|_| std::fs::metadata(&self.root_dir))
            .map(|m| m.dev())
            .unwrap_or(1);
        let root_maj = ((host_dev >> 8) & 0xfff) | ((host_dev >> 32) & !0xfff);
        let root_min = (host_dev & 0xff) | ((host_dev >> 12) & !0xff);
        let root_prop = self
            .mount_attrs
            .get(Path::new("/"))
            .map(|m| format_propagation_fields(m.propagation))
            .unwrap_or_else(|| " shared:1".to_string());
        let mut out = format!(
            "1 1 {root_maj}:{root_min} / / rw{root_prop} - ext4 /dev/root rw\n\
             2 1 0:4 / /proc rw,nosuid,nodev,noexec - proc proc rw\n\
             3 1 0:5 / /sys ro,nosuid,nodev,noexec - sysfs sysfs ro\n\
             4 1 0:6 / /tmp rw,nosuid,nodev - tmpfs tmpfs rw\n\
             5 1 0:7 / /dev/shm rw,nosuid,nodev - tmpfs tmpfs rw\n"
        );
        let mut next_id = 10u32;
        for (mp, m) in &self.tmpfs_mounts {
            let mg = m.lock().unwrap();
            let writable = mg.writable;
            let dev_id = mg.dev_id;
            drop(mg);
            let meta = self.mount_attrs.get(mp);
            let mut flags = meta.map(|a| a.flags).unwrap_or(MS_RELATIME);
            if !writable {
                flags |= MS_RDONLY;
            }
            if self.nosymfollow_mounts.contains(mp) {
                flags |= MS_NOSYMFOLLOW;
            }
            let opts = format_mount_opts(flags);
            let prop = meta
                .map(|a| format_propagation_fields(a.propagation))
                .unwrap_or_default();
            let mid = meta.map(|a| a.mount_id).unwrap_or(next_id);
            let rw = if writable { "rw" } else { "ro" };
            let _ = writeln!(
                out,
                "{mid} 1 0:{dev_id} / {} {opts}{prop} - tmpfs tmpfs {rw}",
                mp.display()
            );
            next_id += 1;
        }
        for mp in &self.shared_tmpfs_paths {
            if mp == Path::new("/dev/shm") || mp == Path::new("/tmp") {
                continue;
            }
            let writable = self
                .bind_mounts
                .iter()
                .find(|b| &b.guest_path == mp)
                .map(|b| b.writable)
                .unwrap_or(true);
            let meta = self.mount_attrs.get(mp);
            let mut flags = meta.map(|a| a.flags).unwrap_or(MS_RELATIME);
            if !writable {
                flags |= MS_RDONLY;
            }
            if self.nosymfollow_mounts.contains(mp) {
                flags |= MS_NOSYMFOLLOW;
            }
            let opts = format_mount_opts(flags);
            let prop = meta
                .map(|a| format_propagation_fields(a.propagation))
                .unwrap_or_default();
            let mid = meta.map(|a| a.mount_id).unwrap_or(next_id);
            let rw = if writable { "rw" } else { "ro" };
            let _ = writeln!(
                out,
                "{mid} 1 0:{mid} / {} {opts}{prop} - tmpfs tmpfs {rw}",
                mp.display()
            );
            next_id += 1;
        }
        for b in &self.bind_mounts {
            if self.shared_tmpfs_paths.contains(&b.guest_path)
                || b.guest_path == Path::new("/dev/shm")
            {
                continue;
            }
            let meta = self.mount_attrs.get(&b.guest_path);
            let mut flags = meta.map(|a| a.flags).unwrap_or(MS_RELATIME);
            if !b.writable {
                flags |= MS_RDONLY;
            }
            if self.nosymfollow_mounts.contains(&b.guest_path) {
                flags |= MS_NOSYMFOLLOW;
            }
            let opts = format_mount_opts(flags);
            let prop = meta
                .map(|a| format_propagation_fields(a.propagation))
                .unwrap_or_default();
            let mid = meta.map(|a| a.mount_id).unwrap_or(next_id);
            let rw = if b.writable { "rw" } else { "ro" };
            let _ = writeln!(
                out,
                "{mid} 1 0:{mid} / {} {opts}{prop} - ext4 {} {rw}",
                b.guest_path.display(),
                b.host_path.display()
            );
            next_id += 1;
        }
        out.into_bytes()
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
        self.shared_fs_peer = None;
        self.parent_fork_ofd_ids = self.fds.iter().map(|(&fd, s)| (fd, s.slot_ofd_id)).collect();
        self.pending_dnotify.clear();
        self.posix_locks.clear();
        InProcessPosixLockTable::global().clear_after_fork();
        self.vm_lock_owner_id = InProcessPosixLockTable::next_owner_id();
        self.has_posix_locks = false;
        let mut pipe_async_owners: BTreeMap<u64, (i32, i32, u32)> = BTreeMap::new();
        for slot in self.fds.values() {
            if (slot.status_flags & hypercage_abi::syscall::O_ASYNC) != 0 && slot.owner_pid != 0 {
                if let FdEntry::PipeRead(r) = &slot.entry {
                    let sig = if slot.sig > 0 {
                        slot.sig as u32
                    } else {
                        hypercage_abi::syscall::SIGIO
                    };
                    pipe_async_owners.insert(r.ino(), (slot.owner_pid, slot.owner_type, sig));
                }
            }
        }
        for slot in self.fds.values_mut() {
            match &slot.entry {
                FdEntry::PipeRead(r) => r.mark_cross_process(),
                FdEntry::PipeWrite(w) => {
                    w.mark_cross_process();
                    if slot.async_peer_owner.is_none() {
                        if let Some(&owner) = pipe_async_owners.get(&w.ino()) {
                            slot.async_peer_owner = Some(owner);
                        }
                    }
                }
                FdEntry::TimerFd(t) => t.rebind_bus(Arc::clone(&new_bus)),
                FdEntry::EventFd(e) => e.rebind_bus(Arc::clone(&new_bus)),
                FdEntry::Inotify(i) => i.rebind_bus(Arc::clone(&new_bus)),
                FdEntry::UserfaultFd(u) => u.rebind_bus(Arc::clone(&new_bus)),
                _ => {}
            }
        }
        if let Some(ref net) = self.virt_net {
            if let Some(dir) = net.fork_bridge_dir_path() {
                net.set_inherited_fork_bridge_dir(dir);
            }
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
        if let Some(ref fwd) = self.inotify_forward {
            fwd(&vpath.to_string_lossy(), mask, cookie);
        }
        if self.inotify_instances.is_empty() {
            return;
        }
        let mut live: Vec<Arc<InotifyInstance>> = Vec::new();
        let mut need_exists_check = false;
        self.inotify_instances.retain(|w| {
            if let Some(inst) = w.upgrade() {
                if inst.has_watches() {
                    if inst.has_excl_unlink_watch() {
                        need_exists_check = true;
                    }
                    live.push(inst);
                }
                true
            } else {
                false
            }
        });
        if live.is_empty() {
            return;
        }
        let target_exists = if need_exists_check {
            self.resolve_vpath(vpath, true)
                .map(|(_, hp, _)| hp.symlink_metadata().is_ok())
                .unwrap_or(true)
        } else {
            true
        };
        for inst in live {
            inst.emit_with_exists(vpath, mask, cookie, target_exists);
        }
    }

    pub fn emit_remote_inotify(&mut self, vpath: &Path, mask: u32, cookie: u32) {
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

    fn resolve_tmpfs_mount(&self, vpath: &Path) -> Option<(PathBuf, Arc<Mutex<TmpfsMount>>, PathBuf)> {
        let mut best: Option<(&PathBuf, &Arc<Mutex<TmpfsMount>>)> = None;
        for (mp, m) in &self.tmpfs_mounts {
            if vpath == mp.as_path() || vpath.starts_with(mp) {
                let replace = best
                    .map(|(b, _)| mp.as_os_str().len() > b.as_os_str().len())
                    .unwrap_or(true);
                if replace {
                    best = Some((mp, m));
                }
            }
        }
        let (mp, m) = best?;
        let rel = match vpath.strip_prefix(mp) {
            Ok(r) if r.as_os_str().is_empty() => PathBuf::from("/"),
            Ok(r) => Path::new("/").join(r),
            Err(_) => PathBuf::from("/"),
        };
        Some((mp.clone(), Arc::clone(m), rel))
    }

    fn resolve_overlay_mount(
        &self,
        vpath: &Path,
    ) -> Option<(PathBuf, Arc<Mutex<hypercage_container::OverlayFs>>, String)> {
        let mut best: Option<(&PathBuf, &Arc<Mutex<hypercage_container::OverlayFs>>)> = None;
        for (mp, m) in &self.overlay_mounts {
            if vpath == mp.as_path() || vpath.starts_with(mp) {
                let replace = best
                    .map(|(b, _)| mp.as_os_str().len() > b.as_os_str().len())
                    .unwrap_or(true);
                if replace {
                    best = Some((mp, m));
                }
            }
        }
        let (mp, m) = best?;
        let rel = match vpath.strip_prefix(mp) {
            Ok(r) if r.as_os_str().is_empty() => String::new(),
            Ok(r) => r.to_string_lossy().into_owned(),
            Err(_) => String::new(),
        };
        Some((mp.clone(), Arc::clone(m), rel))
    }

    fn map_vpath_to_host_mount(&self, vpath: &Path) -> (&Path, PathBuf, bool) {
        let mut best_bind: Option<&BindMount> = None;
        for bind in &self.bind_mounts {
            if vpath == bind.guest_path || vpath.starts_with(&bind.guest_path) {
                let replace = best_bind
                    .map(|b| bind.guest_path.as_os_str().len() > b.guest_path.as_os_str().len())
                    .unwrap_or(true);
                if replace {
                    best_bind = Some(bind);
                }
            }
        }
        if let Some(bind) = best_bind {
            let rel = vpath
                .strip_prefix(&bind.guest_path)
                .unwrap_or_else(|_| Path::new(""));
            let cand = if rel.as_os_str().is_empty() {
                bind.host_path.clone()
            } else {
                bind.host_path.join(rel)
            };
            (&bind.host_path, cand, bind.writable)
        } else {
            let rel = vpath.strip_prefix("/").unwrap_or_else(|_| Path::new(""));
            let cand = if rel.as_os_str().is_empty() {
                self.root_dir.clone()
            } else {
                self.root_dir.join(rel)
            };
            (&self.root_dir, cand, self.root_writable)
        }
    }

    /// Map a virtual path to its anchored `(anchor_fd, rel, host_path, writable)`.
    ///
    /// - Directory mounts return `(host_dir_fd, rel_under_mount, ...)`.
    /// - Single-file bind mounts (e.g. `/etc/resolv.conf`) return `(parent_fd, leaf, ...)`
    ///   when `vpath == bind.guest_path`, and `Err(ENOTDIR)` if a sub-path beneath the
    ///   single file is requested.
    fn map_vpath_to_host_anchor(
        &self,
        vpath: &Path,
    ) -> Result<(Arc<OwnedFd>, String, PathBuf, bool), i32> {
        let mut best_bind: Option<&BindMount> = None;
        for b in &self.bind_mounts {
            if vpath == b.guest_path || vpath.starts_with(&b.guest_path) {
                match best_bind {
                    None => best_bind = Some(b),
                    Some(prev)
                        if b.guest_path.as_os_str().len() > prev.guest_path.as_os_str().len() =>
                    {
                        best_bind = Some(b);
                    }
                    _ => {}
                }
            }
        }
        if let Some(bind) = best_bind {
            let rel_path = vpath
                .strip_prefix(&bind.guest_path)
                .unwrap_or_else(|_| Path::new(""));
            if let Some(ref dir_fd) = bind.host_dir_fd {
                let rel = rel_path.to_string_lossy().into_owned();
                let hp = if rel.is_empty() {
                    bind.host_path.clone()
                } else {
                    bind.host_path.join(rel_path)
                };
                return Ok((Arc::clone(dir_fd), rel, hp, bind.writable));
            }
            if let Some(ref fa) = bind.host_file_anchor {
                if !rel_path.as_os_str().is_empty() {
                    return Err(ENOTDIR);
                }
                return Ok((
                    Arc::clone(&fa.parent_fd),
                    fa.leaf.clone(),
                    bind.host_path.clone(),
                    bind.writable,
                ));
            }
            // Fallback if bind target was unlinked before anchor open: re-anchor on demand.
            match sysfs::open_mount_anchor(&bind.host_path)? {
                sysfs::HostMountAnchor::Dir(fd) => {
                    let rel = rel_path.to_string_lossy().into_owned();
                    let hp = if rel.is_empty() {
                        bind.host_path.clone()
                    } else {
                        bind.host_path.join(rel_path)
                    };
                    return Ok((fd, rel, hp, bind.writable));
                }
                sysfs::HostMountAnchor::SingleFile(fa) => {
                    if !rel_path.as_os_str().is_empty() {
                        return Err(ENOTDIR);
                    }
                    return Ok((fa.parent_fd, fa.leaf, bind.host_path.clone(), bind.writable));
                }
            }
        }
        let rel_path = vpath.strip_prefix("/").unwrap_or_else(|_| Path::new(""));
        let rel = rel_path.to_string_lossy().into_owned();
        let hp = if rel.is_empty() {
            self.root_dir.clone()
        } else {
            self.root_dir.join(rel_path)
        };
        Ok((Arc::clone(&self.root_dir_fd), rel, hp, self.root_writable))
    }

    /// Component-by-component virtual path & symlink resolver clamping `..` and
    /// absolute symlink targets strictly inside `scope_root` (normally `/`, or
    /// `dirfd` for `RESOLVE_IN_ROOT`), and rejecting escapes above `beneath_root`
    /// with `EXDEV` for `RESOLVE_BENEATH`.
    #[allow(clippy::too_many_arguments)]
    fn resolve_virtual_walk(
        &self,
        base_dir: &Path,
        raw_path: &str,
        nofollow_leaf: bool,
        scope_root: &Path,
        beneath_root: Option<&Path>,
        no_symlinks: bool,
        no_magiclinks: bool,
        proc_snap: Option<&ProcSnapshot>,
    ) -> Result<PathBuf, i32> {
        if raw_path.is_empty() {
            return Err(ENOENT);
        }
        if beneath_root.is_some() && raw_path.starts_with('/') {
            return Err(EXDEV);
        }
        let mut cur = if raw_path.starts_with('/') {
            scope_root.to_path_buf()
        } else {
            base_dir.to_path_buf()
        };
        let mut pending: VecDeque<std::ffi::OsString> = VecDeque::new();
        for comp in Path::new(raw_path).components() {
            match comp {
                Component::ParentDir => pending.push_back(std::ffi::OsString::from("..")),
                Component::Normal(p) => pending.push_back(p.to_os_string()),
                Component::CurDir | Component::RootDir | Component::Prefix(_) => {}
            }
        }

        let is_magiclink = |vp: &Path| -> bool {
            let s = vp.to_string_lossy();
            if s.starts_with("/dev/fd/") {
                return true;
            }
            if let Some(rest) = s.strip_prefix("/proc/") {
                let mut parts = rest.split('/');
                let first = parts.next().unwrap_or("");
                let first_is_proc = first == "self"
                    || first == "thread-self"
                    || (!first.is_empty() && first.bytes().all(|b| b.is_ascii_digit()));
                if first_is_proc {
                    if let Some(second) = parts.next() {
                        if matches!(second, "exe" | "cwd" | "root" | "ns")
                            || (second == "fd" && parts.next().is_some())
                        {
                            return true;
                        }
                    }
                }
            }
            false
        };

        let mut symlink_depth = 0usize;
        while let Some(part) = pending.pop_front() {
            let is_last = pending.is_empty();
            if part == ".." {
                if let Some(br) = beneath_root {
                    if cur == br || !cur.starts_with(br) {
                        return Err(EXDEV);
                    }
                }
                if cur != scope_root {
                    if !cur.pop() || !cur.starts_with(scope_root) {
                        cur = scope_root.to_path_buf();
                    }
                }
                continue;
            }

            cur.push(&part);

            if (no_magiclinks || no_symlinks) && is_magiclink(&cur) {
                return Err(ELOOP);
            }

            // Determine whether `cur` is a symlink that must be expanded.
            let mut sym_target: Option<(String, bool)> = None; // (target, is_proc_relative)

            let allow_virt_in_walk = !self.virtual_overlay_disabled
                || (!raw_path.starts_with('/')
                    && (base_dir.starts_with("/proc")
                        || base_dir.starts_with("/sys")
                        || base_dir.starts_with("/dev")));
            if allow_virt_in_walk {
                if let Some(snap) = proc_snap {
                    if let Some(vt) = lookup_virtual_path(&cur, snap, &self.virt) {
                        if let VirtualTarget::Symlink(t) = vt {
                            let is_exec_memfd_exe = is_last
                                && self.exec_memfd.is_some()
                                && (cur == Path::new("/proc/self/exe")
                                    || cur == Path::new(&format!("/proc/{}/exe", snap.pid)));
                            if is_exec_memfd_exe {
                                // Keep `/proc/self/exe` intact so `open_virtual_target` hands back
                                // the sealed read-only `MemFd` (used by `crun`/`runc` `is_self_cloned()`).
                                continue;
                            }
                            if !is_last || (!nofollow_leaf && cur != Path::new("/proc/self")) {
                                // `/proc/self` target is `<pid>` relative to `/proc`;
                                // `/proc/self/root`, `/proc/self/cwd`, `/proc/self/exe` are absolute.
                                sym_target = Some((t, cur == Path::new("/proc/self") || cur == Path::new("/proc/thread-self")));
                            } else if no_symlinks {
                                return Err(ELOOP);
                            }
                        }
                        if sym_target.is_none() {
                            continue;
                        }
                    }
                }
            }

            if sym_target.is_none() {
                if let Some((_mp, m, rel)) = self.resolve_tmpfs_mount(&cur) {
                    let g = m.lock().unwrap();
                    if let Some(TmpfsNode::Symlink { target, .. }) = g.nodes.get(&rel) {
                        if is_last && nofollow_leaf {
                            if no_symlinks {
                                return Err(ELOOP);
                            }
                            continue;
                        }
                        sym_target = Some((target.clone(), false));
                    } else {
                        continue;
                    }
                } else if self.resolve_fuse_mount(&cur).is_some() {
                    continue;
                } else if let Ok((anchor_fd, rel, _, _)) = self.map_vpath_to_host_anchor(&cur) {
                    if !rel.is_empty() {
                        if let Ok(meta) = sysfs::stat_beneath_root(anchor_fd.as_fd(), &rel, false) {
                            if meta.is_symlink() {
                                if is_last && nofollow_leaf {
                                    if no_symlinks {
                                        return Err(ELOOP);
                                    }
                                    continue;
                                }
                                if let Ok(link) = sysfs::readlink_beneath_root(anchor_fd.as_fd(), &rel) {
                                    sym_target = Some((link, false));
                                }
                            }
                        }
                    }
                }
            }

            if let Some((target_str, _)) = sym_target {
                if no_symlinks || self.is_under_nosymfollow(&cur) {
                    return Err(ELOOP);
                }
                symlink_depth += 1;
                if symlink_depth > 40 {
                    return Err(ELOOP);
                }
                cur.pop();
                if target_str.starts_with('/') {
                    if beneath_root.is_some() {
                        return Err(EXDEV);
                    }
                    cur = scope_root.to_path_buf();
                }
                let mut prep: Vec<std::ffi::OsString> = Vec::new();
                for c in Path::new(&target_str).components() {
                    match c {
                        Component::ParentDir => prep.push(std::ffi::OsString::from("..")),
                        Component::Normal(p) => prep.push(p.to_os_string()),
                        Component::CurDir | Component::RootDir | Component::Prefix(_) => {}
                    }
                }
                for item in prep.into_iter().rev() {
                    pending.push_front(item);
                }
            }
        }

        if let Some(br) = beneath_root {
            if !cur.starts_with(br) {
                return Err(EXDEV);
            }
        }
        Ok(cur)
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
                    | FdEntry::VirtualProcWritable { virtual_path, .. }
                    | FdEntry::VirtualDirectory { virtual_path, .. }
                    | FdEntry::VirtualCharDev { virtual_path, .. }
                    | FdEntry::FuseFile { virtual_path, .. }
                    | FdEntry::FuseDirectory { virtual_path, .. }
                    | FdEntry::TmpfsFile { virtual_path, .. }
                    | FdEntry::TmpfsDirectory { virtual_path, .. } => {
                        virtual_path.to_string_lossy().into_owned()
                    }
                    FdEntry::VirtualDevNull => "/dev/null".to_string(),
                    FdEntry::VirtualDevZero => "/dev/zero".to_string(),
                    FdEntry::VirtualDevUrandom => "/dev/urandom".to_string(),
                    FdEntry::VirtualDevFull => "/dev/full".to_string(),
                    FdEntry::VirtualDevLoopControl => "/dev/loop-control".to_string(),
                    FdEntry::VirtualDevLoop(idx) => format!("/dev/loop{idx}"),
                    FdEntry::VirtualDevUserfaultFd => "/dev/userfaultfd".to_string(),
                    FdEntry::VirtualDevPty { idx, is_master, .. } => {
                        if *is_master {
                            "/dev/ptmx".to_string()
                        } else {
                            format!("/dev/pts/{idx}")
                        }
                    }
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
                    FdEntry::UserfaultFd(_) => "anon_inode:[userfaultfd]".to_string(),
                    FdEntry::FsContext(_) => "anon_inode:[fscontext]".to_string(),
                    FdEntry::MountTree(mt) => mt
                        .lock()
                        .unwrap()
                        .source_vpath
                        .to_string_lossy()
                        .into_owned(),
                    FdEntry::IoUring(_) => "anon_inode:[io_uring]".to_string(),
                    FdEntry::LandlockRuleset(_) => "anon_inode:[landlock-ruleset]".to_string(),
                    FdEntry::BpfObj { .. } => "anon_inode:bpf-map".to_string(),
                    FdEntry::PosixMq { .. } => format!("/mqueue:[{fd}]"),
                    FdEntry::NetlinkSocket { .. } => format!("socket:[{fd}]"),
                };
                (fd, desc)
            })
            .collect()
    }

    pub fn list_fdinfo_extras(&self) -> Vec<(i32, String)> {
        let mut out = Vec::new();
        for (&fd, slot) in &self.fds {
            if let FdEntry::Inotify(ref inst) = slot.entry {
                let extra = inst.fdinfo_lines();
                if !extra.is_empty() {
                    out.push((fd, extra));
                }
            }
        }
        out
    }

    pub fn current_regular_write_offset(&self, fd: i32) -> Option<u64> {
        let slot = self.fds.get(&fd)?;
        let is_append = (slot.status_flags & O_APPEND) != 0;
        match &slot.entry {
            FdEntry::RegularFile { file, .. } => {
                if is_append {
                    file.metadata().ok().map(|m| m.len())
                } else {
                    (&**file).stream_position().ok()
                }
            }
            FdEntry::TmpfsFile { data, offset, .. } => {
                if is_append {
                    Some(data.lock().unwrap().len() as u64)
                } else {
                    Some(*offset)
                }
            }
            _ => None,
        }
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
        let f = self
            .host_lock_backend
            .as_ref()
            .and_then(|bk| bk.create_memfd("hypercage_anon"))
            .or_else(|| open_anonymous_rw_file("anon", &self.root_dir))?;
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
            FdEntry::MemFd { name, .. } => Some(PathBuf::from(format!("/memfd:{name}"))),
            _ => None,
        }
    }

    /// Read the complete contents of an open regular/memfd/tmpfs file descriptor
    /// from offset 0 without altering its file position (used by `execveat(AT_EMPTY_PATH)`
    /// and `execve("/proc/self/fd/<N>")` for `crun`/`runc` memfd self-reexec).
    pub fn read_fd_bytes(&self, fd: i32) -> Result<Vec<u8>, i32> {
        const MAX_INLINE_ELF: usize = 128 * 1024 * 1024;
        let slot = self.fds.get(&fd).ok_or(EBADF)?;
        match &slot.entry {
            FdEntry::RegularFile { file, .. } => {
                let len = file.metadata().map(|m| m.len() as usize).unwrap_or(0);
                if len > MAX_INLINE_ELF {
                    return Err(hypercage_abi::errno::ENOMEM);
                }
                let mut buf = vec![0u8; len];
                let mut off = 0usize;
                while off < len {
                    let n = file
                        .read_at(&mut buf[off..], off as u64)
                        .map_err(|e| errno::from_io_error(&e))?;
                    if n == 0 {
                        buf.truncate(off);
                        break;
                    }
                    off += n;
                }
                Ok(buf)
            }
            FdEntry::TmpfsFile { data, .. } => {
                let g = data.lock().unwrap();
                if g.len() > MAX_INLINE_ELF {
                    return Err(hypercage_abi::errno::ENOMEM);
                }
                Ok(g.clone())
            }
            FdEntry::MemFd { file, data, .. } => {
                if let Some(f) = file {
                    let len = f.metadata().map(|m| m.len() as usize).unwrap_or(0);
                    if len > MAX_INLINE_ELF {
                        return Err(hypercage_abi::errno::ENOMEM);
                    }
                    let mut buf = vec![0u8; len];
                    let mut off = 0usize;
                    while off < len {
                        let n = f
                            .read_at(&mut buf[off..], off as u64)
                            .map_err(|e| errno::from_io_error(&e))?;
                        if n == 0 {
                            buf.truncate(off);
                            break;
                        }
                        off += n;
                    }
                    Ok(buf)
                } else {
                    let g = data.lock().unwrap();
                    if g.len() > MAX_INLINE_ELF {
                        return Err(hypercage_abi::errno::ENOMEM);
                    }
                    Ok(g.clone())
                }
            }
            _ => Err(EACCES),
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
            | FdEntry::VirtualProcWritable { virtual_path, .. }
            | FdEntry::VirtualDirectory { virtual_path, .. }
            | FdEntry::VirtualCharDev { virtual_path, .. }
            | FdEntry::FuseFile { virtual_path, .. }
            | FdEntry::FuseDirectory { virtual_path, .. }
            | FdEntry::TmpfsFile { virtual_path, .. }
            | FdEntry::TmpfsDirectory { virtual_path, .. } => {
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
            | FdEntry::TmpfsFile { writable, .. }
            | FdEntry::VirtualProcWritable { writable, .. } => *writable,
            FdEntry::MemFd { seals, .. } => {
                (slot.status_flags & O_ACCMODE) != O_RDONLY
                    && (*seals.lock().unwrap() & (F_SEAL_WRITE | F_SEAL_FUTURE_WRITE)) == 0
            }
            FdEntry::VirtualDevZero => (slot.status_flags & O_ACCMODE) != O_RDONLY,
            FdEntry::Stdout
            | FdEntry::Stderr
            | FdEntry::VirtualDevNull
            | FdEntry::PipeWrite(_)
            | FdEntry::VirtSocket { .. }
            | FdEntry::UnixSocket(_) => true,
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
        let file = self
            .host_lock_backend
            .as_ref()
            .and_then(|bk| bk.create_memfd(name))
            .or_else(|| open_anonymous_rw_file("memfd", &self.root_dir))
            .map(Arc::new);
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
            FdEntry::PidFd(p) => {
                if p.is_exited() {
                    return Err(hypercage_abi::errno::ESRCH);
                }
                Ok(p.pid)
            }
            FdEntry::VirtualDirectory {
                virtual_path,
                proc_pid_exited,
                ..
            } => {
                if let Some((exited, _)) = proc_pid_exited {
                    if exited.load(Ordering::Acquire) {
                        return Err(hypercage_abi::errno::ESRCH);
                    }
                }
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
            Some(FdEntry::PathOnly { .. } | FdEntry::MountTree(_))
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
        self.max_host_fds = self.max_host_fds.max(dynamic_max_fds_from_host());
        self.nofile_limit = limit.min(self.max_host_fds as u64) as i32;
    }

    fn effective_fd_limit(&self) -> i32 {
        self.nofile_limit.clamp(0, self.max_host_fds)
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
            self.next_fd = (fd + 1).min(self.max_host_fds);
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
            | Some(FdEntry::VirtualDirectory { virtual_path, .. })
            | Some(FdEntry::FuseDirectory { virtual_path, .. })
            | Some(FdEntry::TmpfsDirectory { virtual_path, .. }) => Ok(virtual_path.clone()),
            Some(FdEntry::MountTree(mt)) => {
                let g = mt.lock().unwrap();
                if g.is_dir {
                    Ok(g.source_vpath.clone())
                } else {
                    Err(ENOTDIR)
                }
            }
            Some(FdEntry::PathOnly {
                virtual_path,
                path_fd,
                nofollow,
                ..
            }) => {
                let is_dir = if !self.tmpfs_mounts.is_empty() {
                    if let Some((_, mount, rel)) = self.resolve_tmpfs_mount(virtual_path) {
                        matches!(mount.lock().unwrap().nodes.get(&rel), Some(TmpfsNode::Dir { .. }))
                    } else if let Some(pfd) = path_fd {
                        sysfs::fstat_fd(pfd.as_fd()).is_ok_and(|m| m.is_dir())
                    } else if let Ok(anc) = self.resolve_vpath_anchored(virtual_path, *nofollow) {
                        sysfs::stat_beneath_root(anc.anchor_fd.as_fd(), &anc.rel, !*nofollow)
                            .is_ok_and(|m| m.is_dir())
                    } else {
                        false
                    }
                } else if let Some(pfd) = path_fd {
                    sysfs::fstat_fd(pfd.as_fd()).is_ok_and(|m| m.is_dir())
                } else if let Ok(anc) = self.resolve_vpath_anchored(virtual_path, *nofollow) {
                    sysfs::stat_beneath_root(anc.anchor_fd.as_fd(), &anc.rel, !*nofollow)
                        .is_ok_and(|m| m.is_dir())
                } else {
                    false
                };
                if is_dir {
                    Ok(virtual_path.clone())
                } else {
                    Err(ENOTDIR)
                }
            }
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

    /// Resolve a virtual path to a dirfd-anchored mount target (`anchor_fd`, `rel`)
    /// after running virtual-mount / cross-mount symlink resolution (`resolve_virtual_walk`)
    /// and capability portal policy checks.
    ///
    /// All host opens, metadata queries, and mutations route through
    /// `hypercage_sys::fs::*_beneath_root(anchor_fd, &rel, ...)` so concurrent
    /// symlink-swap TOCTOU races can never escape the mount root.
    fn resolve_vpath_anchored(
        &self,
        vpath: &Path,
        nofollow_leaf: bool,
    ) -> Result<ResolvedHostAnchor, i32> {
        let is_transparent = self.root_dir == Path::new("/")
            && self.bind_mounts.is_empty()
            && self.tmpfs_mounts.is_empty();
        let canonicalize_ll = is_transparent && !self.landlock_domains.is_empty();

        let effective_vpath = if !is_transparent || canonicalize_ll {
            self.resolve_virtual_walk(
                Path::new("/"),
                &vpath.to_string_lossy(),
                nofollow_leaf,
                Path::new("/"),
                None,
                false,
                false,
                None,
            )?
        } else {
            vpath.to_path_buf()
        };

        // Enforce capability-gated host portal policy before any path access.
        self.capability_policy.check_path(&effective_vpath)?;

        let (anchor_fd, rel, host_path, writable) =
            self.map_vpath_to_host_anchor(&effective_vpath)?;

        // If a portal path was explicitly granted by CapabilityPolicy in jailed mode
        // and does not exist inside the jail root, anchor directly on the host portal path.
        if self.capability_policy.enforce_portals
            && self
                .capability_policy
                .classify_portal_path(&effective_vpath)
                .is_some()
            && self.root_dir != Path::new("/")
            && sysfs::stat_beneath_root(anchor_fd.as_fd(), &rel, false).is_err()
        {
            if let Ok(portal_anchor) = sysfs::open_mount_anchor(&effective_vpath) {
                return match portal_anchor {
                    sysfs::HostMountAnchor::Dir(fd) => Ok(ResolvedHostAnchor {
                        anchor_fd: fd,
                        rel: String::new(),
                        vpath: effective_vpath.clone(),
                        host_path: effective_vpath,
                        writable: true,
                    }),
                    sysfs::HostMountAnchor::SingleFile(fa) => Ok(ResolvedHostAnchor {
                        anchor_fd: fa.parent_fd,
                        rel: fa.leaf,
                        vpath: effective_vpath.clone(),
                        host_path: effective_vpath,
                        writable: true,
                    }),
                };
            }
        }

        // In transparent mode (`root_dir == "/"` without bind/tmpfs mounts) when following
        // symlinks (`!nofollow_leaf`), if the leaf itself is a symlink resolve its virtual
        // target via `resolve_virtual_walk` so `vpath` and `host_path` match the target inode
        // key (preserving `fchownat02` / `virt_owners` / `virt_modes` isolation on symlinks).
        if is_transparent && !canonicalize_ll && !nofollow_leaf && !rel.is_empty() {
            if let Ok(st) = sysfs::stat_beneath_root(anchor_fd.as_fd(), &rel, false) {
                if st.is_symlink() {
                    let walked = self.resolve_virtual_walk(
                        Path::new("/"),
                        &effective_vpath.to_string_lossy(),
                        false,
                        Path::new("/"),
                        None,
                        false,
                        false,
                        None,
                    )?;
                    let (w_fd, w_rel, w_hp, w_wr) = self.map_vpath_to_host_anchor(&walked)?;
                    return Ok(ResolvedHostAnchor {
                        anchor_fd: w_fd,
                        rel: w_rel,
                        vpath: walked,
                        host_path: w_hp,
                        writable: w_wr,
                    });
                }
            }
        }

        Ok(ResolvedHostAnchor {
            anchor_fd,
            rel,
            vpath: effective_vpath,
            host_path,
            writable,
        })
    }

    fn resolve_vpath(
        &self,
        vpath: &Path,
        nofollow_leaf: bool,
    ) -> Result<(PathBuf, PathBuf, bool), i32> {
        let a = self.resolve_vpath_anchored(vpath, nofollow_leaf)?;
        Ok((a.vpath, a.host_path, a.writable))
    }

    fn check_landlock_resolved(
        &self,
        vpath: &Path,
        nofollow_leaf: bool,
        required_access: u64,
    ) -> Result<(), i32> {
        if self.landlock_domains.is_empty() {
            return Ok(());
        }
        let resolved = self
            .resolve_vpath(vpath, nofollow_leaf)
            .map(|(vp, _, _)| vp)
            .unwrap_or_else(|_| vpath.to_path_buf());
        self.check_landlock(&resolved, required_access)
    }

    fn check_landlock_refer_resolved(
        &self,
        old_vpath: &Path,
        new_vpath: &Path,
    ) -> Result<(), i32> {
        if self.landlock_domains.is_empty() {
            return Ok(());
        }
        let r_old = self
            .resolve_vpath(old_vpath, true)
            .map(|(vp, _, _)| vp)
            .unwrap_or_else(|_| old_vpath.to_path_buf());
        let r_new = self
            .resolve_vpath(new_vpath, true)
            .map(|(vp, _, _)| vp)
            .unwrap_or_else(|_| new_vpath.to_path_buf());
        self.check_landlock_refer(&r_old, &r_new)
    }

    fn check_landlock(&self, vpath: &Path, required_access: u64) -> Result<(), i32> {
        for domain in &self.landlock_domains {
            if !domain.permits(vpath, required_access) {
                return Err(EACCES);
            }
        }
        Ok(())
    }

    fn check_landlock_net(&self, port: u16, required_access: u64) -> Result<(), i32> {
        for domain in &self.landlock_domains {
            if !domain.permits_net(port, required_access) {
                return Err(EACCES);
            }
        }
        Ok(())
    }

    fn check_landlock_refer(&self, old_vpath: &Path, new_vpath: &Path) -> Result<(), i32> {
        let old_parent = old_vpath.parent().unwrap_or_else(|| Path::new("/"));
        let new_parent = new_vpath.parent().unwrap_or_else(|| Path::new("/"));
        if old_parent == new_parent {
            return Ok(());
        }
        for domain in &self.landlock_domains {
            if domain.handled_access_fs == 0 {
                continue;
            }
            // Cross-directory link/rename requires LANDLOCK_ACCESS_FS_REFER on both parents
            // (always denied by default unless explicitly handled and allowed on both parents).
            if (domain.handled_access_fs & LANDLOCK_ACCESS_FS_REFER) == 0 {
                return Err(EXDEV);
            }
            let src_granted = domain.granted_fs(old_parent);
            let dst_granted = domain.granted_fs(new_parent);
            if (src_granted & LANDLOCK_ACCESS_FS_REFER) == 0
                || (dst_granted & LANDLOCK_ACCESS_FS_REFER) == 0
            {
                return Err(EXDEV);
            }
            // Target directory must not grant strictly more handled rights than source directory.
            let handled_without_refer = domain.handled_access_fs & !LANDLOCK_ACCESS_FS_REFER;
            if ((dst_granted & handled_without_refer) & !(src_granted & handled_without_refer)) != 0
            {
                return Err(EXDEV);
            }
        }
        Ok(())
    }

    fn check_landlock_ioctl_dev(&self, fd: i32, req: u64) -> Result<(), i32> {
        if self.landlock_domains.is_empty() {
            return Ok(());
        }
        // Linux Landlock always permits generic file-descriptor ioctls (FIOCLEX/FIONCLEX/FIONBIO/FIOASYNC/FIOQSIZE).
        let req32 = req as u32;
        if matches!(req32, 0x5451 | 0x5450 | 0x5421 | 0x5452 | 0x5460) {
            return Ok(());
        }
        let dev_vpath: Option<PathBuf> = match self.fds.get(&fd).map(|s| &s.entry) {
            Some(FdEntry::VirtualDevNull) => Some(PathBuf::from("/dev/null")),
            Some(FdEntry::VirtualDevZero) => Some(PathBuf::from("/dev/zero")),
            Some(FdEntry::VirtualDevUrandom) => Some(PathBuf::from("/dev/urandom")),
            Some(FdEntry::VirtualDevFull) => Some(PathBuf::from("/dev/full")),
            Some(FdEntry::VirtualDevLoopControl) => Some(PathBuf::from("/dev/loop-control")),
            Some(FdEntry::VirtualDevLoop(idx)) => Some(PathBuf::from(format!("/dev/loop{idx}"))),
            Some(FdEntry::VirtualDevUserfaultFd) => Some(PathBuf::from("/dev/userfaultfd")),
            Some(FdEntry::VirtualDevPty { idx, is_master, .. }) => {
                if *is_master {
                    Some(PathBuf::from("/dev/ptmx"))
                } else {
                    Some(PathBuf::from(format!("/dev/pts/{idx}")))
                }
            }
            Some(FdEntry::RegularFile {
                virtual_path,
                host_path,
                ..
            }) => {
                let is_dev = std::fs::metadata(host_path)
                    .map(|m| {
                        let ft = m.file_type();
                        ft.is_char_device() || ft.is_block_device()
                    })
                    .unwrap_or(false);
                if is_dev {
                    Some(virtual_path.clone())
                } else {
                    None
                }
            }
            _ => None,
        };
        if let Some(vp) = dev_vpath {
            self.check_landlock(&vp, LANDLOCK_ACCESS_FS_IOCTL_DEV)?;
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
        let nofollow = (flags & O_NOFOLLOW) != 0;
        let nofollow_for_walk = nofollow || ((flags & O_CREAT) != 0 && (flags & O_EXCL) != 0);
        // Fast path for clean canonical absolute virtual paths (`/dev/null`, `/proc/self/stat`,
        // etc.) and symlink-free in-memory `--tmpfs` paths: avoids redundant host `lstat` walks.
        if is_clean_absolute_path(raw_path) {
            if is_direct_virtual_fast_path(raw_path) {
                let vpath = PathBuf::from(raw_path);
                if let Some(vtarget) = self.lookup_virtual_for(dirfd, raw_path, &vpath, proc_snap) {
                    return self.open_virtual_target(vpath, vtarget, flags, proc_snap);
                }
            }
            if !self.tmpfs_mounts.is_empty() {
                let vpath_ref = Path::new(raw_path);
                if let Some((mp, mount, rel)) = self.resolve_tmpfs_mount(vpath_ref) {
                    let no_symlinks = !mount.lock().unwrap().has_symlinks;
                    if no_symlinks && !self.has_submount_under(vpath_ref, &mp) {
                        return self.open_tmpfs_target(
                            PathBuf::from(raw_path),
                            mount,
                            rel,
                            flags,
                            mode,
                            umask,
                        );
                    }
                }
            }
        }
        let base_dir = if raw_path.starts_with('/') {
            PathBuf::from("/")
        } else {
            self.base_virtual_dir(dirfd)?
        };
        let vpath = if self.root_dir != Path::new("/")
            || !self.bind_mounts.is_empty()
            || !self.tmpfs_mounts.is_empty()
            || raw_path.contains("/proc/self/root/")
            || raw_path.contains("/proc/self/cwd/")
        {
            self.resolve_virtual_walk(
                &base_dir,
                raw_path,
                nofollow_for_walk,
                Path::new("/"),
                None,
                false,
                false,
                Some(proc_snap),
            )?
        } else {
            self.normalize_at(dirfd, raw_path)?
        };
        let allow_virt =
            !self.virtual_overlay_disabled || self.is_open_virtual_dirfd(dirfd, raw_path);
        self.open_resolved_vpath(vpath, flags, mode, umask, proc_snap, allow_virt, false)
    }

    #[allow(clippy::too_many_arguments)]
    fn open_resolved_vpath(
        &mut self,
        vpath: PathBuf,
        flags: i32,
        mode: u32,
        umask: u32,
        proc_snap: &ProcSnapshot,
        allow_virt: bool,
        no_symlinks: bool,
    ) -> Result<i32, i32> {
        let acc = flags & O_ACCMODE;
        let wants_write = acc == O_WRONLY || acc == O_RDWR;

        // Check Rust-synthesized `/proc`, `/sys`, `/dev` overlay first!
        if allow_virt {
            if let Some(vtarget) = self.lookup_virtual_direct(&vpath, proc_snap) {
                return self.open_virtual_target(vpath, vtarget, flags, proc_snap);
            }
        }

        // Check in-memory `tmpfs` mounts BEFORE hitting host FS!
        if let Some((_mp, mount, rel)) = self.resolve_tmpfs_mount(&vpath) {
            return self.open_tmpfs_target(vpath, mount, rel, flags, mode, umask);
        }

        // Check mounted FUSE filesystems BEFORE hitting host FS!
        if let Some((vfs, rel)) = self.resolve_fuse_mount(&vpath) {
            return self.open_fuse_target(vpath, vfs, &rel, flags, mode, umask);
        }

        // Check mounted userspace `overlayfs` layers BEFORE hitting host FS!
        let overlay_resolved: Option<ResolvedHostAnchor> =
            if let Some((_mp, ovl_arc, rel)) = self.resolve_overlay_mount(&vpath) {
                let mut ovl = ovl_arc.lock().unwrap();
                let wants_mut = wants_write || (flags & O_CREAT) != 0 || (flags & O_TRUNC) != 0;
                let (anchor_fd, layer_rel, host_path) =
                    ovl.resolve_open_anchor(&rel, wants_mut, (flags & O_CREAT) != 0)?;
                Some(ResolvedHostAnchor {
                    anchor_fd,
                    rel: layer_rel,
                    vpath: vpath.clone(),
                    host_path,
                    writable: true,
                })
            } else {
                None
            };

        let nofollow = (flags & O_NOFOLLOW) != 0;
        let wants_create = (flags & O_CREAT) != 0;
        let wants_excl = (flags & O_EXCL) != 0;
        let nofollow_resolve = nofollow || no_symlinks || (wants_create && wants_excl);
        let creds = self.current_vfs_creds();
        // Enforce `MS_NOSYMFOLLOW`: reject following a symlink located on a nosymfollow mount.
        if !nofollow && self.is_under_nosymfollow(&vpath) {
            if let Ok(raw_anc) = self.resolve_vpath_anchored(&vpath, true) {
                if sysfs::stat_beneath_root(raw_anc.anchor_fd.as_fd(), &raw_anc.rel, false)
                    .is_ok_and(|m| m.is_symlink())
                {
                    return Err(ELOOP);
                }
            }
        }
        let anchored = match overlay_resolved {
            Some(anc) => anc,
            None => self.resolve_vpath_anchored(&vpath, nofollow_resolve)?,
        };
        let vpath = anchored.vpath;
        let host_path = anchored.host_path;
        let mount_writable = anchored.writable;
        let anchor_fd = anchored.anchor_fd;
        let mount_rel = anchored.rel;

        if let Some(&(dev_mode, rdev)) = self.virt_devs.get(&vpath) {
            if (self.effective_mount_flags(&vpath) & MS_NODEV) != 0 {
                return Err(EACCES);
            }
            self.check_path_traversal(&vpath, &creds)?;
            let (ouid, ogid) = self
                .virt_owners
                .get(&vpath)
                .copied()
                .unwrap_or((self.initial_owner_uid, self.initial_owner_gid));
            let acc = flags & O_ACCMODE;
            let need_r = acc == O_RDONLY || acc == O_RDWR;
            let need_w = acc == O_WRONLY || acc == O_RDWR;
            Self::check_inode_dac(ouid, ogid, dev_mode, false, &creds, need_r, need_w, false)?;
            if (dev_mode & S_IFMT) == S_IFCHR {
                let entry = match rdev {
                    0x0103 => Some(FdEntry::VirtualDevNull),
                    0x0105 => Some(FdEntry::VirtualDevZero),
                    0x0107 => Some(FdEntry::VirtualDevFull),
                    0x0109 => Some(FdEntry::VirtualDevUrandom),
                    _ => None,
                };
                if let Some(ent) = entry {
                    return self.alloc_fd(ent, flags);
                }
            } else if (dev_mode & S_IFMT) == S_IFBLK && acc == O_RDONLY {
                return self.alloc_fd(FdEntry::VirtualDevNull, flags);
            }
            return Err(ENXIO);
        }
        self.check_path_traversal(&vpath, &creds)?;

        if (flags & O_PATH) != 0 {
            #[cfg(target_os = "linux")]
            let path_fd = {
                let mut pflags = sysfs::O_PATH | sysfs::O_CLOEXEC;
                if nofollow {
                    pflags |= sysfs::O_NOFOLLOW;
                }
                if (flags & O_DIRECTORY) != 0 {
                    pflags |= sysfs::O_DIRECTORY;
                }
                let fd = sysfs::open_beneath_root(
                    anchor_fd.as_fd(),
                    &mount_rel,
                    pflags,
                    0,
                    no_symlinks,
                )?;
                Some(Arc::new(fd))
            };
            #[cfg(not(target_os = "linux"))]
            let path_fd: Option<Arc<OwnedFd>> = {
                let st = sysfs::stat_beneath_root(anchor_fd.as_fd(), &mount_rel, !nofollow)?;
                if (flags & O_DIRECTORY) != 0 && !st.is_dir() {
                    return Err(ENOTDIR);
                }
                None
            };
            return self.alloc_fd(
                FdEntry::PathOnly {
                    virtual_path: vpath,
                    host_path,
                    path_fd,
                    nofollow,
                },
                flags,
            );
        }

        if no_symlinks {
            if let Ok(st) = sysfs::stat_beneath_root(anchor_fd.as_fd(), &mount_rel, false) {
                if st.is_symlink() {
                    return Err(ELOOP);
                }
            }
        } else if nofollow && !(wants_create && wants_excl) {
            if let Ok(st) = sysfs::stat_beneath_root(anchor_fd.as_fd(), &mount_rel, false) {
                if st.is_symlink() {
                    return Err(ELOOP);
                }
            }
        }

        let wants_trunc = (flags & O_TRUNC) != 0;
        if wants_write || wants_trunc {
            let fl = self.inode_flags_for(&vpath);
            if (fl & FS_IMMUTABLE_FL) != 0 {
                return Err(EPERM);
            }
            if (fl & FS_APPEND_FL) != 0 && (wants_trunc || (flags & O_APPEND) == 0) {
                return Err(EPERM);
            }
        }
        let follow_stat = sysfs::stat_beneath_root(anchor_fd.as_fd(), &mount_rel, true).ok();
        let lstat_opt = if wants_create && wants_excl {
            sysfs::stat_beneath_root(anchor_fd.as_fd(), &mount_rel, false).ok()
        } else {
            None
        };

        if wants_trunc && !self.tmpfs_quota.is_empty() {
            if let Some(meta) = follow_stat {
                if meta.is_file() && meta.size > 0 {
                    self.release_tmpfs_quota(&vpath, meta.size as usize);
                }
            }
        }
        const O_TMPFILE_MASK: i32 = 0o2020_0000;
        let is_tmpfile = (flags & O_TMPFILE_MASK) == O_TMPFILE_MASK;

        let is_dir_existing = follow_stat.is_some_and(|m| m.is_dir());

        if is_tmpfile {
            if !wants_write || wants_create {
                return Err(EINVAL);
            }
            if !is_dir_existing {
                return Err(if follow_stat.is_some() { ENOTDIR } else { ENOENT });
            }
            if !mount_writable {
                return Err(EROFS);
            }
            self.check_landlock(&vpath, LANDLOCK_ACCESS_FS_MAKE_REG | LANDLOCK_ACCESS_FS_WRITE_FILE)?;
            static NEXT_O_TMPFILE: AtomicU64 = AtomicU64::new(1);
            let seq = NEXT_O_TMPFILE.fetch_add(1, Ordering::Relaxed);
            let final_mode = (mode & 0o7777) & !umask;
            let excl_flag = i32::from(wants_excl);
            let name = format!(".o_tmpfile:{final_mode:o}:{excl_flag}:{seq}");
            return self.alloc_fd(
                FdEntry::MemFd {
                    name,
                    data: Arc::new(Mutex::new(Vec::new())),
                    file: None,
                    offset: 0,
                    seals: Arc::new(Mutex::new(0)),
                },
                flags & !(O_TMPFILE_MASK | O_EXCL),
            );
        }

        if is_dir_existing || (flags & O_DIRECTORY) != 0 {
            if !is_dir_existing {
                return Err(if follow_stat.is_some() { ENOTDIR } else { ENOENT });
            }
            if wants_write || wants_create {
                return Err(EISDIR);
            }
            if let Some(meta) = follow_stat {
                let (owner_uid, owner_gid) = self.effective_host_owner_stat(&vpath, &meta);
                let emode = self.effective_host_mode_stat(&vpath, &meta);
                Self::check_inode_dac(
                    owner_uid, owner_gid, emode, true, &creds, true, false, false,
                )?;
                const O_NOATIME_LOCAL: i32 = 0o1000000;
                if (flags & O_NOATIME_LOCAL) != 0
                    && creds.enforced
                    && !creds.has_fowner()
                    && creds.fsuid != owner_uid
                {
                    return Err(EPERM);
                }
            }
            self.check_landlock(&vpath, LANDLOCK_ACCESS_FS_READ_DIR)?;
            let mut dflags = sysfs::O_RDONLY | sysfs::O_DIRECTORY | sysfs::O_CLOEXEC;
            if nofollow {
                dflags |= sysfs::O_NOFOLLOW;
            }
            let dir_fd = match sysfs::open_beneath_root(
                anchor_fd.as_fd(),
                &mount_rel,
                dflags,
                0,
                no_symlinks,
            ) {
                Ok(fd) => Some(Arc::new(fd)),
                Err(EACCES) => {
                    // `0o111` execute-only directory when guest DAC/bypass allowed open:
                    // fall back to `O_PATH | O_DIRECTORY` anchor on Linux.
                    #[cfg(target_os = "linux")]
                    {
                        sysfs::open_beneath_root(
                            anchor_fd.as_fd(),
                            &mount_rel,
                            sysfs::O_PATH | sysfs::O_DIRECTORY | sysfs::O_CLOEXEC,
                            0,
                            no_symlinks,
                        )
                        .ok()
                        .map(Arc::new)
                    }
                    #[cfg(not(target_os = "linux"))]
                    {
                        None
                    }
                }
                Err(e) => return Err(e),
            };
            return self.alloc_fd(
                FdEntry::Directory {
                    virtual_path: vpath,
                    host_path,
                    dir_fd,
                    entries: None,
                    cursor: 0,
                },
                flags,
            );
        }

        let existed_before = if wants_create && wants_excl {
            lstat_opt.is_some()
        } else {
            follow_stat.is_some()
        };

        // Compute required Landlock access bits.
        let mut req_access = 0u64;
        if acc == O_RDONLY || acc == O_RDWR {
            req_access |= LANDLOCK_ACCESS_FS_READ_FILE;
        }
        if wants_write {
            req_access |= LANDLOCK_ACCESS_FS_WRITE_FILE;
        }
        if wants_create && !existed_before {
            req_access |= LANDLOCK_ACCESS_FS_MAKE_REG;
        }
        if wants_trunc {
            req_access |= LANDLOCK_ACCESS_FS_TRUNCATE;
        }
        self.check_landlock(&vpath, req_access)?;

        if (wants_write || wants_create || wants_trunc) && !mount_writable {
            return Err(EROFS);
        }
        if wants_write && !self.active_exec_paths.is_empty() {
            let canon = std::fs::canonicalize(&host_path).unwrap_or_else(|_| host_path.clone());
            if self.active_exec_paths.contains(&canon) {
                return Err(hypercage_abi::errno::ETXTBSY);
            }
        }

        if existed_before {
            if wants_create && wants_excl {
                return Err(EEXIST);
            }
            if let Some(meta) = follow_stat {
                let (owner_uid, owner_gid) = self.effective_host_owner_stat(&vpath, &meta);
                let emode = self.effective_host_mode_stat(&vpath, &meta);
                let need_r = acc == O_RDONLY || acc == O_RDWR;
                let need_w = wants_write || wants_trunc;
                Self::check_inode_dac(
                    owner_uid, owner_gid, emode, false, &creds, need_r, need_w, false,
                )?;
                const O_NOATIME_LOCAL: i32 = 0o1000000;
                if (flags & O_NOATIME_LOCAL) != 0
                    && creds.enforced
                    && !creds.has_fowner()
                    && creds.fsuid != owner_uid
                {
                    return Err(EPERM);
                }
            }
        } else if wants_create {
            self.check_parent_write_and_sticky(&vpath, None, &creds)?;
        }
        let parent_vp = vpath.parent().unwrap_or(Path::new("/")).to_path_buf();
        let (create_uid, create_gid, create_mode) = if wants_create && !existed_before {
            self.compute_create_owner_and_mode(&parent_vp, mode, umask, false, &creds)
        } else {
            (creds.fsuid, creds.fsgid, (mode & 0o7777) & !umask)
        };

        // Single atomic dirfd-anchored open (`openat2(RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS)`
        // on Linux, step-by-step `O_NOFOLLOW` fallback on macOS / `ENOSYS`), supporting
        // `O_RDONLY | O_CREAT` and `O_APPEND | O_TRUNC` natively in one syscall!
        let mut host_open_flags = acc | sysfs::O_CLOEXEC;
        if wants_create {
            host_open_flags |= sysfs::O_CREAT;
            if wants_excl {
                host_open_flags |= sysfs::O_EXCL;
            }
        }
        if wants_trunc {
            host_open_flags |= sysfs::O_TRUNC;
        }
        if (flags & O_APPEND) != 0 {
            host_open_flags |= sysfs::O_APPEND;
        }
        if (flags & O_NONBLOCK) != 0 {
            host_open_flags |= sysfs::O_NONBLOCK;
        }
        if nofollow {
            host_open_flags |= sysfs::O_NOFOLLOW;
        }
        let open_mode = if wants_create {
            (mode & 0o7777) & !umask
        } else {
            0
        };
        let owned_fd = sysfs::open_beneath_root(
            anchor_fd.as_fd(),
            &mount_rel,
            host_open_flags,
            open_mode,
            no_symlinks,
        )?;
        let file = File::from(owned_fd);

        if wants_create && !existed_before {
            // Use `fchmod` on the opened FD (zero host path string TOCTOU!).
            let perm_ok = file
                .set_permissions(Permissions::from_mode(create_mode))
                .is_ok();
            self.virt_owners.insert(vpath.clone(), (create_uid, create_gid));
            if !perm_ok || (create_mode & 0o7000) != 0 {
                self.virt_modes.insert(vpath.clone(), create_mode);
            }
            self.emit_inotify(&vpath, IN_CREATE, 0);
        }
        self.emit_inotify(&vpath, IN_OPEN, 0);

        let fd = self.alloc_fd(
            FdEntry::RegularFile {
                file: Arc::new(file),
                virtual_path: vpath,
                host_path,
                writable: wants_write,
                inode_key: Arc::new(OnceLock::new()),
                ofd_id: InProcessPosixLockTable::next_ofd_id(),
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

    fn open_tmpfs_target(
        &mut self,
        vpath: PathBuf,
        mount: Arc<Mutex<TmpfsMount>>,
        rel: PathBuf,
        flags: i32,
        mode: u32,
        umask: u32,
    ) -> Result<i32, i32> {
        let acc = flags & O_ACCMODE;
        let wants_write = acc == O_WRONLY || acc == O_RDWR;
        let wants_create = (flags & O_CREAT) != 0;
        let wants_trunc = (flags & O_TRUNC) != 0;
        if wants_write || wants_trunc {
            let fl = self.inode_flags_for(&vpath);
            if (fl & FS_IMMUTABLE_FL) != 0 {
                return Err(EPERM);
            }
            if (fl & FS_APPEND_FL) != 0 && (wants_trunc || (flags & O_APPEND) == 0) {
                return Err(EPERM);
            }
        }
        let nofollow = (flags & O_NOFOLLOW) != 0;
        let creds = self.current_vfs_creds();
        self.check_path_traversal(&vpath, &creds)?;

        let mut created_now = false;
        let mut created_meta: Option<(u32, u32, u32)> = None;
        let parent_vp = vpath.parent().unwrap_or(Path::new("/")).to_path_buf();
        let entry = {
            let exists_kind = {
                let m = mount.lock().unwrap();
                match m.nodes.get(&rel) {
                    Some(TmpfsNode::Dir { .. }) => Some(0u8),
                    Some(TmpfsNode::File { .. }) => Some(1u8),
                    Some(TmpfsNode::Symlink { .. }) => Some(2u8),
                    Some(TmpfsNode::Dev { .. }) => Some(3u8),
                    None => None,
                }
            };
            const O_TMPFILE_MASK: i32 = 0o2020_0000;
            let is_tmpfile = (flags & O_TMPFILE_MASK) == O_TMPFILE_MASK;
            if exists_kind.is_none() && wants_create && !is_tmpfile {
                self.check_parent_write_and_sticky(&vpath, None, &creds)?;
                created_meta = Some(self.compute_create_owner_and_mode(
                    &parent_vp, mode, umask, false, &creds,
                ));
            } else if let Some(kind) = exists_kind {
                if kind == 0 || kind == 1 {
                    if let Some((ouid, ogid, omode, is_dir)) =
                        self.lookup_effective_inode_meta(&vpath, false)
                    {
                        if is_dir && !wants_write {
                            Self::check_inode_dac(
                                ouid, ogid, omode, true, &creds, true, false, false,
                            )?;
                        } else if !is_dir {
                            let need_r = acc == O_RDONLY || acc == O_RDWR;
                            let need_w = wants_write || wants_trunc;
                            Self::check_inode_dac(
                                ouid, ogid, omode, false, &creds, need_r, need_w, false,
                            )?;
                        }
                        const O_NOATIME_LOCAL: i32 = 0o1000000;
                        if (flags & O_NOATIME_LOCAL) != 0
                            && creds.enforced
                            && !creds.has_fowner()
                            && creds.fsuid != ouid
                        {
                            return Err(EPERM);
                        }
                    }
                }
            }
            let mut m = mount.lock().unwrap();
            if is_tmpfile {
                if !wants_write || wants_create {
                    return Err(EINVAL);
                }
                if exists_kind != Some(0) {
                    return Err(if exists_kind.is_some() { ENOTDIR } else { ENOENT });
                }
                if !m.writable {
                    return Err(EROFS);
                }
                drop(m);
                self.check_landlock(&vpath, LANDLOCK_ACCESS_FS_MAKE_REG | LANDLOCK_ACCESS_FS_WRITE_FILE)?;
                static NEXT_O_TMPFILE_T: AtomicU64 = AtomicU64::new(1);
                let seq = NEXT_O_TMPFILE_T.fetch_add(1, Ordering::Relaxed);
                let final_mode = (mode & 0o7777) & !umask;
                let excl_flag = i32::from((flags & O_EXCL) != 0);
                let name = format!(".o_tmpfile:{final_mode:o}:{excl_flag}:{seq}");
                return self.alloc_fd(
                    FdEntry::MemFd {
                        name,
                        data: Arc::new(Mutex::new(Vec::new())),
                        file: None,
                        offset: 0,
                        seals: Arc::new(Mutex::new(0)),
                    },
                    flags & !(O_TMPFILE_MASK | O_EXCL),
                );
            }
            if exists_kind == Some(2) && nofollow {
                return Err(ELOOP);
            }
            if exists_kind == Some(3) {
                if let Some(&TmpfsNode::Dev { mode: dm, rdev, .. }) = m.nodes.get(&rel) {
                    if (dm & S_IFMT) == S_IFCHR {
                        let dev_entry = match rdev {
                            0x0103 => Some(FdEntry::VirtualDevNull),
                            0x0105 => Some(FdEntry::VirtualDevZero),
                            0x0107 => Some(FdEntry::VirtualDevFull),
                            0x0109 => Some(FdEntry::VirtualDevUrandom),
                            _ => None,
                        };
                        if let Some(ent) = dev_entry {
                            drop(m);
                            return self.alloc_fd(ent, flags);
                        }
                    } else if (dm & S_IFMT) == S_IFBLK && acc == O_RDONLY {
                        drop(m);
                        return self.alloc_fd(FdEntry::VirtualDevNull, flags);
                    }
                }
                return Err(ENXIO);
            }
            if exists_kind == Some(0) || (flags & O_DIRECTORY) != 0 {
                if exists_kind != Some(0) {
                    return Err(if exists_kind.is_some() { ENOTDIR } else { ENOENT });
                }
                if wants_write || wants_create {
                    return Err(EISDIR);
                }
                self.check_landlock(&vpath, LANDLOCK_ACCESS_FS_READ_DIR)?;
                FdEntry::TmpfsDirectory {
                    mount: Arc::clone(&mount),
                    rel_path: rel,
                    virtual_path: vpath.clone(),
                    entries: None,
                    cursor: 0,
                }
            } else {
                let mut req_access = 0u64;
                if acc == O_RDONLY || acc == O_RDWR {
                    req_access |= LANDLOCK_ACCESS_FS_READ_FILE;
                }
                if wants_write {
                    req_access |= LANDLOCK_ACCESS_FS_WRITE_FILE;
                }
                if wants_create && exists_kind.is_none() {
                    req_access |= LANDLOCK_ACCESS_FS_MAKE_REG;
                }
                if wants_trunc {
                    req_access |= LANDLOCK_ACCESS_FS_TRUNCATE;
                }
                self.check_landlock(&vpath, req_access)?;
                if (wants_write || wants_create || wants_trunc) && !m.writable {
                    return Err(EROFS);
                }
                let (file_ino, data_arc, trunc_old_len) = match m.nodes.get(&rel) {
                    Some(TmpfsNode::File { ino, data, .. }) => {
                        if wants_create && (flags & O_EXCL) != 0 {
                            return Err(EEXIST);
                        }
                        let mut old_len = 0usize;
                        if wants_trunc && wants_write {
                            let mut dg = data.lock().unwrap();
                            old_len = dg.len();
                            dg.clear();
                        }
                        (*ino, Arc::clone(data), old_len)
                    }
                    Some(_) => return Err(EISDIR),
                    None => {
                        if !wants_create {
                            return Err(ENOENT);
                        }
                        m.parent_is_dir(&rel)?;
                        let ino = m.alloc_ino();
                        let now = SystemTime::now();
                        let data = Arc::new(Mutex::new(Vec::new()));
                        let fmode = created_meta
                            .map(|(_, _, fm)| fm)
                            .unwrap_or_else(|| (mode & 0o7777) & !umask);
                        m.nodes.insert(
                            rel.clone(),
                            TmpfsNode::File {
                                ino,
                                data: Arc::clone(&data),
                                mode: fmode,
                                atime: now,
                                mtime: now,
                            },
                        );
                        created_now = true;
                        (ino, data, 0)
                    }
                };
                if trunc_old_len > 0 {
                    m.adjust_used_bytes(trunc_old_len, 0);
                }
                FdEntry::TmpfsFile {
                    mount: Arc::clone(&mount),
                    rel_path: rel,
                    virtual_path: vpath.clone(),
                    ino: file_ino,
                    data: data_arc,
                    offset: 0,
                    writable: wants_write,
                    append: (flags & O_APPEND) != 0,
                }
            }
        };
        if created_now {
            if let Some((cu, cg, cm)) = created_meta {
                self.virt_owners.insert(vpath.clone(), (cu, cg));
                self.virt_modes.insert(vpath.clone(), cm);
            }
            self.emit_inotify(&vpath, IN_CREATE, 0);
        }
        self.emit_inotify(&vpath, IN_OPEN, 0);
        let fd = self.alloc_fd(entry, flags)?;
        if created_now {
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
                | FdEntry::FuseDirectory { virtual_path, .. }
                | FdEntry::TmpfsDirectory { virtual_path, .. } => virtual_path.clone(),
                _ => return Err(ENOTDIR),
            }
        };

        let in_root = (resolve & RESOLVE_IN_ROOT) != 0;
        let beneath = (resolve & RESOLVE_BENEATH) != 0;
        let no_symlinks = (resolve & RESOLVE_NO_SYMLINKS) != 0;
        let no_magiclinks = (resolve & RESOLVE_NO_MAGICLINKS) != 0;
        let nofollow = (flags & O_NOFOLLOW) != 0
            || no_symlinks
            || ((flags & O_CREAT) != 0 && (flags & O_EXCL) != 0);

        let scope_root = if in_root {
            base_dir.clone()
        } else {
            PathBuf::from("/")
        };
        let beneath_root = if beneath { Some(base_dir.as_path()) } else { None };

        let vpath = self.resolve_virtual_walk(
            &base_dir,
            raw_path,
            nofollow,
            &scope_root,
            beneath_root,
            no_symlinks,
            no_magiclinks,
            Some(proc_snap),
        )?;

        if (resolve & RESOLVE_NO_XDEV) != 0 {
            let base_is_virt = self
                .lookup_virtual_for(AT_FDCWD, &base_dir.to_string_lossy(), &base_dir, proc_snap)
                .is_some();
            let tgt_is_virt = self
                .lookup_virtual_for(dirfd, raw_path, &vpath, proc_snap)
                .is_some();
            if base_is_virt != tgt_is_virt {
                return Err(EXDEV);
            }
            let base_tmpfs = self.resolve_tmpfs_mount(&base_dir).map(|(mp, _, _)| mp);
            let tgt_tmpfs = self.resolve_tmpfs_mount(&vpath).map(|(mp, _, _)| mp);
            if base_tmpfs != tgt_tmpfs {
                return Err(EXDEV);
            }
            if base_tmpfs.is_none() {
                if let (Ok(base_anc), Ok(tgt_anc)) = (
                    self.resolve_vpath_anchored(&base_dir, false),
                    self.resolve_vpath_anchored(&vpath, nofollow),
                ) {
                    if let (Ok(bm), Ok(tm)) = (
                        sysfs::stat_beneath_root(base_anc.anchor_fd.as_fd(), &base_anc.rel, true),
                        sysfs::stat_beneath_root(
                            tgt_anc.anchor_fd.as_fd(),
                            &tgt_anc.rel,
                            !nofollow,
                        ),
                    ) {
                        if bm.dev != tm.dev {
                            return Err(EXDEV);
                        }
                    }
                }
            }
        }

        let allow_virt =
            !self.virtual_overlay_disabled || self.is_open_virtual_dirfd(dirfd, raw_path);
        self.open_resolved_vpath(vpath, flags, mode, umask, proc_snap, allow_virt, no_symlinks)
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
                if vpath == Path::new("/proc/self/exe")
                    || vpath == Path::new(&format!("/proc/{}/exe", proc_snap.pid))
                {
                    if let Some((seals, ref data)) = self.exec_memfd {
                        if wants_write {
                            return Err(hypercage_abi::errno::ETXTBSY);
                        }
                        return self.alloc_fd(
                            FdEntry::MemFd {
                                name: "crun_cloned_binary".to_string(),
                                file: None,
                                data: Arc::clone(data),
                                offset: 0,
                                seals: Arc::new(Mutex::new(seals)),
                            },
                            (flags & !O_ACCMODE) | O_RDONLY,
                        );
                    }
                }
                self.openat(AT_FDCWD, &sym, flags, proc_snap)
            }
            VirtualTarget::FdLink { fd, .. } => {
                // Reopening a `MemFd` via `/proc/self/fd/<n>` creates a fresh file description
                // at offset 0 with the requested access mode (used by `crun`/`runc` before `fexecve`).
                if let Some(FdEntry::MemFd {
                    name,
                    file,
                    data,
                    seals,
                    ..
                }) = self.fds.get(&fd).map(|s| &s.entry)
                {
                    let cur_seals = *seals.lock().unwrap();
                    if (flags & O_TRUNC) != 0 {
                        if (cur_seals & F_SEAL_SHRINK) != 0 {
                            return Err(EPERM);
                        }
                        if let Some(ref f) = file {
                            let _ = f.set_len(0);
                        }
                        data.lock().unwrap().clear();
                    }
                    // On Linux, reopen `/proc/self/fd/<host_memfd>` with the exact requested
                    // access mode (`O_RDONLY` / `O_RDWR`) so the host file description carries
                    // the matching `F_GETFL` access mode when passed across `SCM_RIGHTS`
                    // (e.g. Chromium `ReadOnlySharedMemoryRegion::Deserialize()` checking
                    // `(fcntl(fd, F_GETFL) & O_ACCMODE) == O_RDONLY`).
                    let reopened_file = if let Some(ref f) = file {
                        let acc = flags & O_ACCMODE;
                        let want_read = acc != O_WRONLY;
                        let want_write = acc == O_WRONLY || acc == O_RDWR;
                        #[cfg(target_os = "linux")]
                        let maybe_reopened = std::fs::OpenOptions::new()
                            .read(want_read)
                            .write(want_write)
                            .open(format!("/proc/self/fd/{}", f.as_raw_fd()))
                            .ok()
                            .map(Arc::new);
                        #[cfg(not(target_os = "linux"))]
                        let maybe_reopened: Option<Arc<std::fs::File>> = {
                            let _ = (want_read, want_write);
                            None
                        };
                        Some(maybe_reopened.unwrap_or_else(|| Arc::clone(f)))
                    } else {
                        None
                    };
                    let entry = FdEntry::MemFd {
                        name: name.clone(),
                        file: reopened_file,
                        data: Arc::clone(data),
                        offset: 0,
                        seals: Arc::clone(seals),
                    };
                    return self.alloc_fd(entry, flags);
                }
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
                    let anchored = self.resolve_vpath_anchored(&orig_vpath, false)?;
                    if (flags & O_PATH) != 0 {
                        #[cfg(target_os = "linux")]
                        let path_fd = sysfs::open_beneath_root(
                            anchored.anchor_fd.as_fd(),
                            &anchored.rel,
                            sysfs::O_PATH
                                | if (flags & O_NOFOLLOW) != 0 {
                                    sysfs::O_NOFOLLOW
                                } else {
                                    0
                                }
                                | sysfs::O_CLOEXEC,
                            0,
                            false,
                        )
                        .ok()
                        .map(Arc::new);
                        #[cfg(not(target_os = "linux"))]
                        let path_fd: Option<Arc<OwnedFd>> = None;
                        return self.alloc_fd(
                            FdEntry::PathOnly {
                                virtual_path: orig_vpath,
                                host_path,
                                path_fd,
                                nofollow: (flags & O_NOFOLLOW) != 0,
                            },
                            flags,
                        );
                    }
                    let is_dir = sysfs::stat_beneath_root(
                        anchored.anchor_fd.as_fd(),
                        &anchored.rel,
                        true,
                    )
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
                        let dir_fd = sysfs::open_beneath_root(
                            anchored.anchor_fd.as_fd(),
                            &anchored.rel,
                            sysfs::O_RDONLY | sysfs::O_DIRECTORY | sysfs::O_CLOEXEC,
                            0,
                            false,
                        )
                        .ok()
                        .map(Arc::new);
                        return self.alloc_fd(
                            FdEntry::Directory {
                                virtual_path: orig_vpath,
                                host_path,
                                dir_fd,
                                entries: None,
                                cursor: 0,
                            },
                            flags,
                        );
                    }
                    let mount_writable = anchored.writable;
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
                    if !matches!(acc, O_RDONLY | O_WRONLY | O_RDWR) {
                        return Err(EINVAL);
                    }
                    let mut hflags = acc | sysfs::O_CLOEXEC;
                    if (flags & O_APPEND) != 0 {
                        hflags |= sysfs::O_APPEND;
                    }
                    if wants_trunc {
                        hflags |= sysfs::O_TRUNC;
                    }
                    if (flags & O_NONBLOCK) != 0 {
                        hflags |= sysfs::O_NONBLOCK;
                    }
                    let owned_fd = sysfs::open_beneath_root(
                        anchored.anchor_fd.as_fd(),
                        &anchored.rel,
                        hflags,
                        0,
                        false,
                    )?;
                    let file = File::from(owned_fd);
                    return self.alloc_fd(
                        FdEntry::RegularFile {
                            file: Arc::new(file),
                            virtual_path: orig_vpath,
                            host_path,
                            writable: wants_write,
                            inode_key: Arc::new(OnceLock::new()),
                            ofd_id: InProcessPosixLockTable::next_ofd_id(),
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
                static NEXT_PROC_DIR_INO: AtomicU64 = AtomicU64::new(0x10_0000);
                let proc_pid_exited = vpath
                    .to_str()
                    .and_then(|s| s.strip_prefix("/proc/"))
                    .filter(|rest| !rest.contains('/'))
                    .and_then(|rest| rest.parse::<i32>().ok())
                    .and_then(|pid| {
                        let flag = self.virt.known_children.lock().unwrap().get(&pid).cloned()?;
                        let ino = NEXT_PROC_DIR_INO.fetch_add(1, Ordering::Relaxed);
                        Some((flag, ino))
                    });
                self.alloc_fd(
                    FdEntry::VirtualDirectory {
                        virtual_path: vpath,
                        entries,
                        cursor: 0,
                        proc_pid_exited,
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
            VirtualTarget::WritableProc(kind) => {
                if (flags & O_DIRECTORY) != 0 {
                    return Err(ENOTDIR);
                }
                if wants_write
                    && matches!(
                        kind,
                        ProcWritableKind::EtcHostid
                            | ProcWritableKind::EtcLocaltime
                            | ProcWritableKind::VmMaxMapCount
                            | ProcWritableKind::VmNrHugepages
                            | ProcWritableKind::VmCompactMemory
                            | ProcWritableKind::ShmMax
                            | ProcWritableKind::KeysGcDelay
                            | ProcWritableKind::KeysRootMaxkeys
                            | ProcWritableKind::KeysMaxkeys
                            | ProcWritableKind::KeysRootMaxbytes
                            | ProcWritableKind::KeysMaxbytes
                    )
                {
                    let creds = self.current_vfs_creds();
                    if creds.fsuid != 0
                        && (creds.cap_effective & (1u64 << 1)) == 0
                        && (creds.cap_effective & (1u64 << 21)) == 0
                    {
                        return Err(EACCES);
                    }
                }
                self.check_landlock(&vpath, req_rw)?;
                self.alloc_fd(
                    FdEntry::VirtualProcWritable {
                        kind,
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
            VirtualTarget::DevLoopControl => {
                self.check_landlock(&vpath, req_rw)?;
                self.alloc_fd(FdEntry::VirtualDevLoopControl, flags)
            }
            VirtualTarget::DevUserfaultFd => {
                self.check_landlock(&vpath, req_rw)?;
                self.alloc_fd(FdEntry::VirtualDevUserfaultFd, flags)
            }
            VirtualTarget::DevLoop(idx) => {
                self.check_landlock(&vpath, req_rw)?;
                self.alloc_fd(FdEntry::VirtualDevLoop(idx), flags)
            }
            VirtualTarget::DevPtmx => {
                self.check_landlock(&vpath, req_rw)?;
                let idx = (0u8..16)
                    .find(|i| {
                        !self.fds.values().any(|s| {
                            matches!(s.entry, FdEntry::VirtualDevPty { idx: p, .. } if p == *i)
                        })
                    })
                    .unwrap_or_else(|| (self.next_rand_u64() % 16) as u8);
                let (master_end, slave_end) =
                    if let Ok((s0, s1)) = std::os::unix::net::UnixStream::pair() {
                        (
                            UnixSocketEnd::from_host_stream_typed(
                                s0,
                                false,
                                Arc::clone(&self.event_bus),
                            ),
                            UnixSocketEnd::from_host_stream_typed(
                                s1,
                                false,
                                Arc::clone(&self.event_bus),
                            ),
                        )
                    } else {
                        create_unix_socketpair_typed(false, false, Arc::clone(&self.event_bus))
                    };
                let state = Arc::new(Mutex::new(VirtualPtyState::default_linux(true)));
                self.ptys.insert(
                    idx,
                    VirtualPtyEntry {
                        state: Arc::clone(&state),
                        pending_slave: Arc::new(Mutex::new(Some(slave_end))),
                    },
                );
                self.alloc_fd(
                    FdEntry::VirtualDevPty {
                        idx,
                        is_master: true,
                        state,
                        end: master_end,
                    },
                    flags,
                )
            }
            VirtualTarget::DevPts(idx) => {
                self.check_landlock(&vpath, req_rw)?;
                let existing_open_slave = self.fds.values().find_map(|s| match &s.entry {
                    FdEntry::VirtualDevPty {
                        idx: p,
                        is_master: false,
                        state,
                        end,
                    } if *p == idx => Some((Arc::clone(state), end.try_clone())),
                    _ => None,
                });
                let (state, slave_end) = if let Some(pair) = existing_open_slave {
                    pair
                } else if let Some(entry) = self.ptys.get_mut(&idx) {
                    let st = Arc::clone(&entry.state);
                    let end = if let Some(s) = entry.pending_slave.lock().unwrap().take() {
                        s
                    } else if let Ok((s0, _s1)) = std::os::unix::net::UnixStream::pair() {
                        UnixSocketEnd::from_host_stream_typed(
                            s0,
                            false,
                            Arc::clone(&self.event_bus),
                        )
                    } else {
                        create_unix_socketpair_typed(false, false, Arc::clone(&self.event_bus)).1
                    };
                    (st, end)
                } else {
                    let (_master_end, slave_end) =
                        if let Ok((s0, s1)) = std::os::unix::net::UnixStream::pair() {
                            (
                                UnixSocketEnd::from_host_stream_typed(
                                    s0,
                                    false,
                                    Arc::clone(&self.event_bus),
                                ),
                                UnixSocketEnd::from_host_stream_typed(
                                    s1,
                                    false,
                                    Arc::clone(&self.event_bus),
                                ),
                            )
                        } else {
                            create_unix_socketpair_typed(false, false, Arc::clone(&self.event_bus))
                        };
                    let st = Arc::new(Mutex::new(VirtualPtyState::default_linux(false)));
                    self.ptys.insert(
                        idx,
                        VirtualPtyEntry {
                            state: Arc::clone(&st),
                            pending_slave: Arc::new(Mutex::new(None)),
                        },
                    );
                    (st, slave_end)
                };
                self.alloc_fd(
                    FdEntry::VirtualDevPty {
                        idx,
                        is_master: false,
                        state,
                        end: slave_end,
                    },
                    flags,
                )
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
        if wants_write || wants_trunc {
            let fl = self.inode_flags_for(&vpath);
            if (fl & FS_IMMUTABLE_FL) != 0 {
                return Err(EPERM);
            }
            if (fl & FS_APPEND_FL) != 0 && (wants_trunc || (flags & O_APPEND) == 0) {
                return Err(EPERM);
            }
        }

        if (flags & O_PATH) != 0 {
            let _ = vfs.lookup_path(rel).map_err(|e| e.to_errno())?;
            return self.alloc_fd(
                FdEntry::PathOnly {
                    virtual_path: vpath.clone(),
                    host_path: vpath,
                    path_fd: None,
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
            if let Some((entry, h)) = created {
                if wants_trunc && wants_write && (entry.attr.mode & 0o170000) != 0o040000 {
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
            if let Some((entry, h)) = opened_atomic {
                if wants_trunc && wants_write && (entry.attr.mode & 0o170000) != 0o040000 {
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
                inode_key,
                ofd_id,
            } => {
                // Release POSIX locks and OFD/flock entries held on this file/fd.
                if self.has_posix_locks {
                    let cached_key = inode_key.get().copied().or_else(|| {
                        let m = file.metadata().ok()?;
                        let k = (m.dev(), m.ino());
                        let _ = inode_key.set(k);
                        Some(k)
                    });
                    let ofd_still_open = self.fds.values().any(|s| {
                        matches!(&s.entry, FdEntry::RegularFile { ofd_id: other, .. } if *other == ofd_id)
                    });
                    let other_vm_holds_inode = cached_key
                        .map(|k| {
                            let tbl = InProcessPosixLockTable::global();
                            let mut other = tbl.release_owner_inode(self.vm_lock_owner_id, k);
                            if !ofd_still_open {
                                other = tbl.release_owner_inode(ofd_id, k) || other;
                            }
                            other
                        })
                        .unwrap_or(false);
                    if !other_vm_holds_inode {
                        if let Some(ref backend) = self.host_lock_backend {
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
                    }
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
            FdEntry::TmpfsFile {
                virtual_path,
                writable,
                ..
            } => {
                let ofd_owner = 0x8000_0000_0000_0000u64 | (fd as u32 as u64);
                if let Some(locks) = self.posix_locks.get_mut(&virtual_path) {
                    locks.retain(|l| {
                        l.owner_id != ofd_owner && (l.owner_id & 0x8000_0000_0000_0000) != 0
                    });
                    if locks.is_empty() {
                        self.posix_locks.remove(&virtual_path);
                    }
                }
                if let Some(flocks) = self.flock_locks.get_mut(&virtual_path) {
                    flocks.retain(|l| l.fd != fd);
                    if flocks.is_empty() {
                        self.flock_locks.remove(&virtual_path);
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
                    let wake = net.router.lock().unwrap().close_with_wake(*sock_id).ok().flatten();
                    if let Some(peer) = wake {
                        net.wake_sock(peer);
                    } else {
                        net.wake_all();
                    }
                }
            }
            FdEntry::VirtualDevPty { idx, is_master, .. } => {
                // If the last master FD for this PTY closed, drop any unclaimed `pending_slave`
                // so the slave socketpair end does not linger in `self.ptys`.
                let any_remaining = self.fds.values().any(|s| {
                    matches!(s.entry, FdEntry::VirtualDevPty { idx: p, .. } if p == idx)
                });
                if !any_remaining {
                    self.ptys.remove(&idx);
                } else if is_master {
                    let any_master = self.fds.values().any(|s| {
                        matches!(
                            s.entry,
                            FdEntry::VirtualDevPty {
                                idx: p,
                                is_master: true,
                                ..
                            } if p == idx
                        )
                    });
                    if !any_master {
                        if let Some(entry) = self.ptys.get(&idx) {
                            let _ = entry.pending_slave.lock().unwrap().take();
                        }
                    }
                }
                self.event_bus.notify();
            }
            FdEntry::IoUring(ring) if Arc::strong_count(&ring) == 1 => {
                removed_ring = Some(ring);
            }
            FdEntry::UserfaultFd(u) => {
                u.on_close();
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
            FdEntry::PipeRead(r) => Ok(UringFdHandle::PipeRead {
                reader: r.try_clone(),
                nonblocking: (slot.status_flags & O_NONBLOCK) != 0,
            }),
            FdEntry::PipeWrite(w) => Ok(UringFdHandle::PipeWrite {
                writer: w.try_clone(),
                nonblocking: (slot.status_flags & O_NONBLOCK) != 0,
            }),
            FdEntry::EventFd(_)
            | FdEntry::TimerFd(_)
            | FdEntry::SignalFd(_)
            | FdEntry::UnixSocket(_)
            | FdEntry::Inotify(_)
            | FdEntry::UserfaultFd(_)
            | FdEntry::Epoll(_)
            | FdEntry::PidFd(_) => Ok(UringFdHandle::VirtualPollable),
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
                const F_SEAL_EXEC: u32 = 0x0020;
                let valid = F_SEAL_SEAL
                    | F_SEAL_SHRINK
                    | F_SEAL_GROW
                    | F_SEAL_WRITE
                    | F_SEAL_FUTURE_WRITE
                    | F_SEAL_EXEC;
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
                let (new_sz, target_ino) = match &slot.entry {
                    FdEntry::PipeRead(r) => (r.set_pipe_size(arg)?, r.ino()),
                    FdEntry::PipeWrite(w) => (w.set_pipe_size(arg)?, w.ino()),
                    _ => return Err(EBADF),
                };
                if let Some(ref backend) = self.host_lock_backend {
                    for s in self.fds.values() {
                        match &s.entry {
                            FdEntry::PipeRead(r) if r.ino() == target_ino => {
                                if let Some(rfd) = r.os_raw_fd() {
                                    backend.tune_pipe_fds(rfd, rfd, new_sz);
                                }
                            }
                            FdEntry::PipeWrite(w) if w.ino() == target_ino => {
                                if let Some(wfd) = w.os_raw_fd() {
                                    backend.tune_pipe_fds(wfd, wfd, new_sz);
                                }
                            }
                            _ => {}
                        }
                    }
                }
                Ok(new_sz as i64)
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
                let ltype = arg as i16;
                if !matches!(ltype, F_RDLCK | F_WRLCK | F_UNLCK) {
                    return Err(EINVAL);
                }
                enum LeaseTarget {
                    Host(PathBuf, bool),
                    Tmpfs(Arc<Mutex<TmpfsMount>>, PathBuf, bool),
                }
                let target = match &self.fds.get(&fd).ok_or(EBADF)?.entry {
                    FdEntry::RegularFile {
                        host_path,
                        writable,
                        ..
                    } => LeaseTarget::Host(host_path.clone(), *writable),
                    FdEntry::TmpfsFile {
                        mount,
                        rel_path,
                        writable,
                        ..
                    } => LeaseTarget::Tmpfs(Arc::clone(mount), rel_path.clone(), *writable),
                    _ => return Err(EINVAL),
                };
                let (cur_lease, cur_breaking, cur_wants_write) = {
                    let s = self.fds.get(&fd).ok_or(EBADF)?;
                    (s.lease, s.lease_breaking, s.lease_break_wants_write)
                };
                if ltype == F_RDLCK && cur_lease == F_WRLCK && cur_breaking {
                    if cur_wants_write {
                        // Cannot downgrade F_WRLCK to F_RDLCK when the breaking open/truncate
                        // requires write access (`fcntl33`).
                        return Err(EAGAIN);
                    }
                    let slot = self.fds.get_mut(&fd).ok_or(EBADF)?;
                    slot.lease = F_RDLCK;
                    slot.lease_breaking = false;
                    slot.lease_break_wants_write = false;
                    slot.lease_break_started = None;
                    return Ok(0);
                }
                match &target {
                    LeaseTarget::Host(hp, w) => {
                        if ltype == F_RDLCK && *w {
                            return Err(EAGAIN);
                        }
                        if ltype == F_WRLCK {
                            let has_other = self.fds.iter().any(|(&k, s)| {
                                k != fd
                                    && matches!(
                                        &s.entry,
                                        FdEntry::RegularFile { host_path, .. } if host_path == hp
                                    )
                            });
                            if has_other {
                                return Err(EAGAIN);
                            }
                        } else if ltype == F_RDLCK {
                            let has_other_writer = self.fds.iter().any(|(&k, s)| {
                                k != fd
                                    && matches!(
                                        &s.entry,
                                        FdEntry::RegularFile {
                                            host_path,
                                            writable: true,
                                            ..
                                        } if host_path == hp
                                    )
                            });
                            if has_other_writer {
                                return Err(EAGAIN);
                            }
                        }
                    }
                    LeaseTarget::Tmpfs(m, rel, w) => {
                        if ltype == F_RDLCK && *w {
                            return Err(EAGAIN);
                        }
                        if ltype == F_WRLCK {
                            let has_other = self.fds.iter().any(|(&k, s)| {
                                k != fd
                                    && matches!(
                                        &s.entry,
                                        FdEntry::TmpfsFile {
                                            mount,
                                            rel_path,
                                            ..
                                        } if Arc::ptr_eq(mount, m) && rel_path == rel
                                    )
                            });
                            if has_other {
                                return Err(EAGAIN);
                            }
                        }
                    }
                }
                let slot = self.fds.get_mut(&fd).ok_or(EBADF)?;
                slot.lease = ltype;
                if ltype == F_UNLCK {
                    slot.lease_breaking = false;
                    slot.lease_break_wants_write = false;
                    slot.lease_break_started = None;
                }
                Ok(0)
            }
            F_GETLEASE => {
                let slot = self.fds.get(&fd).ok_or(EBADF)?;
                Ok(i64::from(slot.lease))
            }
            F_SETOWN => {
                let slot = self.fds.get_mut(&fd).ok_or(EBADF)?;
                let pid = arg as i32;
                if pid < 0 {
                    slot.owner_type = 2; // F_OWNER_PGRP
                    slot.owner_pid = pid.wrapping_neg();
                } else {
                    slot.owner_type = 1; // F_OWNER_PID
                    slot.owner_pid = pid;
                }
                Ok(0)
            }
            F_GETOWN => {
                let slot = self.fds.get(&fd).ok_or(EBADF)?;
                let v = if slot.owner_type == 2 {
                    -slot.owner_pid
                } else {
                    slot.owner_pid
                };
                Ok(i64::from(v))
            }
            F_SETSIG => {
                let sig = arg as i32;
                if !(0..=64).contains(&sig) {
                    return Err(EINVAL);
                }
                let slot = self.fds.get_mut(&fd).ok_or(EBADF)?;
                slot.sig = sig;
                Ok(0)
            }
            F_GETSIG => {
                let slot = self.fds.get(&fd).ok_or(EBADF)?;
                Ok(i64::from(slot.sig))
            }
            F_NOTIFY => {
                let mask = arg as u32;
                let valid = DN_ACCESS
                    | DN_MODIFY
                    | DN_CREATE
                    | DN_DELETE
                    | DN_RENAME
                    | DN_ATTRIB
                    | DN_MULTISHOT;
                if (mask & !valid) != 0 {
                    return Err(EINVAL);
                }
                let slot = self.fds.get_mut(&fd).ok_or(EBADF)?;
                if !matches!(
                    slot.entry,
                    FdEntry::Directory { .. }
                        | FdEntry::TmpfsDirectory { .. }
                        | FdEntry::VirtualDirectory { .. }
                        | FdEntry::FuseDirectory { .. }
                ) {
                    return Err(ENOTDIR);
                }
                slot.dnotify_mask = mask;
                Ok(0)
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
            FdEntry::TmpfsFile {
                virtual_path,
                data,
                offset,
                writable,
                ..
            } => (
                virtual_path.clone(),
                *offset,
                data.lock().unwrap().len() as u64,
                *writable,
            ),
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
        let op = operation & !LOCK_NB;
        if !matches!(op, LOCK_SH | LOCK_EX | LOCK_UN) {
            let _ = self.fds.get(&fd).ok_or(EBADF)?;
            return Err(EINVAL);
        }
        let host_path = match &self.fds.get(&fd).ok_or(EBADF)?.entry {
            FdEntry::RegularFile { host_path, .. } | FdEntry::Directory { host_path, .. } => {
                host_path.clone()
            }
            FdEntry::FuseFile { virtual_path, .. }
            | FdEntry::FuseDirectory { virtual_path, .. }
            | FdEntry::TmpfsFile { virtual_path, .. }
            | FdEntry::TmpfsDirectory { virtual_path, .. } => virtual_path.clone(),
            FdEntry::PathOnly { .. } => return Err(EBADF),
            _ => return Ok(()),
        };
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
            FdEntry::VirtualDevPty { end, .. } => {
                Ok(end.readable_bytes().min(i32::MAX as usize) as i32)
            }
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

    pub fn set_async_flag(&mut self, fd: i32, enabled: bool) -> Result<(), i32> {
        let slot = self.fds.get_mut(&fd).ok_or(EBADF)?;
        if enabled {
            slot.status_flags |= O_ASYNC;
        } else {
            slot.status_flags &= !O_ASYNC;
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
        if let Some(FdSlot {
            entry: FdEntry::VirtualProcWritable { kind, .. },
            ..
        }) = self.fds.get(&fd)
        {
            let kind = *kind;
            let data = self.virt.read_writable_proc_bytes(kind);
            let Some(FdSlot {
                entry: FdEntry::VirtualProcWritable { cursor, .. },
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
        let mount_flags_for_fd = self
            .fds
            .get(&fd)
            .and_then(|s| match &s.entry {
                FdEntry::RegularFile { virtual_path, .. } => {
                    Some(self.effective_mount_flags(virtual_path))
                }
                _ => None,
            })
            .unwrap_or(0);
        let mut accessed_path: Option<PathBuf> = None;
        let res = {
            let slot = self.fds.get_mut(&fd).ok_or(EBADF)?;
            let is_noatime =
                (slot.status_flags & 0o100_0000) != 0 || (mount_flags_for_fd & MS_NOATIME) != 0;
            let is_strictatime = !is_noatime && (mount_flags_for_fd & MS_STRICTATIME) != 0;
            match &mut slot.entry {
                FdEntry::Stdin => match stdio_mode {
                    StdioMode::InheritHost => {
                        io::stdin().read(buf).map_err(|e| errno::from_io_error(&e))
                    }
                    StdioMode::Capture => Ok(0),
                },
                FdEntry::RegularFile {
                    file, virtual_path, ..
                } => {
                    let prev_atime = if is_noatime {
                        file.metadata().ok().and_then(|m| m.accessed().ok())
                    } else {
                        None
                    };
                    let r = (&**file).read(buf).map_err(|e| errno::from_io_error(&e));
                    if let Some(at) = prev_atime {
                        let _ = file.set_times(FileTimes::new().set_accessed(at));
                    } else if is_strictatime || (mount_flags_for_fd & MS_NODIRATIME) != 0 {
                        let _ = file.set_times(FileTimes::new().set_accessed(SystemTime::now()));
                    }
                    if r.is_ok() {
                        accessed_path = Some(virtual_path.clone());
                    }
                    r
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
                FdEntry::TmpfsFile {
                    data,
                    offset,
                    virtual_path,
                    ..
                } => {
                    let g = data.lock().unwrap();
                    let off = (*offset as usize).min(g.len());
                    let n = (g.len() - off).min(buf.len());
                    buf[..n].copy_from_slice(&g[off..off + n]);
                    *offset = offset.saturating_add(n as u64);
                    accessed_path = Some(virtual_path.clone());
                    Ok(n)
                }
                FdEntry::Directory { .. }
                | FdEntry::VirtualDirectory { .. }
                | FdEntry::FuseDirectory { .. }
                | FdEntry::TmpfsDirectory { .. } => Err(EISDIR),
                _ => Err(EBADF),
            }
        };
        if let Some(vp) = accessed_path {
            self.emit_inotify(&vp, IN_ACCESS, 0);
        }
        res
    }

    pub fn write(&mut self, fd: i32, data: &[u8], cap_effective: u64) -> Result<usize, i32> {
        if let Some(FdSlot {
            entry: FdEntry::VirtualProcWritable { kind, writable, .. },
            ..
        }) = self.fds.get(&fd)
        {
            if !*writable {
                return Err(EBADF);
            }
            let kind = *kind;
            return self.virt.write_writable_proc(kind, data, cap_effective);
        }

        if let Some(FdSlot {
            entry: FdEntry::VirtSocket { sock_id, .. },
            ..
        }) = self.fds.get(&fd)
        {
            let sid = **sock_id;
            let net = self.virt_net.as_ref().ok_or(EBADF)?;
            let (n, wake) = net.router.lock().unwrap().sendto_with_wake(sid, data, None)?;
            if let Some(peer) = wake {
                net.wake_sock(peer);
            } else {
                net.wake_all();
            }
            return Ok(n);
        }

        let stdio_mode = self.stdio_mode;
        let mut modified_path: Option<PathBuf> = None;
        let mut quota_charge: Option<(PathBuf, usize)> = None;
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
                let quota_info = if !self.tmpfs_quota.is_empty() && !data.is_empty() {
                    let cur_len = file.metadata().map(|m| m.len()).unwrap_or(0);
                    let cur_pos = (&**file).stream_position().unwrap_or(cur_len);
                    let end_pos = cur_pos.saturating_add(data.len() as u64);
                    let grow = end_pos.saturating_sub(cur_len) as usize;
                    let charge = data.len().min(grow);
                    Some((virtual_path.clone(), charge))
                } else {
                    None
                };
                if let Some((ref vp, charge)) = quota_info {
                    if charge > 0 {
                        let mp = self
                            .tmpfs_quota
                            .keys()
                            .filter(|m| vp.as_path() == m.as_path() || vp.starts_with(m))
                            .max_by_key(|m| m.as_os_str().len());
                        if let Some(mp) = mp {
                            if let Some(&(used, limit)) = self.tmpfs_quota.get(mp) {
                                if used.saturating_add(charge) > limit {
                                    return Err(ENOSPC);
                                }
                            }
                        }
                    }
                }
                let n = (&**file).write(data).map_err(|e| errno::from_io_error(&e))?;
                if n > 0 {
                    let vp_clone = virtual_path.clone();
                    if let Some((_, charge)) = quota_info {
                        quota_charge = Some((vp_clone.clone(), charge.min(n)));
                    }
                    modified_path = Some(vp_clone);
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
            FdEntry::TmpfsFile {
                mount,
                rel_path,
                virtual_path,
                data: mem_buf,
                offset,
                writable,
                append,
                ..
            } => {
                if !*writable {
                    return Err(EBADF);
                }
                let mut m = mount.lock().unwrap();
                if !m.writable {
                    return Err(EROFS);
                }
                let mut g = mem_buf.lock().unwrap();
                if *append {
                    *offset = g.len() as u64;
                }
                let start = *offset as usize;
                let end = start.saturating_add(data.len());
                let old_len = g.len();
                if end > old_len {
                    let grow = end - old_len;
                    m.check_grow_capacity(grow)?;
                    g.resize(end, 0);
                    m.adjust_used_bytes(old_len, end);
                }
                g[start..end].copy_from_slice(data);
                *offset = end as u64;
                drop(g);
                if let Some(TmpfsNode::File { mtime, .. }) = m.nodes.get_mut(rel_path) {
                    *mtime = SystemTime::now();
                }
                drop(m);
                let vp_clone = virtual_path.clone();
                if let Some(holes) = self.punched_holes.get_mut(&vp_clone) {
                    holes.retain(|&(hs, he)| he <= start as u64 || hs >= end as u64);
                }
                if !data.is_empty() {
                    modified_path = Some(vp_clone);
                }
                Ok(data.len())
            }
            FdEntry::VirtualDevNull
            | FdEntry::VirtualDevZero
            | FdEntry::VirtualDevUrandom
            | FdEntry::VirtualDevLoopControl
            | FdEntry::VirtualDevLoop(_) => Ok(data.len()),
            FdEntry::VirtualDevUserfaultFd => Err(EINVAL),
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
        if let Some((qvp, qbytes)) = quota_charge {
            let _ = self.charge_tmpfs_quota(&qvp, qbytes);
        }
        if let Some(vp) = modified_path {
            self.emit_inotify(&vp, IN_MODIFY, 0);
        }
        res
    }

    pub fn lseek(&mut self, fd: i32, offset: i64, whence: i32) -> Result<u64, i32> {
        let is_data_hole = matches!(whence, SEEK_DATA | SEEK_HOLE);
        let pos = match whence {
            SEEK_SET => {
                if offset < 0 {
                    return Err(EINVAL);
                }
                SeekFrom::Start(offset as u64)
            }
            SEEK_CUR => SeekFrom::Current(offset),
            SEEK_END => SeekFrom::End(offset),
            SEEK_DATA | SEEK_HOLE => SeekFrom::Start(0),
            _ => return Err(EINVAL),
        };
        let proc_writable_len = match self.fds.get(&fd).map(|s| &s.entry) {
            Some(FdEntry::VirtualProcWritable { kind, .. }) => {
                self.virt.read_writable_proc_bytes(*kind).len() as i64
            }
            _ => 0,
        };
        let punched_for_fd = match self.fds.get(&fd).map(|s| &s.entry) {
            Some(FdEntry::RegularFile { host_path, .. }) => {
                self.punched_holes.get(host_path).cloned()
            }
            Some(FdEntry::TmpfsFile { virtual_path, .. }) => {
                self.punched_holes.get(virtual_path).cloned()
            }
            _ => None,
        };
        match &mut self.fds.get_mut(&fd).ok_or(EBADF)?.entry {
            FdEntry::RegularFile { file, .. } => {
                if is_data_hole {
                    let has_virtual_holes = punched_for_fd
                        .as_ref()
                        .is_some_and(|h| !h.is_empty());
                    if !has_virtual_holes {
                        if let Some(ref backend) = self.host_lock_backend {
                            if let Some(res) = backend.lseek_data_hole(file, offset, whence) {
                                return res;
                            }
                        }
                    }
                    let len = file.metadata().map_err(|e| errno::from_io_error(&e))?.len() as i64;
                    let target = if whence == SEEK_HOLE {
                        if offset < 0 || offset >= len {
                            return Err(ENXIO);
                        }
                        let off_u = offset as u64;
                        let mut found = len as u64;
                        if let Some(ref holes) = punched_for_fd {
                            for &(hs, he) in holes {
                                if he > off_u {
                                    found = found.min(hs.max(off_u));
                                }
                            }
                        }
                        found
                    } else if whence == SEEK_DATA {
                        if offset < 0 || offset >= len {
                            return Err(ENXIO);
                        }
                        let mut cur_u = offset as u64;
                        if let Some(ref holes) = punched_for_fd {
                            let mut changed = true;
                            while changed {
                                changed = false;
                                for &(hs, he) in holes {
                                    if cur_u >= hs && cur_u < he {
                                        cur_u = he;
                                        changed = true;
                                    }
                                }
                            }
                        }
                        if cur_u >= len as u64 {
                            return Err(ENXIO);
                        }
                        cur_u
                    } else {
                        seek_cursor(0, len, offset, whence)?
                    };
                    (&**file)
                        .seek(SeekFrom::Start(target))
                        .map_err(|e| errno::from_io_error(&e))
                } else {
                    (&**file).seek(pos).map_err(|e| errno::from_io_error(&e))
                }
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
            FdEntry::VirtualProcWritable { cursor, .. } => {
                let new_pos = seek_cursor(*cursor as i64, proc_writable_len, offset, whence)?;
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
            FdEntry::TmpfsFile {
                data, offset: cur, ..
            } => {
                let len = data.lock().unwrap().len() as i64;
                let new_pos = if whence == SEEK_HOLE {
                    if offset < 0 || offset >= len {
                        return Err(ENXIO);
                    }
                    let off_u = offset as u64;
                    let mut found = len as u64;
                    if let Some(ref holes) = punched_for_fd {
                        for &(hs, he) in holes {
                            if he > off_u {
                                found = found.min(hs.max(off_u));
                            }
                        }
                    }
                    found
                } else if whence == SEEK_DATA {
                    if offset < 0 || offset >= len {
                        return Err(ENXIO);
                    }
                    let mut cur_u = offset as u64;
                    if let Some(ref holes) = punched_for_fd {
                        let mut changed = true;
                        while changed {
                            changed = false;
                            for &(hs, he) in holes {
                                if cur_u >= hs && cur_u < he {
                                    cur_u = he;
                                    changed = true;
                                }
                            }
                        }
                    }
                    if cur_u >= len as u64 {
                        return Err(ENXIO);
                    }
                    cur_u
                } else {
                    seek_cursor(*cur as i64, len, offset, whence)?
                };
                *cur = new_pos;
                Ok(new_pos)
            }
            FdEntry::VirtualDevNull
            | FdEntry::VirtualDevZero
            | FdEntry::VirtualDevUrandom
            | FdEntry::VirtualDevFull
            | FdEntry::VirtualDevLoopControl
            | FdEntry::VirtualDevLoop(_)
            | FdEntry::VirtualDevUserfaultFd
            | FdEntry::VirtualDevPty { .. } => Ok(0),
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
            | FdEntry::UserfaultFd(_)
            | FdEntry::FsContext(_)
            | FdEntry::MountTree(_)
            | FdEntry::Epoll(_)
            | FdEntry::PidFd(_) => Err(ESPIPE),
            _ => Err(EBADF),
        }
    }

    /// Return true if `fd` refers to a `tmpfs` file (pure-Rust `TmpfsMount` or ephemeral
    /// `shared_tmpfs_paths` mount) or `memfd` (which do not support Linux `RWF_NOWAIT`
    /// non-blocking positional I/O: real Linux returns `-EOPNOTSUPP`).
    pub fn fd_is_tmpfs_or_memfd(&self, fd: i32) -> bool {
        match self.fds.get(&fd).map(|s| &s.entry) {
            Some(FdEntry::TmpfsFile { .. } | FdEntry::MemFd { .. }) => true,
            Some(FdEntry::RegularFile { virtual_path, .. }) => {
                self.shared_tmpfs_paths
                    .iter()
                    .any(|mp| virtual_path.starts_with(mp))
            }
            _ => false,
        }
    }

    /// Return the configured virtual `/proc/sys/kernel/core_pattern` (empty when unset).
    pub fn core_pattern(&self) -> String {
        self.virt.core_pattern.clone()
    }

    pub fn read_file_at(&mut self, fd: i32, offset: u64, len: usize) -> Result<Vec<u8>, i32> {
        let mut buf = vec![0u8; len];
        let n = self.read_file_at_into(fd, offset, &mut buf)?;
        buf.truncate(n);
        Ok(buf)
    }

    /// Zero-allocation positional read into a caller-supplied buffer (used by
    /// hot-path `pread64` with a 4 KiB stack scratch buffer).
    pub fn read_file_at_into(
        &mut self,
        fd: i32,
        offset: u64,
        dst: &mut [u8],
    ) -> Result<usize, i32> {
        let slot = self.fds.get_mut(&fd).ok_or(EBADF)?;
        if (slot.status_flags & O_PATH) != 0 || (slot.status_flags & O_ACCMODE) == O_WRONLY {
            return Err(EBADF);
        }
        let len = dst.len();
        match &mut slot.entry {
            FdEntry::RegularFile { file, .. } => {
                use std::os::unix::fs::FileExt;
                let file_len = file.metadata().map(|m| m.len()).unwrap_or(u64::MAX);
                let avail = file_len.saturating_sub(offset) as usize;
                let to_read = len.min(avail);
                let mut total = 0usize;
                while total < to_read {
                    match file.read_at(&mut dst[total..to_read], offset.saturating_add(total as u64)) {
                        Ok(0) => break,
                        Ok(n) => total += n,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e) => return Err(errno::from_io_error(&e)),
                    }
                }
                Ok(total)
            }
            FdEntry::FuseFile { vfs, handle, .. } => {
                let guard = handle.lock().unwrap();
                let h = guard.as_ref().ok_or(EBADF)?;
                let req_len = len.min(u32::MAX as usize) as u32;
                let data = vfs.read(h, offset, req_len).map_err(|e| e.to_errno())?;
                let n = data.len().min(len);
                dst[..n].copy_from_slice(&data[..n]);
                Ok(n)
            }
            FdEntry::VirtualReadOnly { content, .. } => {
                let start = (offset as usize).min(content.len());
                let end = start.saturating_add(len).min(content.len());
                let n = end - start;
                dst[..n].copy_from_slice(&content[start..end]);
                Ok(n)
            }
            FdEntry::MemFd { file, data, .. } => {
                if let Some(ref f) = file {
                    let file_len = f.metadata().map(|m| m.len()).unwrap_or(0);
                    let avail = file_len.saturating_sub(offset) as usize;
                    let to_read = len.min(avail);
                    let mut total = 0usize;
                    while total < to_read {
                        match f.read_at(&mut dst[total..to_read], offset.saturating_add(total as u64)) {
                            Ok(0) => break,
                            Ok(n) => total += n,
                            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                            Err(e) => return Err(errno::from_io_error(&e)),
                        }
                    }
                    Ok(total)
                } else {
                    let g = data.lock().unwrap();
                    let start = (offset as usize).min(g.len());
                    let end = start.saturating_add(len).min(g.len());
                    let n = end - start;
                    dst[..n].copy_from_slice(&g[start..end]);
                    Ok(n)
                }
            }
            FdEntry::TmpfsFile { data, .. } => {
                let g = data.lock().unwrap();
                let start = (offset as usize).min(g.len());
                let end = start.saturating_add(len).min(g.len());
                let n = end - start;
                dst[..n].copy_from_slice(&g[start..end]);
                Ok(n)
            }
            FdEntry::Directory { .. }
            | FdEntry::VirtualDirectory { .. }
            | FdEntry::FuseDirectory { .. }
            | FdEntry::TmpfsDirectory { .. } => Err(EISDIR),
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
        let slot = self.fds.get_mut(&fd).ok_or(EBADF)?;
        let force_append = (slot.status_flags & O_APPEND) != 0;
        match &mut slot.entry {
            FdEntry::RegularFile { file, writable, .. } => {
                if !*writable {
                    return Err(EBADF);
                }
                if force_append {
                    let saved_pos = (&**file).stream_position().ok();
                    let res = (&**file).write(data).map_err(|e| errno::from_io_error(&e));
                    if let Some(pos) = saved_pos {
                        let _ = (&**file).seek(SeekFrom::Start(pos));
                    }
                    res
                } else {
                    file.write_at(data, offset)
                        .map_err(|e| errno::from_io_error(&e))
                }
            }
            FdEntry::TmpfsFile {
                mount,
                rel_path,
                virtual_path,
                data: mem_buf,
                writable,
                append,
                ..
            } => {
                if !*writable {
                    return Err(EBADF);
                }
                let mut m = mount.lock().unwrap();
                if !m.writable {
                    return Err(EROFS);
                }
                let mut g = mem_buf.lock().unwrap();
                let start = if *append || force_append {
                    g.len()
                } else {
                    offset as usize
                };
                let end = start.saturating_add(data.len());
                let old_len = g.len();
                if end > old_len {
                    m.check_grow_capacity(end - old_len)?;
                    g.resize(end, 0);
                    m.adjust_used_bytes(old_len, end);
                }
                g[start..end].copy_from_slice(data);
                drop(g);
                if let Some(TmpfsNode::File { mtime, .. }) = m.nodes.get_mut(rel_path) {
                    *mtime = SystemTime::now();
                }
                drop(m);
                let vp_clone = virtual_path.clone();
                if let Some(holes) = self.punched_holes.get_mut(&vp_clone) {
                    holes.retain(|&(hs, he)| he <= start as u64 || hs >= end as u64);
                }
                Ok(data.len())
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
            FdEntry::Stdin => Ok(LinuxStat {
                st_mode: self.host_stdio_modes[0],
                st_blksize: 4096,
                ..Default::default()
            }),
            FdEntry::Stdout => Ok(LinuxStat {
                st_mode: self.host_stdio_modes[1],
                st_blksize: 4096,
                ..Default::default()
            }),
            FdEntry::Stderr => Ok(LinuxStat {
                st_mode: self.host_stdio_modes[2],
                st_blksize: 4096,
                ..Default::default()
            }),
            FdEntry::RegularFile {
                file,
                virtual_path,
                host_path,
                ..
            } => {
                let meta = file.metadata().map_err(|e| errno::from_io_error(&e))?;
                let mut st = meta_to_linux_stat(&meta);
                let (u, g) = self.effective_host_owner(virtual_path, &meta);
                st.st_uid = u;
                st.st_gid = g;
                st.st_mode = self.effective_host_mode(virtual_path, &meta);
                if let Some(holes) = self.punched_holes.get(host_path) {
                    let hole_bytes: u64 = holes.iter().map(|&(s, e)| e.saturating_sub(s)).sum();
                    let hole_blocks = (hole_bytes / 512) as i64;
                    st.st_blocks = st.st_blocks.saturating_sub(hole_blocks);
                }
                Ok(st)
            }
            FdEntry::Directory {
                host_path: _,
                dir_fd,
                virtual_path,
                ..
            } => {
                let st_host = if let Some(dfd) = dir_fd {
                    sysfs::fstat_fd(dfd.as_fd())?
                } else {
                    let anc = self.resolve_vpath_anchored(virtual_path, false)?;
                    sysfs::stat_beneath_root(anc.anchor_fd.as_fd(), &anc.rel, true)?
                };
                let mut st = host_stat_to_linux_stat(&st_host);
                let (u, g) = self.effective_host_owner_stat(virtual_path, &st_host);
                st.st_uid = u;
                st.st_gid = g;
                st.st_mode = self.effective_host_mode_stat(virtual_path, &st_host);
                Ok(st)
            }
            FdEntry::PathOnly {
                virtual_path,
                host_path: _,
                path_fd,
                nofollow,
            } => {
                let st_host = if let Some(pfd) = path_fd {
                    sysfs::fstat_fd(pfd.as_fd())?
                } else {
                    let anc = self.resolve_vpath_anchored(virtual_path, *nofollow)?;
                    sysfs::stat_beneath_root(anc.anchor_fd.as_fd(), &anc.rel, !*nofollow)?
                };
                let mut st = host_stat_to_linux_stat(&st_host);
                let (u, g) = self.effective_host_owner_stat(virtual_path, &st_host);
                st.st_uid = u;
                st.st_gid = g;
                st.st_mode = self.effective_host_mode_stat(virtual_path, &st_host);
                Ok(st)
            }
            FdEntry::VirtualReadOnly {
                virtual_path,
                content,
                ..
            } => {
                let ino = proc_ns_inode_for_path(virtual_path).unwrap_or(1000);
                Ok(LinuxStat {
                    st_dev: 4,
                    st_ino: ino,
                    st_nlink: 1,
                    st_mode: 0o100444,
                    st_size: content.len() as i64,
                    st_blksize: 4096,
                    ..Default::default()
                })
            }
            FdEntry::VirtualProcWritable { kind, .. } => {
                let ino = match kind {
                    ProcWritableKind::OomScoreAdj => 114,
                    ProcWritableKind::UidMap | ProcWritableKind::PidUidMap(_) => 130,
                    ProcWritableKind::GidMap | ProcWritableKind::PidGidMap(_) => 131,
                    ProcWritableKind::Setgroups | ProcWritableKind::PidSetgroups(_) => 132,
                    ProcWritableKind::IoUringDisabled => 142,
                    ProcWritableKind::PipeMaxSize => 143,
                    ProcWritableKind::NrOpen => 144,
                    ProcWritableKind::PidMax => 145,
                    ProcWritableKind::DomainName => 129,
                    ProcWritableKind::InotifyMaxUserInstances => 136,
                    ProcWritableKind::CoredumpFilter => 149,
                    ProcWritableKind::CorePattern => 148,
                    ProcWritableKind::NetIpv4ConfLoTag => 165,
                    ProcWritableKind::NetIpv4ConfDefaultTag => 166,
                    ProcWritableKind::VmDropCaches => 170,
                    ProcWritableKind::LeaseBreakTime => 171,
                    ProcWritableKind::Msgmni => 183,
                    ProcWritableKind::MqueueQueuesMax => 179,
                    ProcWritableKind::MsgNextId => 185,
                    ProcWritableKind::ShmNextId => 186,
                    ProcWritableKind::ShmMax => 178,
                    ProcWritableKind::NsLastPid => 187,
                    ProcWritableKind::TimensOffsets => 149,
                    ProcWritableKind::EtcHostid => 188,
                    ProcWritableKind::EtcLocaltime => 189,
                    ProcWritableKind::VmMaxMapCount => 190,
                    ProcWritableKind::VmNrHugepages => 196,
                    ProcWritableKind::VmCompactMemory => 197,
                    ProcWritableKind::KeysGcDelay => 191,
                    ProcWritableKind::KeysRootMaxkeys => 192,
                    ProcWritableKind::KeysMaxkeys => 193,
                    ProcWritableKind::KeysRootMaxbytes => 194,
                    ProcWritableKind::KeysMaxbytes => 195,
                };
                Ok(LinuxStat {
                    st_dev: 4,
                    st_ino: ino,
                    st_nlink: 1,
                    st_mode: 0o100644,
                    st_size: self.virt.read_writable_proc_bytes(*kind).len() as i64,
                    st_blksize: 4096,
                    ..Default::default()
                })
            }
            FdEntry::VirtualDirectory {
                entries,
                proc_pid_exited,
                ..
            } => {
                let subdirs = entries
                    .iter()
                    .filter(|(_, d_type, name)| *d_type == 4 && name != "." && name != "..")
                    .count() as u64;
                let st_ino = proc_pid_exited.as_ref().map(|(_, ino)| *ino).unwrap_or(100);
                Ok(LinuxStat {
                    st_dev: 4,
                    st_ino,
                    st_nlink: 2 + subdirs,
                    st_mode: 0o040555,
                    st_blksize: 4096,
                    ..Default::default()
                })
            }
            FdEntry::VirtualDevNull => Ok(stat_for_virtual_target(&VirtualTarget::DevNull, &self.virt)),
            FdEntry::VirtualDevZero => Ok(stat_for_virtual_target(&VirtualTarget::DevZero, &self.virt)),
            FdEntry::VirtualDevUrandom => {
                Ok(stat_for_virtual_target(&VirtualTarget::DevUrandom, &self.virt))
            }
            FdEntry::VirtualDevFull => Ok(stat_for_virtual_target(&VirtualTarget::DevFull, &self.virt)),
            FdEntry::VirtualDevLoopControl => Ok(stat_for_virtual_target(
                &VirtualTarget::DevLoopControl,
                &self.virt,
            )),
            FdEntry::VirtualDevUserfaultFd => Ok(stat_for_virtual_target(
                &VirtualTarget::DevUserfaultFd,
                &self.virt,
            )),
            FdEntry::VirtualDevLoop(idx) => Ok(stat_for_virtual_target(
                &VirtualTarget::DevLoop(*idx),
                &self.virt,
            )),
            FdEntry::VirtualDevPty { idx, is_master, .. } => Ok(stat_for_virtual_target(
                &if *is_master {
                    VirtualTarget::DevPtmx
                } else {
                    VirtualTarget::DevPts(*idx)
                },
                &self.virt,
            )),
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
            FdEntry::TmpfsFile {
                mount,
                rel_path,
                virtual_path,
                ino,
                data,
                ..
            } => {
                let m = mount.lock().unwrap();
                match m.stat_node(rel_path) {
                    Ok(mut st) => {
                        if let Some(&(u, g)) = self.virt_owners.get(virtual_path) {
                            st.st_uid = u;
                            st.st_gid = g;
                        } else {
                            st.st_uid = self.initial_owner_uid;
                            st.st_gid = self.initial_owner_gid;
                        }
                        if let Some(holes) = self.punched_holes.get(virtual_path) {
                            let hole_bytes: u64 =
                                holes.iter().map(|&(s, e)| e.saturating_sub(s)).sum();
                            st.st_blocks = st.st_blocks.saturating_sub((hole_bytes / 512) as i64);
                        }
                        Ok(st)
                    }
                    Err(ENOENT) => {
                        let size = data.lock().unwrap().len() as u64;
                        let (st_uid, st_gid) = self
                            .virt_owners
                            .get(virtual_path)
                            .copied()
                            .unwrap_or((self.initial_owner_uid, self.initial_owner_gid));
                        Ok(LinuxStat {
                            st_uid,
                            st_gid,
                            st_dev: m.dev_id,
                            st_ino: *ino,
                            st_nlink: 0,
                            st_mode: 0o100644,
                            st_size: size as i64,
                            st_blksize: 4096,
                            st_blocks: ((size + 511) / 512) as i64,
                            ..Default::default()
                        })
                    }
                    Err(e) => Err(e),
                }
            }
            FdEntry::TmpfsDirectory {
                mount, rel_path, ..
            } => mount.lock().unwrap().stat_node(rel_path),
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
            FdEntry::PidFd(p) => Ok(LinuxStat {
                st_dev: 9,
                st_ino: p.ino(),
                st_nlink: 1,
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
            | FdEntry::UserfaultFd(_)
            | FdEntry::FsContext(_)
            | FdEntry::Epoll(_) => Ok(LinuxStat {
                st_dev: 8,
                st_ino: 40000 + fd as u64,
                st_nlink: 1,
                st_mode: 0o000600, // anon_inode
                st_blksize: 4096,
                ..Default::default()
            }),
            FdEntry::MountTree(mt) => {
                let g = mt.lock().unwrap();
                if let Ok(meta) = std::fs::metadata(&g.host_path) {
                    Ok(meta_to_linux_stat(&meta))
                } else {
                    Ok(LinuxStat {
                        st_dev: 8,
                        st_ino: 40000 + fd as u64,
                        st_nlink: 2,
                        st_mode: if g.is_dir { 0o040755 } else { 0o100644 },
                        st_blksize: 4096,
                        ..Default::default()
                    })
                }
            }
            _ => Err(EBADF),
        }
    }

    fn has_submount_under(&self, vpath: &Path, mount_point: &Path) -> bool {
        let mp_len = mount_point.as_os_str().len();
        self.bind_mounts
            .iter()
            .any(|b| b.guest_path.as_os_str().len() > mp_len && vpath.starts_with(&b.guest_path))
            || self.resolve_fuse_mount(vpath).is_some()
            || self
                .overlay_mounts
                .keys()
                .any(|o| o.as_os_str().len() > mp_len && vpath.starts_with(o))
    }

    pub fn stat_path_ex(
        &self,
        dirfd: i32,
        raw_path: &str,
        nofollow: bool,
        proc_snap: &ProcSnapshot,
    ) -> Result<LinuxStat, i32> {
        // Fast path for clean canonical absolute virtual paths (`/dev/null`, `/proc/self/stat`,
        // etc.) and symlink-free in-memory `--tmpfs` paths: avoids redundant host `lstat` walks.
        if is_clean_absolute_path(raw_path) {
            if is_direct_virtual_fast_path(raw_path) {
                let vpath = Path::new(raw_path);
                if let Some(vt) = self.lookup_virtual_for(dirfd, raw_path, vpath, proc_snap) {
                    if let VirtualTarget::Denied(err) = vt {
                        return Err(err);
                    }
                    if !matches!(vt, VirtualTarget::Symlink(_) | VirtualTarget::FdLink { .. }) {
                        return Ok(stat_for_virtual_target(&vt, &self.virt));
                    }
                }
            }
            if !self.tmpfs_mounts.is_empty() {
                let vpath_ref = Path::new(raw_path);
                if let Some((mp, mount, rel)) = self.resolve_tmpfs_mount(vpath_ref) {
                    let m = mount.lock().unwrap();
                    if !m.has_symlinks && !self.has_submount_under(vpath_ref, &mp) {
                        return m.stat_node(&rel);
                    }
                }
            }
        }
        let base_dir = if raw_path.starts_with('/') {
            PathBuf::from("/")
        } else {
            self.base_virtual_dir(dirfd)?
        };
        let vpath = if self.root_dir != Path::new("/")
            || !self.bind_mounts.is_empty()
            || !self.tmpfs_mounts.is_empty()
            || raw_path.contains("/proc/self/root/")
            || raw_path.contains("/proc/self/cwd/")
        {
            self.resolve_virtual_walk(
                &base_dir,
                raw_path,
                nofollow,
                Path::new("/"),
                None,
                false,
                false,
                Some(proc_snap),
            )?
        } else {
            self.normalize_at(dirfd, raw_path)?
        };
        if let Some(vt) = self.lookup_virtual_for(dirfd, raw_path, &vpath, proc_snap) {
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

        let creds = self.current_vfs_creds();
        if let Some((_mp, mount, rel)) = self.resolve_tmpfs_mount(&vpath) {
            self.check_path_traversal(&vpath, &creds)?;
            let mut st = mount.lock().unwrap().stat_node(&rel)?;
            let (u, g) = self
                .virt_owners
                .get(&vpath)
                .copied()
                .unwrap_or((self.initial_owner_uid, self.initial_owner_gid));
            st.st_uid = u;
            st.st_gid = g;
            if let Some(holes) = self.punched_holes.get(&vpath) {
                let hole_bytes: u64 = holes.iter().map(|&(s, e)| e.saturating_sub(s)).sum();
                st.st_blocks = st.st_blocks.saturating_sub((hole_bytes / 512) as i64);
            }
            return Ok(st);
        }

        if let Some(&(mode, rdev)) = self.virt_devs.get(&vpath) {
            self.check_path_traversal(&vpath, &creds)?;
            let (st_uid, st_gid) = self
                .virt_owners
                .get(&vpath)
                .copied()
                .unwrap_or((self.initial_owner_uid, self.initial_owner_gid));
            return Ok(LinuxStat {
                st_dev: 99,
                st_ino: 900_000,
                st_nlink: 1,
                st_mode: mode,
                st_uid,
                st_gid,
                st_rdev: rdev,
                st_size: 0,
                st_blksize: 4096,
                ..Default::default()
            });
        }

        if let Some((vfs, rel)) = self.resolve_fuse_mount(&vpath) {
            let _ = vfs
                .wait_for_session(FUSE_INIT_WAIT_TIMEOUT)
                .map_err(|e| e.to_errno())?;
            let entry = vfs.lookup_path(&rel).map_err(|e| e.to_errno())?;
            return Ok(fuse_attr_to_linux_stat(&entry.attr));
        }

        // Enforce ancestor directory search (`X`) permission before host stat.
        self.check_path_traversal(&vpath, &creds)?;

        // Resolve symlinks on tmpfs (and host) unless `nofollow` is set, and never
        // overwrite a symlink's `0o120777` mode with its target's `virt_modes`.
        let anchored = self.resolve_vpath_anchored(&vpath, nofollow)?;
        let st_host =
            sysfs::stat_beneath_root(anchored.anchor_fd.as_fd(), &anchored.rel, !nofollow)?;
        let mut st = host_stat_to_linux_stat(&st_host);
        let norm_vpath = anchored.vpath;
        let host_path = anchored.host_path;
        // When following a symlink (`!nofollow`), in transparent mode (`root_dir == "/"`
        // without bind/tmpfs mounts) `resolve_vpath_anchored` resolves symlink targets into
        // `host_path`; use `host_path` as the metadata lookup key so `lchown`/`fchownat(AT_SYMLINK_NOFOLLOW)`
        // on a symlink never leaks onto `stat(symlink)` (`fchownat02`).
        let owner_key = if nofollow {
            &vpath
        } else if self.root_dir == Path::new("/")
            && self.bind_mounts.is_empty()
            && self.tmpfs_mounts.is_empty()
        {
            &host_path
        } else {
            &norm_vpath
        };
        let (u, g) = self.effective_host_owner_stat(owner_key, &st_host);
        st.st_uid = u;
        st.st_gid = g;
        st.st_mode = self.effective_host_mode_stat(owner_key, &st_host);
        if let Some(holes) = self.punched_holes.get(&host_path) {
            let hole_bytes: u64 = holes.iter().map(|&(s, e)| e.saturating_sub(s)).sum();
            let hole_blocks = (hole_bytes / 512) as i64;
            st.st_blocks = st.st_blocks.saturating_sub(hole_blocks);
        }
        Ok(st)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn chown_path(
        &mut self,
        dirfd: i32,
        raw_path: &str,
        uid: u32,
        gid: u32,
        nofollow: bool,
        euid: u32,
        egid: u32,
        cap_effective: u64,
        in_uns: bool,
        proc_snap: &ProcSnapshot,
    ) -> Result<(), i32> {
        let st = self.stat_path_ex(dirfd, raw_path, nofollow, proc_snap)?;
        let vpath = self.normalize_at(dirfd, raw_path)?;
        let creds = self.current_vfs_creds();
        let has_cap_chown = (cap_effective & 1) != 0 || (!creds.enforced && (euid == 0 || in_uns));
        if vpath == Path::new("/dev/null")
            || vpath == Path::new("/dev/zero")
            || vpath == Path::new("/dev/urandom")
            || vpath == Path::new("/dev/full")
        {
            if !has_cap_chown {
                return Err(EPERM);
            }
            return Ok(());
        }
        let target_key = if let Some((_mp, mount, _rel)) = self.resolve_tmpfs_mount(&vpath) {
            if !mount.lock().unwrap().writable {
                return Err(EROFS);
            }
            vpath.clone()
        } else if self.virt_devs.contains_key(&vpath) {
            vpath.clone()
        } else {
            let (norm_vp, hp, writable) = self.resolve_vpath(&vpath, nofollow)?;
            if !writable {
                return Err(EROFS);
            }
            if nofollow {
                vpath.clone()
            } else if self.root_dir == Path::new("/")
                && self.bind_mounts.is_empty()
                && self.tmpfs_mounts.is_empty()
            {
                hp
            } else {
                norm_vp
            }
        };
        self.check_path_traversal(&vpath, &creds)?;
        if !has_cap_chown {
            // Linux `chown_ok`: without CAP_CHOWN, caller must own the file, cannot change
            // UID to a different user, and can only change GID to their own fsgid or a
            // supplementary group.
            let is_owner = creds.fsuid == st.st_uid || (!creds.enforced && euid == st.st_uid);
            let uid_ok = uid == u32::MAX || uid == st.st_uid;
            let gid_ok = gid == u32::MAX
                || gid == st.st_gid
                || gid == egid
                || creds.in_group(gid);
            if !(is_owner && uid_ok && gid_ok) {
                return Err(EPERM);
            }
        }
        let new_uid = if uid == u32::MAX { st.st_uid } else { uid };
        let new_gid = if gid == u32::MAX { st.st_gid } else { gid };
        self.virt_owners.insert(target_key.clone(), (new_uid, new_gid));
        // Linux clears S_ISUID and (when group-execute is set) S_ISGID on regular files
        // upon chown/fchown (`chown02`, `chown03`, `fchown02`).
        let ftype = st.st_mode & S_IFMT;
        if ftype == S_IFREG {
            let mut new_mode = st.st_mode & 0o7777;
            let clear_suid = (new_mode & 0o4000) != 0;
            let clear_sgid = (new_mode & 0o2000) != 0 && (new_mode & 0o0010) != 0;
            if clear_suid {
                new_mode &= !0o4000;
            }
            if clear_sgid {
                new_mode &= !0o2000;
            }
            if clear_suid || clear_sgid {
                if let Some((_mp, mount, rel)) = self.resolve_tmpfs_mount(&vpath) {
                    let mut m = mount.lock().unwrap();
                    if let Some(TmpfsNode::File { mode: fm, .. }) = m.nodes.get_mut(&rel) {
                        *fm = new_mode;
                    }
                } else if let Ok(anc) = self.resolve_vpath_anchored(&vpath, nofollow) {
                    let _ = sysfs::chmod_beneath_root(
                        anc.anchor_fd.as_fd(),
                        &anc.rel,
                        new_mode,
                        !nofollow,
                    );
                    self.virt_modes.insert(anc.vpath, new_mode);
                }
            }
        }
        Ok(())
    }

    fn apply_tmpfs_quota_statfs(&self, vpath: &Path, sfs: &mut LinuxStatfs) {
        if self.tmpfs_quota.is_empty() {
            return;
        }
        let mp = self
            .tmpfs_quota
            .keys()
            .filter(|m| vpath == m.as_path() || vpath.starts_with(m))
            .max_by_key(|m| m.as_os_str().len());
        if let Some(mp) = mp {
            if let Some(&(used, limit)) = self.tmpfs_quota.get(mp) {
                let bsize = (sfs.f_bsize.max(4096)) as usize;
                let total_blocks = (limit / bsize).max(1) as u64;
                let free_blocks = (limit.saturating_sub(used) / bsize) as u64;
                sfs.f_blocks = total_blocks;
                sfs.f_bfree = free_blocks;
                sfs.f_bavail = free_blocks;
            }
        }
    }

    pub fn statfs_path(
        &self,
        dirfd: i32,
        raw_path: &str,
        proc_snap: &ProcSnapshot,
    ) -> Result<LinuxStatfs, i32> {
        let vpath = self.normalize_at(dirfd, raw_path)?;
        let creds = self.current_vfs_creds();
        self.check_path_traversal(&vpath, &creds)?;
        let mnt_flags = self.effective_mount_flags(&vpath);
        let extra_sfs_flags = mount_flags_to_statfs_flags(mnt_flags);
        if self.shared_tmpfs_paths.iter().any(|mp| vpath.starts_with(mp)) {
            self.stat_path_ex(dirfd, raw_path, false, proc_snap)?;
            let mut sfs = LinuxStatfs::hypercage_default();
            sfs.f_type = TMPFS_MAGIC;
            sfs.f_flags |= extra_sfs_flags;
            self.apply_tmpfs_quota_statfs(&vpath, &mut sfs);
            return Ok(sfs);
        }
        if let Some((_mp, mount, rel)) = self.resolve_tmpfs_mount(&vpath) {
            let m = mount.lock().unwrap();
            if !m.nodes.contains_key(&rel) {
                return Err(ENOENT);
            }
            let mut sfs = LinuxStatfs::hypercage_default();
            sfs.f_type = TMPFS_MAGIC;
            if !m.writable {
                sfs.f_flags |= ST_RDONLY;
            }
            sfs.f_flags |= extra_sfs_flags;
            return Ok(sfs);
        }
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
        let mut sfs = LinuxStatfs::hypercage_default();
        let s = vpath.to_string_lossy();
        if s == "/proc" || s.starts_with("/proc/") {
            sfs.f_type = PROC_SUPER_MAGIC;
            sfs.f_flags |= ST_RDONLY;
        } else if s == "/sys" || s.starts_with("/sys/") {
            sfs.f_type = SYSFS_MAGIC;
            sfs.f_flags |= ST_RDONLY;
        } else {
            sfs.f_type = EXT4_SUPER_MAGIC;
            if let Ok((_, _, writable)) = self.resolve_vpath(&vpath, false) {
                if !writable {
                    sfs.f_flags |= ST_RDONLY;
                }
            }
        }
        sfs.f_flags |= extra_sfs_flags;
        Ok(sfs)
    }

    pub fn fstatfs(&self, fd: i32) -> Result<LinuxStatfs, i32> {
        let slot = self.fds.get(&fd).ok_or(EBADF)?;
        match &slot.entry {
            FdEntry::MountTree(mt) => {
                let g = mt.lock().unwrap();
                let mut sfs = LinuxStatfs::hypercage_default();
                sfs.f_type = if g.fstype == "tmpfs" || g.fstype == "ramfs" {
                    TMPFS_MAGIC
                } else {
                    EXT4_SUPER_MAGIC
                };
                sfs.f_flags |= mount_flags_to_statfs_flags(g.flags);
                Ok(sfs)
            }
            FdEntry::FuseFile { vfs, handle, .. } => {
                let ino = handle.lock().unwrap().as_ref().ok_or(EBADF)?.ino;
                fuse_statfs_to_linux(vfs, ino)
            }
            FdEntry::FuseDirectory { vfs, handle, .. } => {
                let ino = handle.lock().unwrap().as_ref().ok_or(EBADF)?.ino;
                fuse_statfs_to_linux(vfs, ino)
            }
            FdEntry::TmpfsFile { mount, .. } | FdEntry::TmpfsDirectory { mount, .. } => {
                let mut sfs = LinuxStatfs::hypercage_default();
                sfs.f_type = TMPFS_MAGIC;
                if !mount.lock().unwrap().writable {
                    sfs.f_flags |= ST_RDONLY;
                }
                Ok(sfs)
            }
            FdEntry::MemFd { .. } => {
                let mut sfs = LinuxStatfs::hypercage_default();
                sfs.f_type = TMPFS_MAGIC;
                Ok(sfs)
            }
            FdEntry::VirtualReadOnly { virtual_path, .. }
            | FdEntry::VirtualProcWritable { virtual_path, .. }
            | FdEntry::VirtualDirectory { virtual_path, .. } => {
                let mut sfs = LinuxStatfs::hypercage_default();
                let s = virtual_path.to_string_lossy();
                if s == "/proc" || s.starts_with("/proc/") {
                    sfs.f_type = PROC_SUPER_MAGIC;
                    sfs.f_flags |= ST_RDONLY;
                } else if s == "/sys" || s.starts_with("/sys/") {
                    sfs.f_type = SYSFS_MAGIC;
                    sfs.f_flags |= ST_RDONLY;
                }
                Ok(sfs)
            }
            FdEntry::RegularFile { virtual_path, .. }
            | FdEntry::Directory { virtual_path, .. }
            | FdEntry::PathOnly { virtual_path, .. } => {
                let mut sfs = LinuxStatfs::hypercage_default();
                if self
                    .shared_tmpfs_paths
                    .iter()
                    .any(|mp| virtual_path.starts_with(mp))
                {
                    sfs.f_type = TMPFS_MAGIC;
                } else {
                    sfs.f_type = EXT4_SUPER_MAGIC;
                }
                if let Ok((_, _, writable)) = self.resolve_vpath(virtual_path, false) {
                    if !writable {
                        sfs.f_flags |= ST_RDONLY;
                    }
                }
                sfs.f_flags |= mount_flags_to_statfs_flags(self.effective_mount_flags(virtual_path));
                self.apply_tmpfs_quota_statfs(virtual_path, &mut sfs);
                Ok(sfs)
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
                FdEntry::PathOnly { virtual_path, .. } => {
                    let anc = self.resolve_vpath_anchored(virtual_path, true)?;
                    sysfs::readlink_beneath_root(anc.anchor_fd.as_fd(), &anc.rel)
                }
                _ => Err(EINVAL),
            };
        }
        let vpath = self.normalize_at(dirfd, raw_path)?;
        let creds = self.current_vfs_creds();
        if let Some(vt) = self.lookup_virtual_for(dirfd, raw_path, &vpath, proc_snap) {
            return match vt {
                VirtualTarget::Symlink(target) | VirtualTarget::FdLink { target, .. } => Ok(target),
                VirtualTarget::Denied(err) => Err(err),
                _ => Err(EINVAL),
            };
        }
        self.check_path_traversal(&vpath, &creds)?;
        if let Some((_mp, mount, rel)) = self.resolve_tmpfs_mount(&vpath) {
            let m = mount.lock().unwrap();
            return match m.nodes.get(&rel) {
                Some(TmpfsNode::Symlink { target, .. }) => Ok(target.clone()),
                Some(_) => Err(EINVAL),
                None => Err(ENOENT),
            };
        }
        if let Some((vfs, rel)) = self.resolve_fuse_mount(&vpath) {
            let _ = vfs
                .wait_for_session(FUSE_INIT_WAIT_TIMEOUT)
                .map_err(|e| e.to_errno())?;
            let entry = vfs.lookup_path(&rel).map_err(|e| e.to_errno())?;
            return vfs.readlink(entry.nodeid).map_err(|e| e.to_errno());
        }
        let anc = self.resolve_vpath_anchored(&vpath, true)?;
        sysfs::readlink_beneath_root(anc.anchor_fd.as_fd(), &anc.rel)
    }

    pub fn chdir(&mut self, raw_path: &str, proc_snap: &ProcSnapshot) -> Result<(), i32> {
        let base_dir = if raw_path.starts_with('/') {
            PathBuf::from("/")
        } else {
            self.cwd.clone()
        };
        let vpath = if self.root_dir != Path::new("/")
            || !self.bind_mounts.is_empty()
            || !self.tmpfs_mounts.is_empty()
            || raw_path.contains("/proc/self/root")
            || raw_path.contains("/proc/self/cwd")
        {
            self.resolve_virtual_walk(
                &base_dir,
                raw_path,
                false,
                Path::new("/"),
                None,
                false,
                false,
                Some(proc_snap),
            )?
        } else {
            self.normalize_at(AT_FDCWD, raw_path)?
        };
        self.capability_policy.check_path(&vpath)?;
        if let Some(VirtualTarget::Directory(_)) =
            self.lookup_virtual_for(AT_FDCWD, raw_path, &vpath, proc_snap)
        {
            self.cwd = vpath;
            return Ok(());
        }
        let can_bypass_dac =
            proc_snap.euid == 0 || (proc_snap.cap_effective & (1u64 << 1)) != 0;
        if let Some((_mp, mount, rel)) = self.resolve_tmpfs_mount(&vpath) {
            match mount.lock().unwrap().nodes.get(&rel) {
                Some(TmpfsNode::Dir { mode, .. }) => {
                    if !can_bypass_dac && (*mode & 0o111) == 0 {
                        return Err(EACCES);
                    }
                    self.cwd = vpath;
                    return Ok(());
                }
                Some(_) => return Err(ENOTDIR),
                None => return Err(ENOENT),
            }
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
        let anc = self.resolve_vpath_anchored(&vpath, false)?;
        let st_host = sysfs::stat_beneath_root(anc.anchor_fd.as_fd(), &anc.rel, true)?;
        if !st_host.is_dir() {
            return Err(ENOTDIR);
        }
        let vpath = anc.vpath;
        let host_path = anc.host_path;
        let (owner_uid, owner_gid) = self.effective_host_owner_stat(&vpath, &st_host);
        let mode = self.effective_host_mode_stat(&vpath, &st_host);
        let creds = self.current_vfs_creds();
        self.check_path_traversal(&vpath, &creds)?;
        if !can_bypass_dac {
            let allowed = if proc_snap.euid == owner_uid {
                (mode & 0o100) != 0
            } else if proc_snap.egid == owner_gid || proc_snap.groups.contains(&owner_gid) {
                (mode & 0o010) != 0
            } else {
                (mode & 0o001) != 0
            };
            if !allowed {
                return Err(EACCES);
            }
        }
        // Resolve symlinked directories to their canonical virtual path (Linux `getcwd` semantics).
        let final_vpath = if self.root_dir == Path::new("/") && self.bind_mounts.is_empty() {
            std::fs::canonicalize(&host_path).unwrap_or(vpath)
        } else {
            vpath
        };
        self.cwd = final_vpath;
        self.cwd_outside_chroot = false;
        Ok(())
    }

    pub fn fchdir(&mut self, fd: i32, euid: u32, cap_effective: u64) -> Result<(), i32> {
        let can_bypass_dac = euid == 0 || (cap_effective & (1u64 << 1)) != 0; // CAP_DAC_OVERRIDE
        let vpath = match self.fds.get(&fd).map(|s| &s.entry) {
            Some(FdEntry::Directory {
                virtual_path,
                dir_fd,
                ..
            }) => {
                if !can_bypass_dac {
                    let st_host = if let Some(dfd) = dir_fd {
                        sysfs::fstat_fd(dfd.as_fd())?
                    } else {
                        let anc = self.resolve_vpath_anchored(virtual_path, false)?;
                        sysfs::stat_beneath_root(anc.anchor_fd.as_fd(), &anc.rel, true)?
                    };
                    let eff_mode = self.effective_host_mode_stat(virtual_path, &st_host);
                    if (eff_mode & 0o111) == 0 {
                        return Err(EACCES);
                    }
                }
                virtual_path.clone()
            }
            Some(FdEntry::VirtualDirectory { virtual_path, .. })
            | Some(FdEntry::FuseDirectory { virtual_path, .. }) => virtual_path.clone(),
            Some(FdEntry::TmpfsDirectory {
                mount,
                rel_path,
                virtual_path,
                ..
            }) => {
                if !can_bypass_dac {
                    if let Some(TmpfsNode::Dir { mode, .. }) =
                        mount.lock().unwrap().nodes.get(rel_path)
                    {
                        if (*mode & 0o111) == 0 {
                            return Err(EACCES);
                        }
                    }
                }
                virtual_path.clone()
            }
            Some(FdEntry::PathOnly {
                virtual_path,
                path_fd,
                ..
            }) => {
                let st_host = if let Some(pfd) = path_fd {
                    sysfs::fstat_fd(pfd.as_fd())?
                } else {
                    let anc = self.resolve_vpath_anchored(virtual_path, false)?;
                    sysfs::stat_beneath_root(anc.anchor_fd.as_fd(), &anc.rel, true)?
                };
                if !st_host.is_dir() {
                    return Err(ENOTDIR);
                }
                if !can_bypass_dac && (st_host.mode & 0o111) == 0 {
                    return Err(EACCES);
                }
                virtual_path.clone()
            }
            Some(_) => return Err(ENOTDIR),
            None => return Err(EBADF),
        };
        self.cwd = vpath;
        self.cwd_outside_chroot = false;
        Ok(())
    }

    pub fn access(
        &self,
        dirfd: i32,
        raw_path: &str,
        mode: i32,
        proc_snap: &ProcSnapshot,
    ) -> Result<(), i32> {
        self.access_ex(dirfd, raw_path, mode, false, proc_snap)
    }

    pub fn access_ex(
        &self,
        dirfd: i32,
        raw_path: &str,
        mode: i32,
        nofollow: bool,
        proc_snap: &ProcSnapshot,
    ) -> Result<(), i32> {
        if (mode & !(R_OK | W_OK | X_OK)) != 0 {
            return Err(EINVAL);
        }
        let vpath = self.normalize_at(dirfd, raw_path)?;
        self.capability_policy.check_path(&vpath)?;
        let access_creds = VfsCreds {
            fsuid: proc_snap.uid,
            fsgid: proc_snap.gid,
            cap_effective: proc_snap.cap_effective,
            groups: proc_snap.groups.clone(),
            enforced: self.guest_dac_enforced,
        };
        self.check_path_traversal(&vpath, &access_creds)?;
        let st = self.stat_path_ex(dirfd, raw_path, nofollow, proc_snap)?;
        if mode == 0 {
            return Ok(());
        }
        // Check virtual /proc & /sys targets first (matches open() permissions).
        let virt_target = lookup_virtual_path(&vpath, proc_snap, &self.virt);
        if (mode & W_OK) != 0 {
            if matches!(virt_target, Some(VirtualTarget::ReadOnlyFile(_))) {
                return Err(EACCES);
            }
            if let Some(VirtualTarget::WritableProc(kind)) = virt_target {
                if matches!(
                    kind,
                    ProcWritableKind::EtcHostid
                        | ProcWritableKind::EtcLocaltime
                        | ProcWritableKind::VmMaxMapCount
                        | ProcWritableKind::VmNrHugepages
                        | ProcWritableKind::VmCompactMemory
                        | ProcWritableKind::ShmMax
                        | ProcWritableKind::KeysGcDelay
                        | ProcWritableKind::KeysRootMaxkeys
                        | ProcWritableKind::KeysMaxkeys
                        | ProcWritableKind::KeysRootMaxbytes
                        | ProcWritableKind::KeysMaxbytes
                ) && proc_snap.uid != 0
                    && (proc_snap.cap_effective & (1u64 << 1)) == 0
                    && (proc_snap.cap_effective & (1u64 << 21)) == 0
                {
                    return Err(EACCES);
                }
            }
        }
        let is_writable_virtual = matches!(virt_target, Some(VirtualTarget::WritableProc(_)));
        let mut req_ll = 0u64;
        if (mode & R_OK) != 0 {
            req_ll |= LANDLOCK_ACCESS_FS_READ_FILE;
        }
        if (mode & W_OK) != 0 {
            req_ll |= LANDLOCK_ACCESS_FS_WRITE_FILE;
            if let Ok((_, _, writable)) = self.resolve_vpath(&vpath, nofollow) {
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
        // Enforce POSIX DAC bits against caller's real/effective UID/GID unless CAP_DAC_OVERRIDE is held.
        // For host-backed files without virtual owner/mode overrides (e.g. root-owned 0644
        // `/proc/sys/*` files), inspect raw host metadata because `stat_path_ex` remaps
        // `root_owner_uid` to `proc_snap.uid`, whereas `open(O_WRONLY)` hits the host kernel.
        let caller_uid = proc_snap.uid;
        let caller_gid = proc_snap.gid;
        let can_bypass_dac =
            is_writable_virtual || (proc_snap.cap_effective & (1u64 << 1)) != 0; // CAP_DAC_OVERRIDE
        if !can_bypass_dac {
            let resolved_vpath = self
                .resolve_vpath(&vpath, nofollow)
                .ok()
                .map(|(rvp, _, _)| rvp)
                .unwrap_or_else(|| vpath.clone());
            let (eff_uid, eff_gid, eff_mode) = if !self.virt_owners.contains_key(&vpath)
                && !self.virt_owners.contains_key(&resolved_vpath)
                && !self.virt_modes.contains_key(&vpath)
                && !self.virt_modes.contains_key(&resolved_vpath)
                && !self.is_shared_tmpfs_root(&vpath)
                && !self.is_shared_tmpfs_root(&resolved_vpath)
                && !self.is_under_shared_tmpfs(&resolved_vpath)
                && lookup_virtual_path(&vpath, proc_snap, &self.virt).is_none()
            {
                if let Ok(anc) = self.resolve_vpath_anchored(&vpath, nofollow) {
                    let meta_res = sysfs::stat_beneath_root(
                        anc.anchor_fd.as_fd(),
                        &anc.rel,
                        !nofollow,
                    );
                    if let Ok(meta) = meta_res {
                        // In jailed/sysroot mode, host directories under a writable bind
                        // mount owned by the bind mount's host owner (e.g. `--bind HOST:/tmp:rw`
                        // when guest UID is mapped) treat the guest caller as owner.
                        let bind_owner = if anc.writable && self.root_dir != Path::new("/") {
                            self.bind_mounts
                                .iter()
                                .filter(|b| {
                                    b.writable
                                        && (vpath == b.guest_path || vpath.starts_with(&b.guest_path))
                                })
                                .max_by_key(|b| b.guest_path.as_os_str().len())
                                .and_then(|b| {
                                    b.host_dir_fd
                                        .as_ref()
                                        .and_then(|dfd| sysfs::fstat_fd(dfd.as_fd()).ok())
                                })
                                .map(|m| (m.uid, m.gid))
                        } else {
                            None
                        };
                        let mapped_uid = if bind_owner.is_some_and(|(u, _)| u == meta.uid) {
                            caller_uid
                        } else {
                            meta.uid
                        };
                        let mapped_gid = if bind_owner.is_some_and(|(_, g)| g == meta.gid) {
                            caller_gid
                        } else {
                            meta.gid
                        };
                        (mapped_uid, mapped_gid, meta.mode)
                    } else {
                        (st.st_uid, st.st_gid, st.st_mode)
                    }
                } else {
                    (st.st_uid, st.st_gid, st.st_mode)
                }
            } else {
                (st.st_uid, st.st_gid, st.st_mode)
            };
            let perm_bits = if caller_uid == eff_uid {
                (eff_mode >> 6) & 0o7
            } else if caller_gid == eff_gid || proc_snap.groups.contains(&eff_gid) {
                (eff_mode >> 3) & 0o7
            } else {
                eff_mode & 0o7
            };
            if (mode & R_OK) != 0 && (perm_bits & 0o4) == 0 {
                return Err(EACCES);
            }
            if (mode & W_OK) != 0 && (perm_bits & 0o2) == 0 {
                return Err(EACCES);
            }
            if (mode & X_OK) != 0 && (perm_bits & 0o1) == 0 {
                return Err(EACCES);
            }
        }
        if req_ll != 0 {
            self.check_landlock(&vpath, req_ll)?;
        }
        Ok(())
    }

    pub fn fchmod(&mut self, fd: i32, mode: u32) -> Result<(), i32> {
        let creds = self.current_vfs_creds();
        let (vpath, file_opt, dir_fd_opt, is_dir) = match self.fds.get(&fd).map(|s| &s.entry) {
            Some(FdEntry::RegularFile {
                file,
                virtual_path,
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
                (virtual_path.clone(), Some(Arc::clone(file)), None, false)
            }
            Some(FdEntry::Directory {
                virtual_path,
                dir_fd,
                ..
            }) => {
                let (_, _, mount_w) = self.resolve_vpath(virtual_path, false)?;
                if !mount_w {
                    return Err(EROFS);
                }
                (virtual_path.clone(), None, dir_fd.clone(), true)
            }
            Some(FdEntry::TmpfsFile {
                mount,
                rel_path,
                virtual_path,
                ..
            })
            | Some(FdEntry::TmpfsDirectory {
                mount,
                rel_path,
                virtual_path,
                ..
            }) => {
                let vp = virtual_path.clone();
                let mount = Arc::clone(mount);
                let rel = rel_path.clone();
                self.check_landlock(&vp, LANDLOCK_ACCESS_FS_WRITE_FILE)?;
                let (ouid, ogid) = self
                    .virt_owners
                    .get(&vp)
                    .copied()
                    .unwrap_or((self.initial_owner_uid, self.initial_owner_gid));
                if creds.enforced && !creds.has_fowner() && creds.fsuid != ouid {
                    return Err(EPERM);
                }
                let mut eff_mode = mode & 0o7777;
                if creds.enforced
                    && (eff_mode & 0o2000) != 0
                    && !creds.has_fsetid()
                    && !creds.in_group(ogid)
                {
                    eff_mode &= !0o2000;
                }
                let mut m = mount.lock().unwrap();
                if !m.writable {
                    return Err(EROFS);
                }
                match m.nodes.get_mut(&rel) {
                    Some(TmpfsNode::File { mode: fm, .. })
                    | Some(TmpfsNode::Dir { mode: fm, .. }) => {
                        *fm = eff_mode;
                        drop(m);
                        self.virt_modes.insert(vp.clone(), eff_mode);
                        self.emit_inotify(&vp, IN_ATTRIB, 0);
                        return Ok(());
                    }
                    Some(TmpfsNode::Dev { mode: fm, .. }) => {
                        *fm = (*fm & S_IFMT) | eff_mode;
                        drop(m);
                        self.virt_modes.insert(vp.clone(), eff_mode);
                        self.emit_inotify(&vp, IN_ATTRIB, 0);
                        return Ok(());
                    }
                    Some(TmpfsNode::Symlink { .. }) => return Err(EOPNOTSUPP),
                    None => return Ok(()),
                }
            }
            Some(FdEntry::PathOnly { .. }) => return Err(EBADF),
            Some(_) => return Err(EINVAL),
            None => return Err(EBADF),
        };
        self.check_landlock(&vpath, LANDLOCK_ACCESS_FS_WRITE_FILE)?;
        let mut eff_mode = mode & 0o7777;
        let stat_opt = if let Some(ref f) = file_opt {
            sysfs::fstat_fd(f.as_fd()).ok()
        } else if let Some(ref dfd) = dir_fd_opt {
            sysfs::fstat_fd(dfd.as_fd()).ok()
        } else if let Ok(anc) = self.resolve_vpath_anchored(&vpath, false) {
            sysfs::stat_beneath_root(anc.anchor_fd.as_fd(), &anc.rel, true).ok()
        } else {
            None
        };
        if let Some(st) = stat_opt {
            let (ouid, ogid) = self.effective_host_owner_stat(&vpath, &st);
            if creds.enforced && !creds.has_fowner() && creds.fsuid != ouid {
                return Err(EPERM);
            }
            if creds.enforced
                && (eff_mode & 0o2000) != 0
                && !creds.has_fsetid()
                && !creds.in_group(ogid)
            {
                eff_mode &= !0o2000;
            }
        }
        if !self.is_shared_tmpfs_root(&vpath) {
            if let Some(ref f) = file_opt {
                f.set_permissions(std::fs::Permissions::from_mode(eff_mode))
                    .map_err(|e| errno::from_io_error(&e))?;
            } else if let Some(ref dfd) = dir_fd_opt {
                sysfs::chmod_beneath_root(dfd.as_fd(), "", eff_mode, false)?;
            } else {
                let anc = self.resolve_vpath_anchored(&vpath, false)?;
                sysfs::chmod_beneath_root(anc.anchor_fd.as_fd(), &anc.rel, eff_mode, true)?;
            }
        }
        self.virt_modes.insert(vpath.clone(), eff_mode);
        let ev = if is_dir {
            IN_ATTRIB | IN_ISDIR
        } else {
            IN_ATTRIB
        };
        self.emit_inotify(&vpath, ev, 0);
        self.emit_dnotify_path(&vpath, DN_ATTRIB, is_dir);
        Ok(())
    }

    fn emit_dnotify_dir(&mut self, dir_vpath: &Path, event: u32) {
        let mut fired: Vec<(i32, u32)> = Vec::new();
        for (&fd, slot) in &mut self.fds {
            if (slot.dnotify_mask & event) == 0 {
                continue;
            }
            let matched = match &slot.entry {
                FdEntry::Directory { virtual_path, .. }
                | FdEntry::TmpfsDirectory { virtual_path, .. } => {
                    virtual_path.as_path() == dir_vpath
                }
                _ => false,
            };
            if matched {
                let sig = if slot.sig > 0 {
                    slot.sig as u32
                } else {
                    hypercage_abi::syscall::SIGIO
                };
                if (slot.dnotify_mask & DN_MULTISHOT) == 0 {
                    slot.dnotify_mask = 0;
                }
                fired.push((fd, sig));
            }
        }
        self.pending_dnotify.extend(fired);
    }

    fn emit_dnotify_path(&mut self, vpath: &Path, event: u32, is_dir: bool) {
        if let Some(parent) = vpath.parent() {
            if parent != vpath {
                self.emit_dnotify_dir(parent, event);
            }
        }
        if is_dir {
            self.emit_dnotify_dir(vpath, event);
        }
    }

    pub fn fchmodat(
        &mut self,
        dirfd: i32,
        raw_path: &str,
        mode: u32,
        flags: i32,
    ) -> Result<(), i32> {
        if (flags & !(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH)) != 0 {
            return Err(EINVAL);
        }
        if raw_path.is_empty() && (flags & AT_EMPTY_PATH) != 0 {
            if let Some(slot) = self.fds.get(&dirfd) {
                if let FdEntry::PathOnly {
                    virtual_path,
                    path_fd,
                    nofollow: fd_nofollow,
                    ..
                } = &slot.entry
                {
                    let is_sym = if *fd_nofollow {
                        if let Some(pfd) = path_fd {
                            sysfs::fstat_fd(pfd.as_fd()).is_ok_and(|m| m.is_symlink())
                        } else if let Ok(anc) = self.resolve_vpath_anchored(virtual_path, true) {
                            sysfs::stat_beneath_root(anc.anchor_fd.as_fd(), &anc.rel, false)
                                .is_ok_and(|m| m.is_symlink())
                        } else {
                            false
                        }
                    } else {
                        false
                    };
                    if is_sym {
                        return Err(EOPNOTSUPP);
                    }
                    let vp = virtual_path.clone();
                    return self.fchmodat(AT_FDCWD, &vp.to_string_lossy(), mode, 0);
                }
            }
            return self.fchmod(dirfd, mode);
        }
        let nofollow = (flags & AT_SYMLINK_NOFOLLOW) != 0;
        let vpath = self.normalize_at(dirfd, raw_path)?;
        if let Some(fd_str) = vpath
            .to_str()
            .and_then(|s| s.strip_prefix("/proc/self/fd/").or_else(|| s.strip_prefix("/dev/fd/")))
        {
            if let Ok(target_fd) = fd_str.parse::<i32>() {
                if let Some(slot) = self.fds.get(&target_fd) {
                    if let FdEntry::PathOnly {
                        virtual_path,
                        path_fd,
                        nofollow: fd_nofollow,
                        ..
                    } = &slot.entry
                    {
                        let is_sym = if *fd_nofollow {
                            if let Some(pfd) = path_fd {
                                sysfs::fstat_fd(pfd.as_fd()).is_ok_and(|m| m.is_symlink())
                            } else if let Ok(anc) = self.resolve_vpath_anchored(virtual_path, true) {
                                sysfs::stat_beneath_root(anc.anchor_fd.as_fd(), &anc.rel, false)
                                    .is_ok_and(|m| m.is_symlink())
                            } else {
                                false
                            }
                        } else {
                            false
                        };
                        if is_sym {
                            return Err(EOPNOTSUPP);
                        }
                    }
                }
            }
        }
        self.check_landlock_resolved(&vpath, false, LANDLOCK_ACCESS_FS_WRITE_FILE)?;
        let creds = self.current_vfs_creds();
        self.check_path_traversal(&vpath, &creds)?;
        if let Some((_mp, mount, rel)) = self.resolve_tmpfs_mount(&vpath) {
            let (ouid, ogid) = self
                .virt_owners
                .get(&vpath)
                .copied()
                .unwrap_or((self.initial_owner_uid, self.initial_owner_gid));
            let mut m = mount.lock().unwrap();
            if !m.writable {
                return Err(EROFS);
            }
            let is_symlink = matches!(m.nodes.get(&rel), Some(TmpfsNode::Symlink { .. }));
            if !is_symlink && m.nodes.contains_key(&rel) {
                if creds.enforced && !creds.has_fowner() && creds.fsuid != ouid {
                    return Err(EPERM);
                }
            }
            let mut eff_mode = mode & 0o7777;
            if creds.enforced
                && (eff_mode & 0o2000) != 0
                && !creds.has_fsetid()
                && !creds.in_group(ogid)
            {
                eff_mode &= !0o2000;
            }
            match m.nodes.get_mut(&rel) {
                Some(TmpfsNode::File { mode: fm, .. }) | Some(TmpfsNode::Dir { mode: fm, .. }) => {
                    *fm = eff_mode;
                    drop(m);
                    self.virt_modes.insert(vpath, eff_mode);
                    return Ok(());
                }
                Some(TmpfsNode::Dev { mode: fm, .. }) => {
                    *fm = (*fm & S_IFMT) | eff_mode;
                    drop(m);
                    self.virt_modes.insert(vpath, eff_mode);
                    return Ok(());
                }
                Some(TmpfsNode::Symlink { target, .. }) => {
                    if nofollow {
                        return Err(EOPNOTSUPP);
                    }
                    let target_str = target.clone();
                    drop(m);
                    let parent = vpath.parent().unwrap_or(Path::new("/"));
                    let resolved = if target_str.starts_with('/') {
                        PathBuf::from(&target_str)
                    } else {
                        normalize_virtual_path(parent, Path::new(&target_str))
                    };
                    return self.fchmodat(AT_FDCWD, &resolved.to_string_lossy(), mode, 0);
                }
                None => return Err(ENOENT),
            }
        }
        let anchored = self.resolve_vpath_anchored(&vpath, nofollow)?;
        if !anchored.writable {
            return Err(EROFS);
        }
        let norm_vp = anchored.vpath;
        let host_path = anchored.host_path;
        if nofollow {
            let lmeta = sysfs::stat_beneath_root(anchored.anchor_fd.as_fd(), &anchored.rel, false)?;
            if lmeta.is_symlink() {
                return Err(EOPNOTSUPP);
            }
        }
        let is_symlink_target = !nofollow
            && sysfs::stat_beneath_root(anchored.anchor_fd.as_fd(), &anchored.rel, false)
                .is_ok_and(|m| m.is_symlink());
        let meta_key = if !nofollow
            && self.root_dir == Path::new("/")
            && self.bind_mounts.is_empty()
            && self.tmpfs_mounts.is_empty()
        {
            host_path.clone()
        } else {
            norm_vp.clone()
        };
        let mut eff_mode = mode & 0o7777;
        let meta = sysfs::stat_beneath_root(anchored.anchor_fd.as_fd(), &anchored.rel, true)?;
        let (ouid, ogid) = self.effective_host_owner_stat(&meta_key, &meta);
        if creds.enforced && !creds.has_fowner() && creds.fsuid != ouid {
            return Err(EPERM);
        }
        if creds.enforced
            && (eff_mode & 0o2000) != 0
            && !creds.has_fsetid()
            && !creds.in_group(ogid)
        {
            eff_mode &= !0o2000;
        }
        if !self.is_shared_tmpfs_root(&meta_key) {
            sysfs::chmod_beneath_root(anchored.anchor_fd.as_fd(), &anchored.rel, eff_mode, !nofollow)?;
        }
        if !is_symlink_target {
            self.virt_modes.insert(meta_key, eff_mode);
        } else if let Ok(canon) = std::fs::canonicalize(&host_path) {
            if let Ok(rel_c) = canon.strip_prefix(&self.root_dir) {
                let target_vp = Path::new("/").join(rel_c);
                self.virt_modes.insert(target_vp, eff_mode);
            }
        }
        let is_dir = meta.is_dir();
        let ev = if is_dir {
            IN_ATTRIB | IN_ISDIR
        } else {
            IN_ATTRIB
        };
        self.emit_inotify(&vpath, ev, 0);
        self.emit_dnotify_path(&vpath, DN_ATTRIB, is_dir);
        Ok(())
    }

    pub fn truncate_path(&mut self, dirfd: i32, raw_path: &str, length: u64) -> Result<(), i32> {
        let vpath = self.normalize_at(dirfd, raw_path)?;
        self.check_landlock_resolved(&vpath, false, LANDLOCK_ACCESS_FS_TRUNCATE)?;
        let creds = self.current_vfs_creds();
        self.check_path_traversal(&vpath, &creds)?;
        if let Some((_mp, mount, rel)) = self.resolve_tmpfs_mount(&vpath) {
            if let Some((ouid, ogid, omode, false)) = self.lookup_effective_inode_meta(&vpath, false)
            {
                Self::check_inode_dac(ouid, ogid, omode, false, &creds, false, true, false)?;
            }
            let mut m = mount.lock().unwrap();
            if !m.writable {
                return Err(EROFS);
            }
            let target = usize::try_from(length).map_err(|_| EFBIG)?;
            if target > 64 * 1024 * 1024 {
                return Err(EFBIG);
            }
            let cur_len = match m.nodes.get(&rel) {
                Some(TmpfsNode::File { data, .. }) => data.lock().unwrap().len(),
                Some(TmpfsNode::Dir { .. }) => return Err(EISDIR),
                Some(TmpfsNode::Symlink { .. }) | Some(TmpfsNode::Dev { .. }) => return Err(EINVAL),
                None => return Err(ENOENT),
            };
            if target > cur_len {
                m.check_grow_capacity(target - cur_len)?;
            }
            if let Some(TmpfsNode::File { data, mtime, .. }) = m.nodes.get_mut(&rel) {
                data.lock().unwrap().resize(target, 0);
                *mtime = SystemTime::now();
            }
            m.adjust_used_bytes(cur_len, target);
            return Ok(());
        }
        let anchored = self.resolve_vpath_anchored(&vpath, false)?;
        if !anchored.writable {
            return Err(EROFS);
        }
        let meta = sysfs::stat_beneath_root(anchored.anchor_fd.as_fd(), &anchored.rel, true)?;
        if meta.is_dir() {
            return Err(EISDIR);
        }
        let (ouid, ogid) = self.effective_host_owner_stat(&anchored.vpath, &meta);
        let omode = self.effective_host_mode_stat(&anchored.vpath, &meta);
        Self::check_inode_dac(ouid, ogid, omode, false, &creds, false, true, false)?;
        sysfs::truncate_beneath_root(anchored.anchor_fd.as_fd(), &anchored.rel, length)
    }

    pub fn utimensat(
        &mut self,
        dirfd: i32,
        raw_path: Option<&str>,
        atime: Option<SystemTime>,
        mtime: Option<SystemTime>,
        nofollow: bool,
    ) -> Result<(), i32> {
        self.utimensat_with_mode(dirfd, raw_path, atime, mtime, nofollow, true)
    }

    pub fn utimensat_with_mode(
        &mut self,
        dirfd: i32,
        raw_path: Option<&str>,
        atime: Option<SystemTime>,
        mtime: Option<SystemTime>,
        nofollow: bool,
        times_is_now: bool,
    ) -> Result<(), i32> {
        let mut times = FileTimes::new();
        if let Some(a) = atime {
            times = times.set_accessed(a);
        }
        if let Some(m) = mtime {
            times = times.set_modified(m);
        }
        let creds = self.current_vfs_creds();
        if let Some(path) = raw_path {
            let vpath = self.normalize_at(dirfd, path)?;
            self.check_landlock_resolved(&vpath, nofollow, LANDLOCK_ACCESS_FS_WRITE_FILE)?;
            self.check_path_traversal(&vpath, &creds)?;
            if vpath == Path::new("/etc/localtime") || vpath == Path::new("/etc/hostid") {
                if creds.fsuid == 0 || (creds.cap_effective & (1u64 << 1)) != 0 {
                    return Ok(());
                }
                return Err(EACCES);
            }
            if let Some((_mp, mount, rel)) = self.resolve_tmpfs_mount(&vpath) {
                let target_meta = self.lookup_effective_inode_meta(&vpath, nofollow);
                let mut m = mount.lock().unwrap();
                if !m.writable {
                    return Err(EROFS);
                }
                if !m.nodes.contains_key(&rel) {
                    return Err(ENOENT);
                }
                if let Some((ouid, ogid, omode, is_dir)) = target_meta {
                    if creds.enforced && !creds.has_fowner() && creds.fsuid != ouid {
                        if times_is_now {
                            Self::check_inode_dac(
                                ouid, ogid, omode, is_dir, &creds, false, true, false,
                            )?;
                        } else {
                            return Err(EPERM);
                        }
                    }
                }
                match m.nodes.get_mut(&rel) {
                    Some(TmpfsNode::File {
                        atime: na,
                        mtime: nm,
                        ..
                    })
                    | Some(TmpfsNode::Dir {
                        atime: na,
                        mtime: nm,
                        ..
                    })
                    | Some(TmpfsNode::Symlink {
                        atime: na,
                        mtime: nm,
                        ..
                    })
                    | Some(TmpfsNode::Dev {
                        atime: na,
                        mtime: nm,
                        ..
                    }) => {
                        if let Some(a) = atime {
                            *na = a;
                        }
                        if let Some(mt) = mtime {
                            *nm = mt;
                        }
                        return Ok(());
                    }
                    None => return Err(ENOENT),
                }
            }
            let anchored = self.resolve_vpath_anchored(&vpath, nofollow)?;
            if !anchored.writable {
                return Err(EROFS);
            }
            let meta =
                sysfs::stat_beneath_root(anchored.anchor_fd.as_fd(), &anchored.rel, !nofollow)?;
            let key_vp = if nofollow { &vpath } else { &anchored.vpath };
            let (ouid, ogid) = self.effective_host_owner_stat(key_vp, &meta);
            let omode = self.effective_host_mode_stat(key_vp, &meta);
            if creds.enforced && !creds.has_fowner() && creds.fsuid != ouid {
                if times_is_now {
                    Self::check_inode_dac(
                        ouid,
                        ogid,
                        omode,
                        meta.is_dir(),
                        &creds,
                        false,
                        true,
                        false,
                    )?;
                } else {
                    return Err(EPERM);
                }
            }
            let ts = [system_time_to_host_ts(atime), system_time_to_host_ts(mtime)];
            sysfs::utimens_beneath_root(anchored.anchor_fd.as_fd(), &anchored.rel, ts, !nofollow)
        } else {
            let (vpath, file_opt, dir_fd_opt) = match self.fds.get(&dirfd).map(|s| &s.entry) {
                Some(FdEntry::RegularFile {
                    file,
                    virtual_path,
                    ..
                }) => (virtual_path.clone(), Some(Arc::clone(file)), None),
                Some(FdEntry::Directory {
                    virtual_path,
                    dir_fd,
                    ..
                }) => (virtual_path.clone(), None, dir_fd.clone()),
                Some(FdEntry::TmpfsFile {
                    mount,
                    rel_path,
                    virtual_path,
                    ..
                })
                | Some(FdEntry::TmpfsDirectory {
                    mount,
                    rel_path,
                    virtual_path,
                    ..
                }) => {
                    let vp = virtual_path.clone();
                    let mount = Arc::clone(mount);
                    let rel = rel_path.clone();
                    self.check_landlock(&vp, LANDLOCK_ACCESS_FS_WRITE_FILE)?;
                    let mut m = mount.lock().unwrap();
                    if !m.writable {
                        return Err(EROFS);
                    }
                    if let Some(
                        TmpfsNode::File {
                            atime: na,
                            mtime: nm,
                            ..
                        }
                        | TmpfsNode::Dir {
                            atime: na,
                            mtime: nm,
                            ..
                        },
                    ) = m.nodes.get_mut(&rel)
                    {
                        if let Some(a) = atime {
                            *na = a;
                        }
                        if let Some(mt) = mtime {
                            *nm = mt;
                        }
                    }
                    return Ok(());
                }
                Some(_) => return Err(EINVAL),
                None => return Err(EBADF),
            };
            self.check_landlock(&vpath, LANDLOCK_ACCESS_FS_WRITE_FILE)?;
            let anc = self.resolve_vpath_anchored(&vpath, false)?;
            if !anc.writable {
                return Err(EROFS);
            }
            if let Some(file) = file_opt {
                file.set_times(times).map_err(|e| errno::from_io_error(&e))
            } else {
                let ts = [system_time_to_host_ts(atime), system_time_to_host_ts(mtime)];
                if let Some(dfd) = dir_fd_opt {
                    sysfs::utimens_beneath_root(dfd.as_fd(), "", ts, false)
                } else {
                    sysfs::utimens_beneath_root(anc.anchor_fd.as_fd(), &anc.rel, ts, true)
                }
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

    pub fn unix_socket_is_seqpacket(&self, fd: i32) -> bool {
        matches!(
            self.fds.get(&fd).map(|s| &s.entry),
            Some(FdEntry::UnixSocket(u)) if u.is_seqpacket()
        )
    }

    /// Narrow the virtual root to `subpath` inside the current jail, rebasing
    /// `cwd` and active mounts inside the new root, and return the canonical host
    /// path rules for co-permission dropping.
    pub fn chroot(
        &mut self,
        raw_path: &str,
        euid: u32,
        cap_effective: u64,
    ) -> Result<Vec<FsPathRule>, i32> {
        let can_bypass_dac = euid == 0 || (cap_effective & (1u64 << 1)) != 0; // CAP_DAC_OVERRIDE
        let vpath = self.normalize_at(AT_FDCWD, raw_path)?;
        let anc = self.resolve_vpath_anchored(&vpath, false)?;
        let new_root_vpath = anc.vpath;
        let host_path = anc.host_path;
        let writable = anc.writable;
        let meta = sysfs::stat_beneath_root(anc.anchor_fd.as_fd(), &anc.rel, true)?;
        if !meta.is_dir() {
            return Err(ENOTDIR);
        }
        if !can_bypass_dac && (meta.mode & 0o111) == 0 {
            return Err(EACCES);
        }
        if (cap_effective & (1u64 << 18)) == 0 {
            return Err(EPERM);
        }
        #[cfg(target_os = "linux")]
        let anchor_flags = sysfs::O_PATH | sysfs::O_DIRECTORY | sysfs::O_CLOEXEC;
        #[cfg(not(target_os = "linux"))]
        let anchor_flags = sysfs::O_RDONLY | sysfs::O_DIRECTORY | sysfs::O_CLOEXEC;
        let new_root_fd = sysfs::open_beneath_root(
            anc.anchor_fd.as_fd(),
            &anc.rel,
            anchor_flags,
            0,
            false,
        )?;
        self.root_dir = host_path.clone();
        self.root_dir_fd = Arc::new(new_root_fd);
        self.root_writable = self.root_writable && writable;
        if new_root_vpath != Path::new("/") {
            self.virtual_overlay_disabled = true;
        }

        // Rebase `cwd` if it lies inside `new_root_vpath`; otherwise clamp to `/` to
        // preserve strict jail confinement (never permitting `..` escape outside root).
        if let Ok(rel_cwd) = self.cwd.strip_prefix(&new_root_vpath) {
            self.cwd = if rel_cwd.as_os_str().is_empty() {
                PathBuf::from("/")
            } else {
                Path::new("/").join(rel_cwd)
            };
            self.cwd_outside_chroot = false;
        } else {
            self.cwd = PathBuf::from("/");
            self.cwd_outside_chroot = true;
        }

        // Rebase mounts that fall strictly inside `new_root_vpath`, dropping mounts outside.
        let mut next_binds = Vec::new();
        for mut b in self.bind_mounts.drain(..) {
            if let Ok(rel) = b.guest_path.strip_prefix(&new_root_vpath) {
                if !rel.as_os_str().is_empty() {
                    b.guest_path = Path::new("/").join(rel);
                    next_binds.push(b);
                }
            }
        }
        self.bind_mounts = next_binds;
        self.ro_binds = self
            .bind_mounts
            .iter()
            .filter(|b| !b.writable)
            .map(|b| MountSpec {
                host_path: b.host_path.clone(),
                guest_path: b.guest_path.clone(),
            })
            .collect();

        let mut next_tmpfs = BTreeMap::new();
        for (mp, m) in std::mem::take(&mut self.tmpfs_mounts) {
            if let Ok(rel) = mp.strip_prefix(&new_root_vpath) {
                let new_mp = if rel.as_os_str().is_empty() {
                    PathBuf::from("/")
                } else {
                    Path::new("/").join(rel)
                };
                next_tmpfs.insert(new_mp, m);
            }
        }
        self.tmpfs_mounts = next_tmpfs;

        let mut next_shared_tmpfs = Vec::new();
        for mp in std::mem::take(&mut self.shared_tmpfs_paths) {
            if let Ok(rel) = mp.strip_prefix(&new_root_vpath) {
                let new_mp = if rel.as_os_str().is_empty() {
                    PathBuf::from("/")
                } else {
                    Path::new("/").join(rel)
                };
                if !next_shared_tmpfs.contains(&new_mp) {
                    next_shared_tmpfs.push(new_mp);
                }
            }
        }
        self.shared_tmpfs_paths = next_shared_tmpfs;

        let mut next_attrs = BTreeMap::new();
        for (mp, meta) in std::mem::take(&mut self.mount_attrs) {
            if let Ok(rel) = mp.strip_prefix(&new_root_vpath) {
                let new_mp = if rel.as_os_str().is_empty() {
                    PathBuf::from("/")
                } else {
                    Path::new("/").join(rel)
                };
                next_attrs.insert(new_mp, meta);
            }
        }
        self.mount_attrs = next_attrs;

        let mut next_nosym = std::collections::BTreeSet::new();
        for mp in std::mem::take(&mut self.nosymfollow_mounts) {
            if let Ok(rel) = mp.strip_prefix(&new_root_vpath) {
                let new_mp = if rel.as_os_str().is_empty() {
                    PathBuf::from("/")
                } else {
                    Path::new("/").join(rel)
                };
                next_nosym.insert(new_mp);
            }
        }
        self.nosymfollow_mounts = next_nosym;

        let mut next_locked_ro = std::collections::BTreeSet::new();
        if !self.root_writable {
            next_locked_ro.insert(PathBuf::from("/"));
        }
        for mp in std::mem::take(&mut self.locked_ro_mounts) {
            if let Ok(rel) = mp.strip_prefix(&new_root_vpath) {
                let new_mp = if rel.as_os_str().is_empty() {
                    PathBuf::from("/")
                } else {
                    Path::new("/").join(rel)
                };
                next_locked_ro.insert(new_mp);
            }
        }
        self.locked_ro_mounts = next_locked_ro;

        let mut next_virts = BTreeMap::new();
        for (mp, kind) in std::mem::take(&mut self.virtual_mounts) {
            if let Ok(rel) = mp.strip_prefix(&new_root_vpath) {
                if !rel.as_os_str().is_empty() {
                    next_virts.insert(Path::new("/").join(rel), kind);
                }
            }
        }
        self.virtual_mounts = next_virts;

        Ok(self.active_landlock_rules())
    }

    fn is_open_virtual_dirfd(&self, dirfd: i32, raw_path: &str) -> bool {
        !raw_path.starts_with('/')
            && dirfd != AT_FDCWD
            && matches!(
                self.fds.get(&dirfd).map(|s| &s.entry),
                Some(FdEntry::VirtualDirectory { .. })
            )
    }

    fn lookup_virtual_direct(
        &self,
        vpath: &Path,
        proc_snap: &ProcSnapshot,
    ) -> Option<VirtualTarget> {
        if let Some(s) = vpath.to_str() {
            if s == "/proc/mounts" || s == "/proc/self/mounts" || s == "/proc/thread-self/mounts" {
                return Some(VirtualTarget::ReadOnlyFile(self.render_proc_mounts()));
            }
            if s == "/proc/self/mountinfo" || s == "/proc/thread-self/mountinfo" {
                return Some(VirtualTarget::ReadOnlyFile(self.render_proc_mountinfo()));
            }
        }
        lookup_virtual_path(vpath, proc_snap, &self.virt)
    }

    fn lookup_virtual_for(
        &self,
        dirfd: i32,
        raw_path: &str,
        vpath: &Path,
        proc_snap: &ProcSnapshot,
    ) -> Option<VirtualTarget> {
        if self.virtual_overlay_disabled && !self.is_open_virtual_dirfd(dirfd, raw_path) {
            return None;
        }
        self.lookup_virtual_direct(vpath, proc_snap)
    }

    fn active_landlock_rules(&self) -> Vec<FsPathRule> {
        let rw_access = LANDLOCK_ACCESS_FS_ALL_READ
            | LANDLOCK_ACCESS_FS_ALL_WRITE
            | LANDLOCK_ACCESS_FS_EXECUTE;
        let ro_access = LANDLOCK_ACCESS_FS_ALL_READ | LANDLOCK_ACCESS_FS_EXECUTE;
        let mut rules = vec![FsPathRule {
            host_path: self.root_dir.clone(),
            allowed_access: if self.root_writable {
                rw_access
            } else {
                ro_access
            },
        }];
        for b in &self.bind_mounts {
            rules.push(FsPathRule {
                host_path: b.host_path.clone(),
                allowed_access: if b.writable { rw_access } else { ro_access },
            });
        }
        rules
    }

    /// Pivot the guest root filesystem to `new_root_raw`, mounting the previous
    /// root at `put_old_raw` (which must lie at or underneath `new_root_raw`),
    /// matching Linux `pivot_root(2)` for OCI/container rootfs isolation.
    pub fn pivot_root(&mut self, new_root_raw: &str, put_old_raw: &str) -> Result<(), i32> {
        let new_vpath = self.normalize_at(AT_FDCWD, new_root_raw)?;
        let old_vpath = self.normalize_at(AT_FDCWD, put_old_raw)?;

        // Inspect both `new_root` and `put_old`, supporting both host-backed mounts
        // and in-memory `tmpfs_mounts` (e.g. after `chroot` + Landlock).
        let check_dir = |vp: &Path| -> Result<(Option<PathBuf>, bool), i32> {
            if let Some((_mp, m, rel)) = self.resolve_tmpfs_mount(vp) {
                let g = m.lock().unwrap();
                match g.nodes.get(&rel) {
                    Some(TmpfsNode::Dir { .. }) => Ok((None, g.writable)),
                    Some(_) => Err(ENOTDIR),
                    None => Err(ENOENT),
                }
            } else {
                let (_rvp, host, writable) = self.resolve_vpath(vp, false)?;
                let meta = std::fs::metadata(&host).map_err(|e| errno::from_io_error(&e))?;
                if !meta.is_dir() {
                    return Err(ENOTDIR);
                }
                Ok((Some(host), writable))
            }
        };

        let (new_host_opt, new_writable) = check_dir(&new_vpath)?;
        let (_old_host_opt, _) = check_dir(&old_vpath)?;

        if new_vpath == Path::new("/") {
            return Err(EBUSY);
        }
        // On Linux, `new_root` must be a mountpoint different from the current root mount
        // when pivoting off an explicit tmpfs root (`pivot_root01`); in jailed `--sandbox`
        // rootfs containers (`phase14`) where `/` is a host subdir, allow pivoting into a
        // subdirectory of the jail.
        let new_is_mount = self.tmpfs_mounts.contains_key(&new_vpath)
            || self.bind_mounts.iter().any(|b| b.guest_path == new_vpath)
            || self.virtual_mounts.contains_key(&new_vpath);
        if !new_is_mount
            && (self.tmpfs_mounts.contains_key(Path::new("/"))
                || self.shared_tmpfs_paths.iter().any(|p| p == Path::new("/")))
        {
            return Err(EBUSY);
        }
        if !old_vpath.starts_with(&new_vpath) {
            return Err(EINVAL);
        }
        // `put_old` must not be on a different mount than `new_root` (or same as `/` mount).
        let put_old_in_new = match old_vpath.strip_prefix(&new_vpath) {
            Ok(rel) if rel.as_os_str().is_empty() => PathBuf::from("/"),
            Ok(rel) => Path::new("/").join(rel),
            Err(_) => return Err(EINVAL),
        };
        let put_old_is_separate_mount = old_vpath != new_vpath
            && (self.tmpfs_mounts.contains_key(&old_vpath)
                || self.bind_mounts.iter().any(|b| b.guest_path == old_vpath));
        if put_old_is_separate_mount {
            return Err(EBUSY);
        }

        let prev_root_dir = self.root_dir.clone();
        let prev_root_fd = Arc::clone(&self.root_dir_fd);
        let prev_root_writable = self.root_writable;

        let mut next_binds = Vec::new();
        for mut b in self.bind_mounts.drain(..) {
            if let Ok(rel) = b.guest_path.strip_prefix(&new_vpath) {
                if !rel.as_os_str().is_empty() {
                    b.guest_path = Path::new("/").join(rel);
                    next_binds.push(b);
                }
            } else if put_old_in_new != Path::new("/") {
                let rel_old = b.guest_path.strip_prefix("/").unwrap_or(&b.guest_path);
                b.guest_path = put_old_in_new.join(rel_old);
                next_binds.push(b);
            }
        }
        if put_old_in_new != Path::new("/") {
            next_binds.push(BindMount::with_dir_fd(
                prev_root_dir,
                put_old_in_new.clone(),
                prev_root_writable,
                true,
                prev_root_fd,
            ));
        }
        self.bind_mounts = next_binds;
        self.ro_binds = self
            .bind_mounts
            .iter()
            .filter(|b| !b.writable)
            .map(|b| MountSpec {
                host_path: b.host_path.clone(),
                guest_path: b.guest_path.clone(),
            })
            .collect();

        let mut next_tmpfs = BTreeMap::new();
        for (mp, m) in std::mem::take(&mut self.tmpfs_mounts) {
            if let Ok(rel) = mp.strip_prefix(&new_vpath) {
                let new_mp = if rel.as_os_str().is_empty() {
                    PathBuf::from("/")
                } else {
                    Path::new("/").join(rel)
                };
                next_tmpfs.insert(new_mp, m);
            } else if put_old_in_new != Path::new("/") {
                let rel_old = mp.strip_prefix("/").unwrap_or(&mp);
                next_tmpfs.insert(put_old_in_new.join(rel_old), m);
            }
        }
        self.tmpfs_mounts = next_tmpfs;

        let mut next_shared_tmpfs = Vec::new();
        for mp in std::mem::take(&mut self.shared_tmpfs_paths) {
            if let Ok(rel) = mp.strip_prefix(&new_vpath) {
                let new_mp = if rel.as_os_str().is_empty() {
                    PathBuf::from("/")
                } else {
                    Path::new("/").join(rel)
                };
                if !next_shared_tmpfs.contains(&new_mp) {
                    next_shared_tmpfs.push(new_mp);
                }
            }
        }
        self.shared_tmpfs_paths = next_shared_tmpfs;

        let mut next_attrs = BTreeMap::new();
        for (mp, meta) in std::mem::take(&mut self.mount_attrs) {
            if let Ok(rel) = mp.strip_prefix(&new_vpath) {
                let new_mp = if rel.as_os_str().is_empty() {
                    PathBuf::from("/")
                } else {
                    Path::new("/").join(rel)
                };
                next_attrs.insert(new_mp, meta);
            }
        }
        self.mount_attrs = next_attrs;

        let mut next_nosym = std::collections::BTreeSet::new();
        for mp in std::mem::take(&mut self.nosymfollow_mounts) {
            if let Ok(rel) = mp.strip_prefix(&new_vpath) {
                let new_mp = if rel.as_os_str().is_empty() {
                    PathBuf::from("/")
                } else {
                    Path::new("/").join(rel)
                };
                next_nosym.insert(new_mp);
            }
        }
        self.nosymfollow_mounts = next_nosym;

        let mut next_locked_ro = std::collections::BTreeSet::new();
        if !self.root_writable {
            next_locked_ro.insert(PathBuf::from("/"));
        }
        for mp in std::mem::take(&mut self.locked_ro_mounts) {
            if let Ok(rel) = mp.strip_prefix(&new_vpath) {
                let new_mp = if rel.as_os_str().is_empty() {
                    PathBuf::from("/")
                } else {
                    Path::new("/").join(rel)
                };
                next_locked_ro.insert(new_mp);
            }
        }
        self.locked_ro_mounts = next_locked_ro;

        let mut next_virts = BTreeMap::new();
        for (mp, kind) in std::mem::take(&mut self.virtual_mounts) {
            if let Ok(rel) = mp.strip_prefix(&new_vpath) {
                if !rel.as_os_str().is_empty() {
                    next_virts.insert(Path::new("/").join(rel), kind);
                }
            }
        }
        self.virtual_mounts = next_virts;

        if let Ok(rel_cwd) = self.cwd.strip_prefix(&new_vpath) {
            self.cwd = if rel_cwd.as_os_str().is_empty() {
                PathBuf::from("/")
            } else {
                Path::new("/").join(rel_cwd)
            };
        } else if self.cwd == Path::new("/") || put_old_in_new == Path::new("/") {
            self.cwd = PathBuf::from("/");
        } else {
            let rel_old = self.cwd.strip_prefix("/").unwrap_or(&self.cwd);
            self.cwd = put_old_in_new.join(rel_old);
        }

        if let Some(new_host) = new_host_opt {
            if let Ok(new_fd) = sysfs::open_dir_anchor(&new_host) {
                self.root_dir_fd = Arc::new(new_fd);
            }
            self.root_dir = new_host;
        }
        self.root_writable = self.root_writable && new_writable;
        Ok(())
    }

    pub fn getdents64(&mut self, fd: i32, max_bytes: usize) -> Result<Vec<u8>, i32> {
        let dir_ctx = self.fds.get(&fd).and_then(|s| match &s.entry {
            FdEntry::Directory {
                virtual_path,
                dir_fd,
                ..
            } => {
                let mflags = self.effective_mount_flags(virtual_path);
                let anchor = if let Some(dfd) = dir_fd {
                    Some((Arc::clone(dfd), String::new()))
                } else {
                    self.resolve_vpath_anchored(virtual_path, false)
                        .ok()
                        .map(|a| (a.anchor_fd, a.rel))
                };
                Some((mflags, anchor))
            }
            _ => None,
        });
        let slot = self.fds.get_mut(&fd).ok_or(EBADF)?;
        match &mut slot.entry {
            FdEntry::VirtualDirectory {
                entries, cursor, ..
            } => encode_dirents(entries, cursor, max_bytes),
            FdEntry::Directory {
                entries, cursor, ..
            } => {
                // Linux `IS_DEADDIR` semantics: reading an unlinked open directory FD
                // (`st_nlink == 0`) must fail with `ENOENT` instead of returning `.` and `..`.
                if let Some((_, Some((ref anchor_fd, ref rel)))) = dir_ctx {
                    if rel.is_empty()
                        && sysfs::fstat_fd(anchor_fd.as_fd()).is_ok_and(|m| m.nlink == 0)
                    {
                        return Err(ENOENT);
                    }
                }
                if entries.is_none() {
                    let (dir_mount_flags, anchor_opt) = dir_ctx.unwrap_or((0, None));
                    let (anchor_fd, rel) = anchor_opt.ok_or(ENOENT)?;
                    let suppress_dir_atime =
                        (dir_mount_flags & (MS_NOATIME | MS_NODIRATIME)) != 0;
                    let strict_dir_atime =
                        !suppress_dir_atime && (dir_mount_flags & MS_STRICTATIME) != 0;
                    let prev_atime = if suppress_dir_atime {
                        sysfs::stat_beneath_root(anchor_fd.as_fd(), &rel, true)
                            .ok()
                            .map(|m| sysfs::HostTimeSpec::Exact {
                                sec: m.atime_sec,
                                nsec: m.atime_nsec,
                            })
                    } else {
                        None
                    };
                    let mut list =
                        vec![(1u64, 4u8, ".".to_string()), (1u64, 4u8, "..".to_string())];
                    let ents = sysfs::readdir_beneath_root(anchor_fd.as_fd(), &rel)?;
                    for ent in ents {
                        let dtype = if ent.dtype != 0 {
                            ent.dtype
                        } else {
                            let child_rel = if rel.is_empty() {
                                ent.name.clone()
                            } else {
                                format!("{rel}/{}", ent.name)
                            };
                            match sysfs::stat_beneath_root(anchor_fd.as_fd(), &child_rel, false) {
                                Ok(m) if m.is_dir() => 4,
                                Ok(m) if m.is_file() => 8,
                                Ok(m) if m.is_symlink() => 10,
                                _ => 0,
                            }
                        };
                        list.push((ent.ino, dtype, ent.name));
                    }
                    if let Some(at) = prev_atime {
                        let _ = sysfs::utimens_beneath_root(
                            anchor_fd.as_fd(),
                            &rel,
                            [at, sysfs::HostTimeSpec::Omit],
                            true,
                        );
                    } else if strict_dir_atime {
                        let _ = sysfs::utimens_beneath_root(
                            anchor_fd.as_fd(),
                            &rel,
                            [sysfs::HostTimeSpec::Now, sysfs::HostTimeSpec::Omit],
                            true,
                        );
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
            FdEntry::TmpfsDirectory {
                mount,
                rel_path,
                entries,
                cursor,
                ..
            } => {
                if entries.is_none() {
                    let list = mount.lock().unwrap().list_dir(rel_path)?;
                    *entries = Some(list);
                }
                let list = entries.as_ref().unwrap();
                encode_dirents(list, cursor, max_bytes)
            }
            _ => Err(ENOTDIR),
        }
    }

    pub fn mkdirat_as(
        &mut self,
        dirfd: i32,
        raw_path: &str,
        mode: u32,
        umask: u32,
        can_bypass_dac: bool,
    ) -> Result<(), i32> {
        let vpath = self.normalize_at(dirfd, raw_path)?;
        self.check_landlock_resolved(&vpath, true, LANDLOCK_ACCESS_FS_MAKE_DIR)?;
        let creds = self.current_vfs_creds();
        let parent_vp = vpath.parent().unwrap_or(Path::new("/")).to_path_buf();
        self.check_parent_write_and_sticky(&vpath, None, &creds)?;
        let (create_uid, create_gid, final_mode) =
            self.compute_create_owner_and_mode(&parent_vp, mode, umask, true, &creds);
        if let Some((_mp, mount, rel)) = self.resolve_tmpfs_mount(&vpath) {
            let mut m = mount.lock().unwrap();
            if !m.writable {
                return Err(EROFS);
            }
            if m.nodes.contains_key(&rel) {
                return Err(EEXIST);
            }
            m.parent_is_dir(&rel)?;
            let ino = m.alloc_ino();
            let now = SystemTime::now();
            m.nodes.insert(
                rel,
                TmpfsNode::Dir {
                    ino,
                    mode: final_mode,
                    atime: now,
                    mtime: now,
                },
            );
            drop(m);
            self.virt_owners.insert(vpath.clone(), (create_uid, create_gid));
            self.virt_modes.insert(vpath.clone(), final_mode);
            self.emit_inotify(&vpath, IN_CREATE | IN_ISDIR, 0);
            return Ok(());
        }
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
        let anchored = self.resolve_vpath_anchored(&vpath, true)?;
        if !anchored.writable {
            return Err(EROFS);
        }
        match sysfs::mkdir_beneath_root(anchored.anchor_fd.as_fd(), &anchored.rel, final_mode) {
            Ok(()) => {}
            Err(EACCES) if can_bypass_dac => {
                let parent_rel = Path::new(&anchored.rel)
                    .parent()
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_default();
                if let Ok(pmeta) =
                    sysfs::stat_beneath_root(anchored.anchor_fd.as_fd(), &parent_rel, true)
                {
                    let orig = pmeta.permissions_mode();
                    if sysfs::chmod_beneath_root(
                        anchored.anchor_fd.as_fd(),
                        &parent_rel,
                        orig | 0o700,
                        true,
                    )
                    .is_ok()
                    {
                        let res = sysfs::mkdir_beneath_root(
                            anchored.anchor_fd.as_fd(),
                            &anchored.rel,
                            final_mode,
                        );
                        let _ = sysfs::chmod_beneath_root(
                            anchored.anchor_fd.as_fd(),
                            &parent_rel,
                            orig,
                            true,
                        );
                        res?;
                    } else {
                        return Err(EACCES);
                    }
                } else {
                    return Err(EACCES);
                }
            }
            Err(e) => return Err(e),
        }
        let _ = sysfs::chmod_beneath_root(
            anchored.anchor_fd.as_fd(),
            &anchored.rel,
            final_mode,
            false,
        );
        self.virt_owners.insert(vpath.clone(), (create_uid, create_gid));
        self.virt_modes.insert(vpath.clone(), final_mode);
        self.emit_inotify(&vpath, IN_CREATE | IN_ISDIR, 0);
        Ok(())
    }

    pub fn mkdirat(
        &mut self,
        dirfd: i32,
        raw_path: &str,
        mode: u32,
        umask: u32,
    ) -> Result<(), i32> {
        self.mkdirat_as(dirfd, raw_path, mode, umask, false)
    }

    pub fn prepare_mknodat(
        &mut self,
        dirfd: i32,
        raw_path: &str,
        mode: u32,
        rdev: u64,
        umask: u32,
    ) -> Result<Option<(PathBuf, u32)>, i32> {
        let vpath = self.normalize_at(dirfd, raw_path)?;
        let ftype = mode & S_IFMT;
        let creds = self.current_vfs_creds();
        let req_ll = match ftype {
            0 | S_IFREG => Some(LANDLOCK_ACCESS_FS_MAKE_REG),
            S_IFCHR => Some(LANDLOCK_ACCESS_FS_MAKE_CHAR),
            S_IFBLK => Some(LANDLOCK_ACCESS_FS_MAKE_BLOCK),
            S_IFIFO => Some(LANDLOCK_ACCESS_FS_MAKE_FIFO),
            S_IFSOCK => Some(LANDLOCK_ACCESS_FS_MAKE_SOCK),
            _ => None,
        };
        if let Some(acc) = req_ll {
            self.check_landlock_resolved(&vpath, true, acc)?;
        }
        if matches!(ftype, S_IFCHR | S_IFBLK) && !creds.has_mknod() {
            return Err(EPERM);
        }
        // Check read-only mount (`EROFS`) before parent write DAC (`mknod07`).
        if let Some((_mp, mount, _rel)) = self.resolve_tmpfs_mount(&vpath) {
            if !mount.lock().unwrap().writable {
                return Err(EROFS);
            }
        } else if let Ok((_, _, writable)) = self.resolve_vpath(&vpath, true) {
            if !writable {
                return Err(EROFS);
            }
        }
        self.check_parent_write_and_sticky(&vpath, None, &creds)?;
        let parent_vp = vpath.parent().unwrap_or(Path::new("/")).to_path_buf();
        let (create_uid, create_gid, final_mode) =
            self.compute_create_owner_and_mode(&parent_vp, mode, umask, false, &creds);
        // Pure-Rust in-memory tmpfs / devtmpfs device & regular nodes (zero host mknod).
        if let Some((_mp, mount, rel)) = self.resolve_tmpfs_mount(&vpath) {
            let mut m = mount.lock().unwrap();
            if !m.writable {
                return Err(EROFS);
            }
            if m.nodes.contains_key(&rel) {
                return Err(EEXIST);
            }
            m.parent_is_dir(&rel)?;
            let now = SystemTime::now();
            let ino = m.alloc_ino();
            match ftype {
                0 | S_IFREG => {
                    m.nodes.insert(
                        rel,
                        TmpfsNode::File {
                            ino,
                            data: Arc::new(Mutex::new(Vec::new())),
                            mode: final_mode,
                            atime: now,
                            mtime: now,
                        },
                    );
                }
                S_IFBLK | S_IFCHR | S_IFIFO | S_IFSOCK => {
                    m.nodes.insert(
                        rel,
                        TmpfsNode::Dev {
                            ino,
                            mode: ftype | final_mode,
                            rdev,
                            atime: now,
                            mtime: now,
                        },
                    );
                }
                _ => return Err(EINVAL),
            }
            drop(m);
            self.virt_owners.insert(vpath.clone(), (create_uid, create_gid));
            self.virt_modes.insert(vpath.clone(), final_mode);
            self.emit_inotify(&vpath, IN_CREATE, 0);
            return Ok(None);
        }
        match ftype {
            0 | S_IFREG => {
                self.check_landlock(&vpath, LANDLOCK_ACCESS_FS_MAKE_REG)?;
                let anchored = self.resolve_vpath_anchored(&vpath, true)?;
                if !anchored.writable {
                    return Err(EROFS);
                }
                if !self.landlock_domains.is_empty() {
                    if sysfs::stat_beneath_root(anchored.anchor_fd.as_fd(), &anchored.rel, false)
                        .is_ok()
                    {
                        return Err(EEXIST);
                    }
                    let parent_rel = Path::new(&anchored.rel)
                        .parent()
                        .map(|p| p.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    if !parent_rel.is_empty()
                        && sysfs::stat_beneath_root(anchored.anchor_fd.as_fd(), &parent_rel, true)
                            .is_err()
                    {
                        return Err(ENOENT);
                    }
                    self.virt_owners.insert(vpath.clone(), (create_uid, create_gid));
                    self.virt_modes.insert(vpath.clone(), final_mode);
                    self.emit_inotify(&vpath, IN_CREATE, 0);
                    return Ok(Some((anchored.host_path, S_IFREG | final_mode)));
                }
                let owned_fd = sysfs::open_beneath_root(
                    anchored.anchor_fd.as_fd(),
                    &anchored.rel,
                    sysfs::O_WRONLY | sysfs::O_CREAT | sysfs::O_EXCL | sysfs::O_CLOEXEC,
                    final_mode,
                    false,
                )?;
                let file = File::from(owned_fd);
                let _ = file.set_permissions(Permissions::from_mode(final_mode));
                self.virt_owners.insert(vpath.clone(), (create_uid, create_gid));
                self.virt_modes.insert(vpath.clone(), final_mode);
                self.emit_inotify(&vpath, IN_CREATE, 0);
                Ok(None)
            }
            S_IFIFO => {
                self.check_landlock(&vpath, LANDLOCK_ACCESS_FS_MAKE_FIFO)?;
                let anchored = self.resolve_vpath_anchored(&vpath, true)?;
                if !anchored.writable {
                    return Err(EROFS);
                }
                if sysfs::stat_beneath_root(anchored.anchor_fd.as_fd(), &anchored.rel, false)
                    .is_ok()
                {
                    return Err(EEXIST);
                }
                let parent_rel = Path::new(&anchored.rel)
                    .parent()
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_default();
                if !parent_rel.is_empty()
                    && sysfs::stat_beneath_root(anchored.anchor_fd.as_fd(), &parent_rel, true)
                        .is_err()
                {
                    return Err(ENOENT);
                }
                self.virt_owners.insert(vpath.clone(), (create_uid, create_gid));
                self.virt_modes.insert(vpath.clone(), final_mode);
                self.emit_inotify(&vpath, IN_CREATE, 0);
                Ok(Some((anchored.host_path, final_mode)))
            }
            S_IFCHR | S_IFBLK | S_IFSOCK => {
                let anchored = self.resolve_vpath_anchored(&vpath, true)?;
                if !anchored.writable {
                    return Err(EROFS);
                }
                if self.virt_devs.contains_key(&vpath)
                    || sysfs::stat_beneath_root(anchored.anchor_fd.as_fd(), &anchored.rel, false)
                        .is_ok()
                {
                    return Err(EEXIST);
                }
                let parent_rel = Path::new(&anchored.rel)
                    .parent()
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_default();
                if !parent_rel.is_empty() {
                    let pmeta =
                        sysfs::stat_beneath_root(anchored.anchor_fd.as_fd(), &parent_rel, true)?;
                    if !pmeta.is_dir() {
                        return Err(ENOTDIR);
                    }
                }
                self.virt_devs.insert(vpath.clone(), (ftype | final_mode, rdev));
                self.virt_owners.insert(vpath.clone(), (create_uid, create_gid));
                self.virt_modes.insert(vpath.clone(), final_mode);
                self.emit_inotify(&vpath, IN_CREATE, 0);
                Ok(None)
            }
            _ => Err(EINVAL),
        }
    }

    pub fn unlinkat(&mut self, dirfd: i32, raw_path: &str, flags: i32) -> Result<(), i32> {
        if (flags & !AT_REMOVEDIR) != 0 {
            return Err(EINVAL);
        }
        let is_rmdir = (flags & AT_REMOVEDIR) != 0;
        if is_rmdir {
            let trimmed = raw_path.trim_end_matches('/');
            if trimmed == "." || trimmed.ends_with("/.") {
                return Err(EINVAL);
            }
        }
        let vpath = self.normalize_at(dirfd, raw_path)?;
        let req = if is_rmdir {
            LANDLOCK_ACCESS_FS_REMOVE_DIR
        } else {
            LANDLOCK_ACCESS_FS_REMOVE_FILE
        };
        self.check_landlock_resolved(&vpath, true, req)?;

        if is_rmdir
            && (vpath == Path::new("/")
                || self.tmpfs_mounts.contains_key(&vpath)
                || self.virtual_mounts.contains_key(&vpath)
                || self.bind_mounts.iter().any(|b| b.guest_path == vpath))
        {
            return Err(EBUSY);
        }

        let creds = self.current_vfs_creds();
        let target_uid = self
            .lookup_effective_inode_meta(&vpath, true)
            .map(|(u, _, _, _)| u);
        self.check_parent_write_and_sticky(&vpath, target_uid, &creds)?;
        self.check_not_immutable_or_append(&vpath, false)?;
        if let Some(parent) = vpath.parent() {
            self.check_not_immutable_or_append(parent, false)?;
        }

        if !is_rmdir && self.virt_devs.remove(&vpath).is_some() {
            self.remove_virt_metadata(&vpath);
            self.emit_inotify(&vpath, IN_DELETE, 0);
            return Ok(());
        }

        if let Some((_mp, mount, rel)) = self.resolve_tmpfs_mount(&vpath) {
            let mut m = mount.lock().unwrap();
            if !m.writable {
                return Err(EROFS);
            }
            match m.nodes.get(&rel) {
                None => return Err(ENOENT),
                Some(TmpfsNode::Dir { .. }) if !is_rmdir => return Err(EISDIR),
                Some(TmpfsNode::Dir { .. }) => {
                    if rel == Path::new("/") {
                        return Err(EBUSY);
                    }
                    let has_children = m
                        .nodes
                        .keys()
                        .any(|k| k != &rel && k.parent() == Some(rel.as_path()));
                    if has_children {
                        return Err(ENOTEMPTY);
                    }
                    m.nodes.remove(&rel);
                    drop(m);
                    self.remove_virt_metadata(&vpath);
                    self.emit_inotify(&vpath, IN_DELETE | IN_ISDIR, 0);
                    return Ok(());
                }
                Some(_) if is_rmdir => return Err(ENOTDIR),
                Some(_) => {
                    if let Some(TmpfsNode::File { data, .. }) = m.nodes.remove(&rel) {
                        let old_len = data.lock().unwrap().len();
                        m.adjust_used_bytes(old_len, 0);
                    }
                    drop(m);
                    self.punched_holes.remove(&vpath);
                    self.remove_virt_metadata(&vpath);
                    self.emit_inotify(&vpath, IN_DELETE, 0);
                    return Ok(());
                }
            }
        }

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

        let anchored = self.resolve_vpath_anchored(&vpath, true)?;
        if !anchored.writable {
            return Err(EROFS);
        }
        if is_rmdir {
            sysfs::unlink_beneath_root(anchored.anchor_fd.as_fd(), &anchored.rel, sysfs::AT_REMOVEDIR)?;
            self.remove_virt_metadata(&vpath);
            self.emit_inotify(&vpath, IN_DELETE | IN_ISDIR, 0);
            self.emit_inotify_self(&vpath, IN_DELETE_SELF, true);
        } else {
            let (nlink_before, file_len_before) =
                sysfs::stat_beneath_root(anchored.anchor_fd.as_fd(), &anchored.rel, false)
                    .map(|m| (m.nlink, if m.is_file() { m.size } else { 0 }))
                    .unwrap_or((1, 0));
            let unlink_rel = if raw_path.ends_with('/') {
                format!("{}/", anchored.rel)
            } else {
                anchored.rel.clone()
            };
            sysfs::unlink_beneath_root(anchored.anchor_fd.as_fd(), &unlink_rel, 0)?;
            if file_len_before > 0 {
                self.release_tmpfs_quota(&vpath, file_len_before as usize);
            }
            self.inode_flags.remove(&vpath);
            self.remove_virt_metadata(&vpath);
            self.emit_inotify(&vpath, IN_DELETE, 0);
            self.emit_inotify_self(&vpath, IN_ATTRIB, false);
            if nlink_before <= 1 {
                self.emit_inotify_self(&vpath, IN_DELETE_SELF, true);
            }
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
        self.check_landlock_refer_resolved(&old_vpath, &new_vpath)?;
        self.check_landlock_resolved(&old_vpath, true, LANDLOCK_ACCESS_FS_REMOVE_FILE)?;
        self.check_landlock_resolved(&new_vpath, true, LANDLOCK_ACCESS_FS_MAKE_REG)?;

        let creds = self.current_vfs_creds();
        let old_meta = self.lookup_effective_inode_meta(&old_vpath, true);
        let new_meta = self.lookup_effective_inode_meta(&new_vpath, true);
        self.check_parent_write_and_sticky(&old_vpath, old_meta.map(|(u, _, _, _)| u), &creds)?;
        self.check_parent_write_and_sticky(&new_vpath, new_meta.map(|(u, _, _, _)| u), &creds)?;
        self.check_not_immutable_or_append(&old_vpath, false)?;
        self.check_not_immutable_or_append(&new_vpath, false)?;
        if let Some((ouid, ogid, omode, true)) = old_meta {
            if old_vpath.parent() != new_vpath.parent() {
                Self::check_inode_dac(ouid, ogid, omode, true, &creds, false, true, false)?;
            }
        }

        let old_tmpfs = self.resolve_tmpfs_mount(&old_vpath);
        let new_tmpfs = self.resolve_tmpfs_mount(&new_vpath);
        match (old_tmpfs, new_tmpfs) {
            (Some((_, m1, rel1)), Some((_, m2, rel2))) => {
                if !Arc::ptr_eq(&m1, &m2) {
                    return Err(EXDEV);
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
                let mut m = m1.lock().unwrap();
                if !m.writable {
                    return Err(EROFS);
                }
                if !m.nodes.contains_key(&rel1) {
                    return Err(ENOENT);
                }
                if rel1 == rel2 {
                    if (flags & RENAME_NOREPLACE) != 0 {
                        return Err(EEXIST);
                    }
                    return Ok(());
                }
                m.parent_is_dir(&rel2)?;
                if (flags & RENAME_NOREPLACE) != 0 && m.nodes.contains_key(&rel2) {
                    return Err(EEXIST);
                }
                if (flags & RENAME_EXCHANGE) != 0 {
                    if !m.nodes.contains_key(&rel2) {
                        return Err(ENOENT);
                    }
                    if rel1 != rel2 {
                        let n1 = m.nodes.remove(&rel1).unwrap();
                        let n2 = m.nodes.remove(&rel2).unwrap();
                        m.nodes.insert(rel2.clone(), n1);
                        m.nodes.insert(rel1.clone(), n2);
                    }
                } else if rel1 != rel2 {
                    if matches!(m.nodes.get(&rel2), Some(TmpfsNode::Dir { .. })) {
                        let has_children = m
                            .nodes
                            .keys()
                            .any(|k| k != &rel2 && k.parent() == Some(rel2.as_path()));
                        if has_children {
                            return Err(ENOTEMPTY);
                        }
                        if !matches!(m.nodes.get(&rel1), Some(TmpfsNode::Dir { .. })) {
                            return Err(EISDIR);
                        }
                    } else if matches!(m.nodes.get(&rel1), Some(TmpfsNode::Dir { .. }))
                        && m.nodes.contains_key(&rel2)
                    {
                        return Err(ENOTDIR);
                    }
                    let is_dir = matches!(m.nodes.get(&rel1), Some(TmpfsNode::Dir { .. }));
                    let node = m.nodes.remove(&rel1).unwrap();
                    m.nodes.insert(rel2.clone(), node);
                    if is_dir {
                        let subkeys: Vec<PathBuf> = m
                            .nodes
                            .keys()
                            .filter(|k| k.starts_with(&rel1) && *k != &rel1)
                            .cloned()
                            .collect();
                        for sk in subkeys {
                            if let Ok(tail) = sk.strip_prefix(&rel1) {
                                let moved = m.nodes.remove(&sk).unwrap();
                                m.nodes.insert(rel2.join(tail), moved);
                            }
                        }
                    }
                }
                drop(m);
                self.migrate_virt_metadata_on_rename(&old_vpath, &new_vpath);
                let cookie = self.inotify_cookie;
                self.inotify_cookie = self.inotify_cookie.wrapping_add(1).max(1);
                self.emit_inotify(&old_vpath, IN_MOVED_FROM, cookie);
                self.emit_inotify(&new_vpath, IN_MOVED_TO, cookie);
                self.emit_inotify_self(&old_vpath, IN_MOVE_SELF, false);
                // Linux dnotify DN_RENAME fires only when renaming within the same parent directory (`fcntl39`).
                match (old_vpath.parent(), new_vpath.parent()) {
                    (Some(op), Some(np)) if op == np => {
                        self.emit_dnotify_dir(op, DN_RENAME);
                    }
                    (op, np) => {
                        if let Some(p) = op {
                            self.emit_dnotify_dir(p, DN_DELETE);
                        }
                        if let Some(p) = np {
                            self.emit_dnotify_dir(p, DN_CREATE);
                        }
                    }
                }
                return Ok(());
            }
            (Some(_), None) | (None, Some(_)) => return Err(EXDEV),
            (None, None) => {}
        }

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
                let old_anc = self.resolve_vpath_anchored(&old_vpath, true)?;
                let new_anc = self.resolve_vpath_anchored(&new_vpath, true)?;
                if !old_anc.writable || !new_anc.writable {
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
                if old_vpath == new_vpath {
                    if sysfs::stat_beneath_root(old_anc.anchor_fd.as_fd(), &old_anc.rel, false)
                        .is_err()
                    {
                        return Err(ENOENT);
                    }
                    if (flags & RENAME_NOREPLACE) != 0 {
                        return Err(EEXIST);
                    }
                    return Ok(());
                }
                match sysfs::rename_beneath_root(
                    old_anc.anchor_fd.as_fd(),
                    &old_anc.rel,
                    new_anc.anchor_fd.as_fd(),
                    &new_anc.rel,
                    flags,
                ) {
                    Ok(()) => {}
                    Err(e) if (flags & RENAME_EXCHANGE) != 0 && matches!(e, EINVAL | EOPNOTSUPP | ENOSYS) => {
                        // Fallback 3-step dirfd-anchored exchange on host filesystems lacking `RENAME_EXCHANGE`.
                        if sysfs::stat_beneath_root(old_anc.anchor_fd.as_fd(), &old_anc.rel, false)
                            .is_err()
                            || sysfs::stat_beneath_root(new_anc.anchor_fd.as_fd(), &new_anc.rel, false)
                                .is_err()
                        {
                            return Err(ENOENT);
                        }
                        if old_anc.host_path != new_anc.host_path {
                            let new_parent = Path::new(&new_anc.rel)
                                .parent()
                                .map(|p| p.to_string_lossy().into_owned())
                                .unwrap_or_default();
                            let nonce = self.next_rand_u64();
                            let tmp_name = format!(
                                ".hypercage_xchg_{}_{nonce:016x}",
                                std::process::id()
                            );
                            let tmp_rel = if new_parent.is_empty() {
                                tmp_name
                            } else {
                                format!("{new_parent}/{tmp_name}")
                            };
                            sysfs::rename_beneath_root(
                                new_anc.anchor_fd.as_fd(),
                                &new_anc.rel,
                                new_anc.anchor_fd.as_fd(),
                                &tmp_rel,
                                0,
                            )?;
                            if let Err(err) = sysfs::rename_beneath_root(
                                old_anc.anchor_fd.as_fd(),
                                &old_anc.rel,
                                new_anc.anchor_fd.as_fd(),
                                &new_anc.rel,
                                0,
                            ) {
                                let _ = sysfs::rename_beneath_root(
                                    new_anc.anchor_fd.as_fd(),
                                    &tmp_rel,
                                    new_anc.anchor_fd.as_fd(),
                                    &new_anc.rel,
                                    0,
                                );
                                return Err(err);
                            }
                            if let Err(err) = sysfs::rename_beneath_root(
                                new_anc.anchor_fd.as_fd(),
                                &tmp_rel,
                                old_anc.anchor_fd.as_fd(),
                                &old_anc.rel,
                                0,
                            ) {
                                let _ = sysfs::rename_beneath_root(
                                    new_anc.anchor_fd.as_fd(),
                                    &new_anc.rel,
                                    old_anc.anchor_fd.as_fd(),
                                    &old_anc.rel,
                                    0,
                                );
                                let _ = sysfs::rename_beneath_root(
                                    new_anc.anchor_fd.as_fd(),
                                    &tmp_rel,
                                    new_anc.anchor_fd.as_fd(),
                                    &new_anc.rel,
                                    0,
                                );
                                return Err(err);
                            }
                        }
                    }
                    Err(e) => return Err(e),
                }
                self.migrate_virt_metadata_on_rename(&old_vpath, &new_vpath);
                let cookie = self.inotify_cookie;
                self.inotify_cookie = self.inotify_cookie.wrapping_add(1).max(1);
                self.emit_inotify(&old_vpath, IN_MOVED_FROM, cookie);
                self.emit_inotify(&new_vpath, IN_MOVED_TO, cookie);
                self.emit_inotify_self(&old_vpath, IN_MOVE_SELF, false);
                // Linux dnotify DN_RENAME fires only when renaming within the same parent directory (`fcntl39`).
                match (old_vpath.parent(), new_vpath.parent()) {
                    (Some(op), Some(np)) if op == np => {
                        self.emit_dnotify_dir(op, DN_RENAME);
                    }
                    (op, np) => {
                        if let Some(p) = op {
                            self.emit_dnotify_dir(p, DN_DELETE);
                        }
                        if let Some(p) = np {
                            self.emit_dnotify_dir(p, DN_CREATE);
                        }
                    }
                }
                if self.cwd == old_vpath {
                    self.cwd = new_vpath.clone();
                } else if let Ok(rel) = self.cwd.strip_prefix(&old_vpath) {
                    self.cwd = new_vpath.join(rel);
                }
                self.inotify_instances.retain(|w| {
                    if let Some(inst) = w.upgrade() {
                        inst.remap_watch_prefix(&old_vpath, &new_vpath);
                        true
                    } else {
                        false
                    }
                });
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
        self.linkat_with_creds(olddirfd, old_raw, newdirfd, new_raw, flags, 0, 0, u64::MAX, &[])
    }

    #[allow(clippy::too_many_arguments)]
    pub fn linkat_with_creds(
        &mut self,
        olddirfd: i32,
        old_raw: &str,
        newdirfd: i32,
        new_raw: &str,
        flags: i32,
        euid: u32,
        egid: u32,
        cap_effective: u64,
        groups: &[u32],
    ) -> Result<(), i32> {
        if (flags & !(AT_SYMLINK_FOLLOW | AT_EMPTY_PATH)) != 0 {
            return Err(EINVAL);
        }
        let follow = (flags & AT_SYMLINK_FOLLOW) != 0;
        let new_vpath = self.normalize_at(newdirfd, new_raw)?;
        self.check_landlock_resolved(&new_vpath, true, LANDLOCK_ACCESS_FS_MAKE_REG)?;
        let creds = self.current_vfs_creds();
        if !(old_raw.is_empty() && (flags & AT_EMPTY_PATH) != 0) {
            if let Ok(old_vp_chk) = self.normalize_at(olddirfd, old_raw) {
                self.check_path_traversal(&old_vp_chk, &creds)?;
            }
        }
        self.check_parent_write_and_sticky(&new_vpath, None, &creds)?;

        // Support linking an `O_TMPFILE` FD via `linkat(AT_FDCWD, "/proc/self/fd/N", ..., AT_SYMLINK_FOLLOW)`
        // or `linkat(fd, "", ..., AT_EMPTY_PATH)` (`openat03`).
        let o_tmpfile_fd = if old_raw.is_empty() && (flags & AT_EMPTY_PATH) != 0 {
            Some(olddirfd)
        } else if follow {
            let old_v = self.normalize_at(olddirfd, old_raw)?;
            let s = old_v.to_string_lossy();
            s.strip_prefix("/proc/self/fd/")
                .or_else(|| {
                    s.strip_prefix("/proc/")
                        .and_then(|r| r.split_once("/fd/").map(|(_, f)| f))
                })
                .and_then(|f| f.parse::<i32>().ok())
        } else {
            None
        };
        if let Some(tfd) = o_tmpfile_fd {
            if let Some(FdEntry::MemFd { name, data, .. }) = self.fds.get(&tfd).map(|s| &s.entry) {
                if let Some(rest) = name.strip_prefix(".o_tmpfile:") {
                    let mut parts = rest.split(':');
                    let saved_mode = parts
                        .next()
                        .and_then(|m| u32::from_str_radix(m, 8).ok())
                        .unwrap_or(0o600);
                    let excl = parts.next() == Some("1");
                    if excl {
                        return Err(ENOENT);
                    }
                    let bytes = data.lock().unwrap().clone();
                    if let Some((_mp, mount, rel)) = self.resolve_tmpfs_mount(&new_vpath) {
                        let mut m = mount.lock().unwrap();
                        if !m.writable {
                            return Err(EROFS);
                        }
                        if m.nodes.contains_key(&rel) {
                            return Err(EEXIST);
                        }
                        m.parent_is_dir(&rel)?;
                        let ino = m.alloc_ino();
                        let now = SystemTime::now();
                        m.nodes.insert(
                            rel,
                            TmpfsNode::File {
                                ino,
                                data: Arc::new(Mutex::new(bytes)),
                                mode: saved_mode,
                                atime: now,
                                mtime: now,
                            },
                        );
                        drop(m);
                        self.emit_inotify(&new_vpath, IN_CREATE, 0);
                        return Ok(());
                    }
                    let new_anc = self.resolve_vpath_anchored(&new_vpath, true)?;
                    if !new_anc.writable {
                        return Err(EROFS);
                    }
                    let owned_fd = sysfs::open_beneath_root(
                        new_anc.anchor_fd.as_fd(),
                        &new_anc.rel,
                        sysfs::O_WRONLY | sysfs::O_CREAT | sysfs::O_EXCL | sysfs::O_CLOEXEC,
                        0o600,
                        false,
                    )?;
                    let mut f = File::from(owned_fd);
                    f.write_all(&bytes).map_err(|e| errno::from_io_error(&e))?;
                    let _ = f.set_permissions(Permissions::from_mode(saved_mode & 0o777));
                    drop(f);
                    let norm_new = new_anc.vpath;
                    let mut final_mode = saved_mode;
                    let mut file_gid = egid;
                    if let Some(parent_vp) = norm_new.parent() {
                        let parent_rel = Path::new(&new_anc.rel)
                            .parent()
                            .map(|p| p.to_string_lossy().into_owned())
                            .unwrap_or_default();
                        let parent_mode = self
                            .virt_modes
                            .get(parent_vp)
                            .copied()
                            .or_else(|| {
                                sysfs::stat_beneath_root(
                                    new_anc.anchor_fd.as_fd(),
                                    &parent_rel,
                                    true,
                                )
                                .ok()
                                .map(|m| m.mode)
                            })
                            .unwrap_or(0);
                        if (parent_mode & 0o2000) != 0 {
                            if let Some(&(_, pgid)) = self.virt_owners.get(parent_vp) {
                                file_gid = pgid;
                            }
                            let has_cap_fsetid = euid == 0 || (cap_effective & (1u64 << 4)) != 0;
                            let in_group = egid == file_gid || groups.contains(&file_gid);
                            if !has_cap_fsetid && !in_group {
                                final_mode &= !0o2000;
                            }
                        }
                    }
                    self.virt_owners.insert(norm_new.clone(), (euid, file_gid));
                    self.virt_modes.insert(norm_new, final_mode);
                    self.emit_inotify(&new_vpath, IN_CREATE, 0);
                    return Ok(());
                }
            }
        }

        // Check tmpfs hardlink first (e.g. `git` lockfiles / object commits in `/tmp`).
        let old_tmpfs = if old_raw.is_empty() && (flags & AT_EMPTY_PATH) != 0 {
            match self.fds.get(&olddirfd).map(|s| &s.entry) {
                Some(FdEntry::TmpfsFile {
                    mount, rel_path, ..
                }) => Some((Arc::clone(mount), rel_path.clone())),
                Some(FdEntry::TmpfsDirectory { .. }) => return Err(EPERM),
                _ => None,
            }
        } else {
            let old_vpath = self.normalize_at(olddirfd, old_raw)?;
            self.resolve_tmpfs_mount(&old_vpath)
                .map(|(_, m, rel)| (m, rel))
        };
        let new_tmpfs = self.resolve_tmpfs_mount(&new_vpath);
        match (old_tmpfs, new_tmpfs) {
            (Some((m1, rel1)), Some((_, m2, rel2))) => {
                if !Arc::ptr_eq(&m1, &m2) {
                    return Err(EXDEV);
                }
                let mut m = m1.lock().unwrap();
                if !m.writable {
                    return Err(EROFS);
                }
                if m.nodes.contains_key(&rel2) {
                    return Err(EEXIST);
                }
                m.parent_is_dir(&rel2)?;
                let cloned = match m.nodes.get(&rel1) {
                    Some(TmpfsNode::File {
                        ino,
                        data,
                        mode,
                        atime,
                        mtime,
                    }) => TmpfsNode::File {
                        ino: *ino,
                        data: Arc::clone(data),
                        mode: *mode,
                        atime: *atime,
                        mtime: *mtime,
                    },
                    Some(TmpfsNode::Symlink {
                        ino,
                        target,
                        atime,
                        mtime,
                    }) => TmpfsNode::Symlink {
                        ino: *ino,
                        target: target.clone(),
                        atime: *atime,
                        mtime: *mtime,
                    },
                    Some(TmpfsNode::Dev {
                        ino,
                        mode,
                        rdev,
                        atime,
                        mtime,
                    }) => TmpfsNode::Dev {
                        ino: *ino,
                        mode: *mode,
                        rdev: *rdev,
                        atime: *atime,
                        mtime: *mtime,
                    },
                    Some(TmpfsNode::Dir { .. }) => return Err(EPERM),
                    None => return Err(ENOENT),
                };
                m.nodes.insert(rel2, cloned);
                drop(m);
                self.emit_inotify(&new_vpath, IN_CREATE, 0);
                return Ok(());
            }
            (Some(_), None) | (None, Some(_)) => return Err(EXDEV),
            (None, None) => {}
        }

        let old_anc = if old_raw.is_empty() && (flags & AT_EMPTY_PATH) != 0 {
            let old_vp = match self.fds.get(&olddirfd).map(|s| &s.entry) {
                Some(FdEntry::RegularFile { virtual_path, .. })
                | Some(FdEntry::PathOnly { virtual_path, .. }) => virtual_path.clone(),
                Some(FdEntry::Directory { .. }) => return Err(EPERM),
                Some(FdEntry::VirtualReadOnly { .. })
                | Some(FdEntry::VirtualProcWritable { .. })
                | Some(FdEntry::VirtualDirectory { .. }) => return Err(EXDEV),
                Some(_) => return Err(ENOENT),
                None => return Err(EBADF),
            };
            self.resolve_vpath_anchored(&old_vp, true)?
        } else {
            let old_vpath = self.normalize_at(olddirfd, old_raw)?;
            let is_pseudo = |p: &Path| {
                let s = p.to_string_lossy();
                s == "/proc"
                    || s.starts_with("/proc/")
                    || s == "/sys"
                    || s.starts_with("/sys/")
            };
            if is_pseudo(&old_vpath) || is_pseudo(&new_vpath) {
                return Err(EXDEV);
            }
            self.resolve_vpath_anchored(&old_vpath, !follow)?
        };
        let new_anc = self.resolve_vpath_anchored(&new_vpath, true)?;
        if !new_anc.writable {
            return Err(EROFS);
        }
        sysfs::link_beneath_root(
            old_anc.anchor_fd.as_fd(),
            &old_anc.rel,
            new_anc.anchor_fd.as_fd(),
            &new_anc.rel,
            follow,
        )?;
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
        self.check_landlock_resolved(&link_vpath, true, LANDLOCK_ACCESS_FS_MAKE_SYM)?;
        let creds = self.current_vfs_creds();
        self.check_parent_write_and_sticky(&link_vpath, None, &creds)?;
        if let Some((_mp, mount, rel)) = self.resolve_tmpfs_mount(&link_vpath) {
            let mut m = mount.lock().unwrap();
            if !m.writable {
                return Err(EROFS);
            }
            if m.nodes.contains_key(&rel) {
                return Err(EEXIST);
            }
            m.parent_is_dir(&rel)?;
            let ino = m.alloc_ino();
            let now = SystemTime::now();
            m.has_symlinks = true;
            m.nodes.insert(
                rel,
                TmpfsNode::Symlink {
                    ino,
                    target: target.to_string(),
                    atime: now,
                    mtime: now,
                },
            );
            drop(m);
            self.virt_owners
                .insert(link_vpath, (creds.fsuid, creds.fsgid));
            return Ok(());
        }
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
        let anc = self.resolve_vpath_anchored(&link_vpath, true)?;
        if !anc.writable {
            return Err(EROFS);
        }
        sysfs::symlink_beneath_root(anc.anchor_fd.as_fd(), target, &anc.rel)?;
        self.virt_owners
            .insert(link_vpath, (creds.fsuid, creds.fsgid));
        Ok(())
    }

    pub fn fsync(&mut self, fd: i32, datasync: bool) -> Result<(), i32> {
        match &self.fds.get(&fd).ok_or(EBADF)?.entry {
            FdEntry::RegularFile { file, .. } => {
                if let Ok(meta) = file.metadata() {
                    let ft = meta.file_type();
                    if ft.is_fifo() || ft.is_socket() || ft.is_char_device() {
                        return Err(EINVAL);
                    }
                }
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
            FdEntry::Directory { .. }
            | FdEntry::FuseDirectory { .. }
            | FdEntry::TmpfsFile { .. }
            | FdEntry::TmpfsDirectory { .. } => Ok(()),
            _ => Err(EINVAL),
        }
    }

    pub fn ftruncate(&mut self, fd: i32, length: u64) -> Result<(), i32> {
        let slot = self.fds.get(&fd).ok_or(EBADF)?;
        if (length as i64) < 0 {
            return Err(EINVAL);
        }
        match &slot.entry {
            FdEntry::RegularFile {
                file,
                virtual_path,
                writable,
                ..
            } => {
                if !*writable {
                    return Err(EINVAL);
                }
                let vp_clone = virtual_path.clone();
                let old_len = file.metadata().map(|m| m.len()).unwrap_or(0);
                let file_clone = Arc::clone(file);
                self.check_not_immutable_or_append(&vp_clone, false)?;
                file_clone
                    .set_len(length)
                    .map_err(|e| errno::from_io_error(&e))?;
                if length < old_len {
                    self.release_tmpfs_quota(&vp_clone, (old_len - length) as usize);
                }
                Ok(())
            }
            FdEntry::FuseFile {
                vfs,
                handle,
                writable,
                ..
            } => {
                if !*writable {
                    return Err(EINVAL);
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
            FdEntry::TmpfsFile {
                mount,
                rel_path,
                data,
                writable,
                ..
            } => {
                if !*writable {
                    return Err(EINVAL);
                }
                let mut m = mount.lock().unwrap();
                if !m.writable {
                    return Err(EROFS);
                }
                let mut dg = data.lock().unwrap();
                let old_len = dg.len();
                let new_len = length as usize;
                if new_len > old_len {
                    m.check_grow_capacity(new_len - old_len)?;
                }
                dg.resize(new_len, 0);
                drop(dg);
                m.adjust_used_bytes(old_len, new_len);
                if let Some(TmpfsNode::File { mtime, .. }) = m.nodes.get_mut(rel_path) {
                    *mtime = SystemTime::now();
                }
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
            FdEntry::PathOnly { .. } => Err(EBADF),
            _ => Err(EINVAL),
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
            FdEntry::RegularFile {
                file,
                host_path,
                virtual_path,
                writable,
                ..
            } => {
                if !*writable {
                    return Err(EBADF);
                }
                let file = Arc::clone(file);
                let host_path = host_path.clone();
                let vp_clone = virtual_path.clone();
                let cur_len = file.metadata().map(|m| m.len()).unwrap_or(0);
                if (mode & (FALLOC_FL_PUNCH_HOLE | FALLOC_FL_ZERO_RANGE)) != 0 {
                    let zero_end = if (mode & FALLOC_FL_KEEP_SIZE) != 0 {
                        end.min(cur_len)
                    } else {
                        if end > cur_len {
                            self.charge_tmpfs_quota(&vp_clone, (end - cur_len) as usize)?;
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
                    if (mode & FALLOC_FL_PUNCH_HOLE) != 0 && zero_end > offset as u64 {
                        self.release_tmpfs_quota(&vp_clone, (zero_end - offset as u64) as usize);
                        let entry = self.punched_holes.entry(host_path).or_default();
                        entry.push((offset as u64, zero_end));
                        entry.sort_unstable();
                    } else if (mode & FALLOC_FL_ZERO_RANGE) != 0 {
                        if let Some(holes) = self.punched_holes.get_mut(&host_path) {
                            holes.retain(|&(hs, he)| he <= offset as u64 || hs >= zero_end);
                        }
                    }
                    Ok(())
                } else {
                    if end > cur_len {
                        self.charge_tmpfs_quota(&vp_clone, (end - cur_len) as usize)?;
                    }
                    if (mode & FALLOC_FL_KEEP_SIZE) == 0 && end > cur_len {
                        file.set_len(end).map_err(|e| errno::from_io_error(&e))?;
                    }
                    if let Some(holes) = self.punched_holes.get_mut(&host_path) {
                        holes.retain(|&(hs, he)| he <= offset as u64 || hs >= end);
                    }
                    Ok(())
                }
            }
            FdEntry::TmpfsFile {
                mount,
                rel_path,
                virtual_path,
                data,
                writable,
                ..
            } => {
                if !*writable {
                    return Err(EINVAL);
                }
                let vp_clone = virtual_path.clone();
                let mut m = mount.lock().unwrap();
                if !m.writable {
                    return Err(EROFS);
                }
                let mut g = data.lock().unwrap();
                let cur_len = g.len() as u64;
                let mut punched: Option<(u64, u64)> = None;
                let mut cleared: Option<(u64, u64)> = None;
                if (mode & (FALLOC_FL_PUNCH_HOLE | FALLOC_FL_ZERO_RANGE)) != 0 {
                    let s = (offset as usize).min(g.len());
                    let e = if (mode & FALLOC_FL_KEEP_SIZE) != 0 {
                        (end as usize).min(g.len())
                    } else {
                        if end > cur_len {
                            let extra = (end - cur_len) as usize;
                            m.check_grow_capacity(extra)?;
                            g.resize(end as usize, 0);
                            m.adjust_used_bytes(cur_len as usize, end as usize);
                        }
                        end as usize
                    };
                    if e > s {
                        g[s..e].fill(0);
                        if (mode & FALLOC_FL_PUNCH_HOLE) != 0 {
                            punched = Some((s as u64, e as u64));
                        } else {
                            cleared = Some((s as u64, e as u64));
                        }
                    }
                } else if (mode & FALLOC_FL_KEEP_SIZE) == 0 && end > cur_len {
                    let extra = (end - cur_len) as usize;
                    m.check_grow_capacity(extra)?;
                    g.resize(end as usize, 0);
                    m.adjust_used_bytes(cur_len as usize, end as usize);
                    cleared = Some((offset as u64, end));
                } else if (mode & FALLOC_FL_KEEP_SIZE) != 0 && end > cur_len {
                    let extra = (end - cur_len) as usize;
                    m.check_grow_capacity(extra)?;
                    cleared = Some((offset as u64, end));
                } else {
                    cleared = Some((offset as u64, end));
                }
                drop(g);
                if let Some(TmpfsNode::File { mtime, .. }) = m.nodes.get_mut(rel_path) {
                    *mtime = SystemTime::now();
                }
                drop(m);
                if let Some((ps, pe)) = punched {
                    let entry = self.punched_holes.entry(vp_clone).or_default();
                    entry.push((ps, pe));
                    entry.sort_unstable();
                } else if let Some((cs, ce)) = cleared {
                    if let Some(holes) = self.punched_holes.get_mut(&vp_clone) {
                        holes.retain(|&(hs, he)| he <= cs || hs >= ce);
                    }
                }
                Ok(())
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

    /// Extract the shared `DrmNodeSession` from a guest `/dev/dri/card0` or `/dev/dri/renderD128` FD.
    pub fn drm_device_session(
        &self,
        fd: i32,
    ) -> Option<Arc<Mutex<hypercage_android::DrmNodeSession>>> {
        let slot = self.fds.get(&fd)?;
        let FdEntry::VirtualCharDev { dev, .. } = &slot.entry else {
            return None;
        };
        dev.as_any()?
            .downcast_ref::<crate::AndroidCharDevice>()?
            .drm_session()
    }

    /// Attach a cross-process `wc-hl-manager` `/proc/<vpid>` bridge.
    pub fn set_container_proc_bridge(
        &mut self,
        bridge: Arc<dyn crate::virtfs::ContainerProcBridge>,
    ) {
        self.virt.container_proc_bridge = Some(bridge);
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
    ///
    /// When `broker.daemon_socket_dir()` is configured (multi-process mode), also binds
    /// a `0o600` per-mount `AF_UNIX` `DaemonSocket` owned by this daemon VMM process so
    /// forked / sibling `hl-rust` processes can connect directly and receive passthrough
    /// FDs via `SCM_RIGHTS` with zero central-broker backing FDs.
    pub fn mount_fuse(&mut self, target_raw: &str, opts: &str) -> Result<(), i32> {
        let broker = self.fuse_broker.clone().ok_or(ENOSYS)?;
        let fuse_fd = parse_fuse_mount_fd(opts).ok_or(EINVAL)?;
        let (transport, passthrough, vfs) = self.fuse_device_parts(fuse_fd).ok_or(EBADF)?;
        let target_vpath = self.normalize_at(AT_FDCWD, target_raw)?;
        let target_str = target_vpath.to_str().ok_or(EINVAL)?;
        broker
            .mount(target_str, Arc::clone(&vfs))
            .map_err(|e| e.to_errno())?;

        let daemon_listener = if let Some(sock_dir) = broker.daemon_socket_dir() {
            match crate::fuse_dev::FuseDaemonSocketListener::bind(
                &sock_dir,
                target_str,
                transport,
                passthrough,
                &vfs,
            ) {
                Ok(listener) => {
                    let listener = Arc::new(listener);
                    broker.register_daemon_socket_export(
                        target_str,
                        listener.socket_path().to_path_buf(),
                        0,
                    );
                    self.fuse_daemon_listeners
                        .insert(target_vpath.clone(), Arc::clone(&listener));
                    Some(listener)
                }
                Err(_) => None,
            }
        } else {
            None
        };

        // Kick off FUSE_INIT handshake on a lightweight background thread so the calling
        // single-threaded FUSE daemon gets `mount() == 0` immediately and can then `read(/dev/fuse)`.
        std::thread::spawn(move || {
            if vfs.init().is_ok() {
                if let (Some(listener), Some(raw_init)) = (daemon_listener, vfs.raw_init_reply()) {
                    listener.server().seed_init_reply(raw_init);
                }
            }
        });
        Ok(())
    }

    /// Unmount a FUSE mountpoint from the shared `FuseBroker`, stopping any per-mount
    /// `DaemonSocket` listener and aborting its transport cleanly.
    pub fn umount_fuse(&mut self, target_raw: &str) -> Result<(), i32> {
        let broker = self.fuse_broker.clone().ok_or(ENOSYS)?;
        let target_vpath = self.normalize_at(AT_FDCWD, target_raw)?;
        let target_str = target_vpath.to_str().ok_or(EINVAL)?;
        if let Some(listener) = self.fuse_daemon_listeners.remove(&target_vpath) {
            listener.stop();
        }
        broker.unregister_daemon_socket_export(target_str);
        broker.unmount(target_str).map_err(|e| e.to_errno())?;
        Ok(())
    }

    /// General container `mount(2)` supporting `tmpfs`, `MS_BIND`, `MS_REMOUNT`,
    /// propagation flags (`MS_PRIVATE`/`MS_SLAVE`/`MS_SHARED`/`MS_UNBINDABLE`/`MS_REC`),
    /// `proc`/`sysfs`/`devtmpfs`, and FUSE mounts — all confined inside the guest sandbox.
    pub fn mount_container(
        &mut self,
        source_opt: Option<&str>,
        target_raw: &str,
        fstype_opt: Option<&str>,
        flags: u64,
        data: &str,
        proc_snap: &ProcSnapshot,
    ) -> Result<(), i32> {
        let target_vpath = self.normalize_at(AT_FDCWD, target_raw)?;
        let prop_flags = MS_PRIVATE | MS_SLAVE | MS_SHARED | MS_UNBINDABLE;
        if (flags & prop_flags) != 0 && (flags & (MS_BIND | MS_REMOUNT | MS_MOVE)) == 0 {
            // Propagation change (e.g. `mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL)`):
            // validate target exists and update mount propagation state.
            self.stat_path_ex(AT_FDCWD, target_raw, false, proc_snap)?;
            let pflag = flags & prop_flags;
            self.set_mount_propagation(&target_vpath, pflag, (flags & MS_REC) != 0);
            self.mount_gen = self.mount_gen.wrapping_add(1);
            self.event_bus.notify();
            return Ok(());
        }

        if (flags & MS_MOVE) != 0 {
            let src_raw = source_opt.ok_or(EINVAL)?;
            let src_vpath = self.normalize_at(AT_FDCWD, src_raw)?;
            self.stat_path_ex(AT_FDCWD, target_raw, false, proc_snap)?;
            if let Some(m) = self.tmpfs_mounts.remove(&src_vpath) {
                self.tmpfs_mounts.insert(target_vpath.clone(), m);
                if let Some(meta) = self.mount_attrs.remove(&src_vpath) {
                    self.mount_attrs.insert(target_vpath.clone(), meta);
                }
                if self.nosymfollow_mounts.remove(&src_vpath) {
                    self.nosymfollow_mounts.insert(target_vpath);
                }
                self.mount_gen = self.mount_gen.wrapping_add(1);
                self.event_bus.notify();
                return Ok(());
            }
            if let Some(pos) = self.bind_mounts.iter().position(|b| b.guest_path == src_vpath) {
                let mut b = self.bind_mounts.remove(pos);
                b.guest_path = target_vpath.clone();
                self.bind_mounts.retain(|x| x.guest_path != target_vpath);
                self.bind_mounts.push(b);
                if let Some(meta) = self.mount_attrs.remove(&src_vpath) {
                    self.mount_attrs.insert(target_vpath.clone(), meta);
                }
                if let Some(sp) = self.shared_tmpfs_paths.iter().position(|p| p == &src_vpath) {
                    self.shared_tmpfs_paths.remove(sp);
                    if !self.shared_tmpfs_paths.contains(&target_vpath) {
                        self.shared_tmpfs_paths.push(target_vpath.clone());
                    }
                }
                if self.nosymfollow_mounts.remove(&src_vpath) {
                    self.nosymfollow_mounts.insert(target_vpath);
                }
                self.mount_gen = self.mount_gen.wrapping_add(1);
                self.event_bus.notify();
                return Ok(());
            }
            return Err(EINVAL);
        }

        if (flags & MS_REMOUNT) != 0 {
            let new_writable = (flags & MS_RDONLY) == 0;
            if new_writable && self.is_locked_ro_mount(&target_vpath) {
                return Err(EPERM);
            }
            if (flags & MS_NOSYMFOLLOW) != 0 {
                self.nosymfollow_mounts.insert(target_vpath.clone());
            } else {
                self.nosymfollow_mounts.remove(&target_vpath);
            }
            let attr_mask = MS_RDONLY
                | MS_NOSUID
                | MS_NODEV
                | MS_NOEXEC
                | MS_SYNCHRONOUS
                | MS_NOATIME
                | MS_NODIRATIME
                | MS_RELATIME
                | MS_STRICTATIME
                | MS_NOSYMFOLLOW;
            let mid = self
                .mount_attrs
                .get(&target_vpath)
                .map(|m| m.mount_id)
                .unwrap_or_else(|| self.alloc_mount_id());
            let prop = self
                .mount_attrs
                .get(&target_vpath)
                .map(|m| m.propagation)
                .unwrap_or(MountPropagation::Private);
            self.mount_attrs.insert(
                target_vpath.clone(),
                MountAttrMeta {
                    flags: flags & attr_mask,
                    propagation: prop,
                    mount_id: mid,
                },
            );
            if let Some(m) = self.tmpfs_mounts.get(&target_vpath) {
                m.lock().unwrap().writable = new_writable;
                return Ok(());
            }
            if let Some(b) = self
                .bind_mounts
                .iter_mut()
                .find(|b| b.guest_path == target_vpath)
            {
                b.writable = new_writable;
                self.ro_binds = self
                    .bind_mounts
                    .iter()
                    .filter(|m| !m.writable)
                    .map(|m| MountSpec {
                        host_path: m.host_path.clone(),
                        guest_path: m.guest_path.clone(),
                    })
                    .collect();
                return Ok(());
            }
            if target_vpath == Path::new("/") {
                self.root_writable = self.root_writable && new_writable;
                return Ok(());
            }
            return Err(EINVAL);
        }

        if (flags & MS_BIND) != 0 {
            if self.total_dynamic_mount_count() >= MAX_GUEST_MOUNTS {
                return Err(ENOSPC);
            }
            let src_raw = source_opt.ok_or(EINVAL)?;
            let (src_vp, src_host, src_writable) = self.resolve(AT_FDCWD, src_raw)?;
            let src_locked_ro = !src_writable || self.is_locked_ro_mount(&src_vp);
            let src_meta = std::fs::metadata(&src_host).map_err(|e| errno::from_io_error(&e))?;
            let (_tgt_vp, tgt_host, _) = self.resolve(AT_FDCWD, target_raw)?;
            let tgt_meta = std::fs::metadata(&tgt_host).map_err(|e| errno::from_io_error(&e))?;
            if src_meta.is_dir() != tgt_meta.is_dir() {
                return Err(if tgt_meta.is_dir() { EISDIR } else { ENOTDIR });
            }
            let writable = src_writable && (flags & MS_RDONLY) == 0;
            if (flags & MS_NOSYMFOLLOW) != 0 {
                self.nosymfollow_mounts.insert(target_vpath.clone());
            }
            let inherited_prop = self.parent_propagation_for(&target_vpath);
            let mid = self.alloc_mount_id();
            let attr_mask = MS_RDONLY
                | MS_NOSUID
                | MS_NODEV
                | MS_NOEXEC
                | MS_SYNCHRONOUS
                | MS_NOATIME
                | MS_NODIRATIME
                | MS_RELATIME
                | MS_STRICTATIME
                | MS_NOSYMFOLLOW;
            self.mount_attrs.insert(
                target_vpath.clone(),
                MountAttrMeta {
                    flags: (flags & attr_mask) | if !writable { MS_RDONLY } else { 0 },
                    propagation: inherited_prop,
                    mount_id: mid,
                },
            );
            self.bind_mounts.retain(|b| b.guest_path != target_vpath);
            if src_locked_ro {
                self.locked_ro_mounts.insert(target_vpath.clone());
            } else {
                self.locked_ro_mounts.remove(&target_vpath);
            }
            self.bind_mounts.push(BindMount::new(
                src_host,
                target_vpath,
                writable && !src_locked_ro,
                false,
            ));
            self.ro_binds = self
                .bind_mounts
                .iter()
                .filter(|m| !m.writable)
                .map(|m| MountSpec {
                    host_path: m.host_path.clone(),
                    guest_path: m.guest_path.clone(),
                })
                .collect();
            self.mount_gen = self.mount_gen.wrapping_add(1);
            self.event_bus.notify();
            return Ok(());
        }

        let fstype = fstype_opt.ok_or(EINVAL)?;
        if fstype == "fuse" || fstype.starts_with("fuse.") {
            return self.mount_fuse(target_raw, data);
        }
        if fstype == "tmpfs" || fstype == "ramfs" {
            let st = self.stat_path_ex(AT_FDCWD, target_raw, false, proc_snap)?;
            if (st.st_mode & 0o170000) != 0o040000 {
                return Err(ENOTDIR);
            }
            let writable = (flags & MS_RDONLY) == 0;
            let size_limit = parse_tmpfs_size_opt(data);
            if self.total_dynamic_mount_count() >= MAX_GUEST_MOUNTS {
                return Err(ENOSPC);
            }
            if (flags & MS_NOSYMFOLLOW) != 0 {
                self.nosymfollow_mounts.insert(target_vpath.clone());
            } else {
                self.nosymfollow_mounts.remove(&target_vpath);
            }
            let attr_mask = MS_RDONLY
                | MS_NOSUID
                | MS_NODEV
                | MS_NOEXEC
                | MS_SYNCHRONOUS
                | MS_NOATIME
                | MS_NODIRATIME
                | MS_RELATIME
                | MS_STRICTATIME
                | MS_NOSYMFOLLOW;
            let inherited_prop = self.parent_propagation_for(&target_vpath);
            let mid = self.alloc_mount_id();
            let stored_flags = if (flags & (MS_NOATIME | MS_STRICTATIME)) == 0 {
                (flags & attr_mask) | MS_RELATIME
            } else {
                flags & attr_mask
            };
            self.mount_attrs.insert(
                target_vpath.clone(),
                MountAttrMeta {
                    flags: stored_flags,
                    propagation: inherited_prop,
                    mount_id: mid,
                },
            );
            // Prefer host-backed `shared_tmpfs_paths` for writable tmpfs mounts so host
            // Landlock, sparse files (`openat02`), `ioctl(FIONREAD)`, and rename checks all
            // work natively, while enforcing any `size=` quota via `self.tmpfs_quota` and
            // keeping host ephemeral dirs separately capped at `MAX_EPHEMERAL_TMPFS_DIRS`.
            if writable && self.ephemeral_dirs.len() < MAX_EPHEMERAL_TMPFS_DIRS {
                static NEXT_CONT_TMPFS: AtomicU64 = AtomicU64::new(1);
                let pid = std::process::id();
                let seq = NEXT_CONT_TMPFS.fetch_add(1, Ordering::Relaxed);
                let shm_base = Path::new("/dev/shm");
                let base = if shm_base.is_dir() {
                    shm_base.to_path_buf()
                } else {
                    std::env::temp_dir()
                };
                let candidate = base.join(format!(".hc_ctmpfs_{pid}_{seq}"));
                if base.is_dir() && DirBuilder::new().mode(0o755).create(&candidate).is_ok() {
                    let _ = std::fs::set_permissions(&candidate, Permissions::from_mode(0o755));
                    let canonical = std::fs::canonicalize(&candidate).unwrap_or(candidate);
                    self.bind_mounts.retain(|b| b.guest_path != target_vpath);
                    self.bind_mounts.push(BindMount::new(
                        canonical.clone(),
                        target_vpath.clone(),
                        true,
                        false,
                    ));
                    if let Some(limit) = size_limit {
                        self.tmpfs_quota.insert(target_vpath.clone(), (0, limit));
                    } else {
                        self.tmpfs_quota.remove(&target_vpath);
                    }
                    if !self.shared_tmpfs_paths.contains(&target_vpath) {
                        self.shared_tmpfs_paths.push(target_vpath);
                    }
                    self.ephemeral_dirs.push(EphemeralTmpfsDir {
                        path: canonical,
                        creator_pid: pid,
                    });
                    self.mount_gen = self.mount_gen.wrapping_add(1);
                    self.event_bus.notify();
                    return Ok(());
                }
            }
            self.tmpfs_mounts.insert(
                target_vpath,
                Arc::new(Mutex::new(TmpfsMount::new_with_limit(writable, size_limit))),
            );
            self.mount_gen = self.mount_gen.wrapping_add(1);
            self.event_bus.notify();
            return Ok(());
        }
        if fstype == "overlay" {
            let (resolved_target_vp, _, _) = self.resolve(AT_FDCWD, target_raw)?;
            let mut parsed = hypercage_container::OverlayMountOptions::parse(data)?;
            // Resolve lowerdir/upperdir/workdir through VFS so both jailed and transparent paths work.
            let mut host_lowers = Vec::with_capacity(parsed.lowerdirs.len());
            for ld in &parsed.lowerdirs {
                let (_vp, hp, _) = self.resolve(AT_FDCWD, &ld.to_string_lossy())?;
                host_lowers.push(hp);
            }
            let (_uvp, host_upper, upper_w) =
                self.resolve(AT_FDCWD, &parsed.upperdir.to_string_lossy())?;
            if !upper_w {
                return Err(EROFS);
            }
            parsed.lowerdirs = host_lowers;
            parsed.upperdir = host_upper;
            if let Some(ref wd) = parsed.workdir {
                let (_wvp, host_wd, _) = self.resolve(AT_FDCWD, &wd.to_string_lossy())?;
                parsed.workdir = Some(host_wd);
            }
            let ovl = hypercage_container::OverlayFs::mount(resolved_target_vp.clone(), parsed)?;
            self.overlay_mounts
                .insert(resolved_target_vp, Arc::new(Mutex::new(ovl)));
            return Ok(());
        }
        if matches!(fstype, "proc" | "sysfs" | "devtmpfs") {
            let st = self.stat_path_ex(AT_FDCWD, target_raw, false, proc_snap)?;
            if (st.st_mode & 0o170000) != 0o040000 {
                return Err(ENOTDIR);
            }
            if fstype == "devtmpfs" {
                let writable = (flags & MS_RDONLY) == 0;
                self.tmpfs_mounts.insert(
                    target_vpath.clone(),
                    Arc::new(Mutex::new(TmpfsMount::new(writable))),
                );
            }
            self.virtual_mounts.insert(target_vpath, fstype.to_string());
            self.mount_gen = self.mount_gen.wrapping_add(1);
            self.event_bus.notify();
            return Ok(());
        }
        Err(hypercage_abi::errno::ENODEV)
    }

    /// Unmount a `tmpfs`, bind, virtual, or FUSE mount at `target_raw`.
    /// Returns `Ok(Some(rules))` when unmounting a `pivot_root` old-root mount so the
    /// caller can tighten outer host Landlock down to the active new root + mounts!
    pub fn umount_container(&mut self, target_raw: &str) -> Result<Option<Vec<FsPathRule>>, i32> {
        let target_vpath = self.normalize_at(AT_FDCWD, target_raw)?;
        self.nosymfollow_mounts.remove(&target_vpath);
        self.tmpfs_quota.remove(&target_vpath);
        if self.tmpfs_mounts.remove(&target_vpath).is_some() {
            self.mount_attrs.remove(&target_vpath);
            self.mount_gen = self.mount_gen.wrapping_add(1);
            self.event_bus.notify();
            return Ok(None);
        }
        if self.overlay_mounts.remove(&target_vpath).is_some() {
            self.mount_attrs.remove(&target_vpath);
            self.mount_gen = self.mount_gen.wrapping_add(1);
            self.event_bus.notify();
            return Ok(None);
        }
        if let Ok((rvp, _, _)) = self.resolve(AT_FDCWD, target_raw) {
            if self.overlay_mounts.remove(&rvp).is_some() {
                self.mount_attrs.remove(&rvp);
                self.mount_gen = self.mount_gen.wrapping_add(1);
                self.event_bus.notify();
                return Ok(None);
            }
        }
        if let Some(pos) = self
            .bind_mounts
            .iter()
            .position(|b| b.guest_path == target_vpath)
        {
            let removed = self.bind_mounts.remove(pos);
            // If another mount was stacked beneath `target_vpath` via `MOVE_MOUNT_BENEATH`,
            // promote it into the active mount table now that the top mount is unmounted.
            let promoted = self
                .beneath_mounts
                .get_mut(&target_vpath)
                .and_then(|stack| stack.pop());
            if let Some((below_bind, below_meta)) = promoted {
                if self
                    .beneath_mounts
                    .get(&target_vpath)
                    .is_some_and(Vec::is_empty)
                {
                    self.beneath_mounts.remove(&target_vpath);
                }
                if (below_meta.flags & MS_NOSYMFOLLOW) != 0 {
                    self.nosymfollow_mounts.insert(target_vpath.clone());
                }
                self.mount_attrs.insert(target_vpath.clone(), below_meta);
                self.bind_mounts.push(below_bind);
            } else {
                self.mount_attrs.remove(&target_vpath);
                self.shared_tmpfs_paths.retain(|p| p != &target_vpath);
            }
            self.ro_binds = self
                .bind_mounts
                .iter()
                .filter(|m| !m.writable)
                .map(|m| MountSpec {
                    host_path: m.host_path.clone(),
                    guest_path: m.guest_path.clone(),
                })
                .collect();
            self.mount_gen = self.mount_gen.wrapping_add(1);
            self.event_bus.notify();
            if removed.is_old_root {
                return Ok(Some(self.active_landlock_rules()));
            }
            return Ok(None);
        }
        if self.virtual_mounts.remove(&target_vpath).is_some() {
            self.mount_attrs.remove(&target_vpath);
            self.mount_gen = self.mount_gen.wrapping_add(1);
            self.event_bus.notify();
            return Ok(None);
        }
        if self.fuse_broker.is_some() {
            self.umount_fuse(target_raw)?;
            return Ok(None);
        }
        Err(EINVAL)
    }

    /// Append `data` to the current EOF of `fd` without modifying the file offset
    /// unless `update_offset` is true (used by `pwritev2` with `RWF_APPEND`).
    pub fn write_append_at_eof(
        &mut self,
        fd: i32,
        data: &[u8],
        update_offset: bool,
    ) -> Result<usize, i32> {
        let slot = self.fds.get_mut(&fd).ok_or(EBADF)?;
        match &mut slot.entry {
            FdEntry::RegularFile { file, writable, .. } => {
                if !*writable {
                    return Err(EBADF);
                }
                let eof = file.metadata().map(|m| m.len()).unwrap_or(0);
                if update_offset {
                    let mut f = &**file;
                    let _ = f.seek(SeekFrom::End(0));
                    f.write(data).map_err(|e| errno::from_io_error(&e))
                } else {
                    file.write_at(data, eof)
                        .map_err(|e| errno::from_io_error(&e))
                }
            }
            FdEntry::TmpfsFile {
                mount,
                rel_path,
                data: mem_buf,
                offset,
                writable,
                ..
            } => {
                if !*writable {
                    return Err(EBADF);
                }
                let mut m = mount.lock().unwrap();
                if !m.writable {
                    return Err(EROFS);
                }
                m.check_grow_capacity(data.len())?;
                let mut g = mem_buf.lock().unwrap();
                let old_len = g.len();
                g.extend_from_slice(data);
                let new_len = g.len();
                if update_offset {
                    *offset = new_len as u64;
                }
                drop(g);
                m.adjust_used_bytes(old_len, new_len);
                if let Some(TmpfsNode::File { mtime, .. }) = m.nodes.get_mut(rel_path) {
                    *mtime = SystemTime::now();
                }
                Ok(data.len())
            }
            FdEntry::MemFd {
                file,
                data: mem_buf,
                offset,
                seals,
                ..
            } => {
                let s = *seals.lock().unwrap();
                if (s & (F_SEAL_WRITE | F_SEAL_FUTURE_WRITE | F_SEAL_GROW)) != 0 {
                    return Err(EPERM);
                }
                if let Some(ref f) = file {
                    let eof = f.metadata().map(|m| m.len()).unwrap_or(0);
                    let n = f
                        .write_at(data, eof)
                        .map_err(|e| errno::from_io_error(&e))?;
                    if update_offset {
                        *offset = eof.saturating_add(n as u64);
                    }
                    Ok(n)
                } else {
                    let mut g = mem_buf.lock().unwrap();
                    g.extend_from_slice(data);
                    if update_offset {
                        *offset = g.len() as u64;
                    }
                    Ok(data.len())
                }
            }
            _ => Err(ESPIPE),
        }
    }

    /// Inspect FD metadata for Linux `copy_file_range(2)` validation:
    /// returns `(is_readable, is_writable, is_append, inode_key, current_offset)`.
    pub fn fd_copy_info(&self, fd: i32) -> Result<(bool, bool, bool, Option<(u64, u64)>, u64), i32> {
        let slot = self.fds.get(&fd).ok_or(EBADF)?;
        let acc = slot.status_flags & O_ACCMODE;
        let is_readable = acc == O_RDONLY || acc == O_RDWR;
        let is_append = (slot.status_flags & O_APPEND) != 0;
        match &slot.entry {
            FdEntry::RegularFile { file, writable, .. } => {
                let key = file.metadata().ok().map(|m| (m.dev(), m.ino()));
                let pos = (&**file).stream_position().unwrap_or(0);
                Ok((is_readable, *writable, is_append, key, pos))
            }
            FdEntry::TmpfsFile {
                mount,
                rel_path,
                offset,
                writable,
                append,
                ..
            } => {
                let key = mount.lock().unwrap().stat_node(rel_path).ok().map(|s| (s.st_dev, s.st_ino));
                Ok((is_readable, *writable, is_append || *append, key, *offset))
            }
            FdEntry::MemFd { file, offset, .. } => {
                let key = file.as_ref().and_then(|f| f.metadata().ok()).and_then(|m| {
                    match hypercage_safety::FileIdentity::from_stat(m.dev(), m.ino(), m.nlink(), || 0) {
                        hypercage_safety::FileIdentity::Regular { dev, ino } => Some((dev, ino)),
                        hypercage_safety::FileIdentity::AnonymousShm { .. } => None,
                    }
                });
                Ok((is_readable, acc != O_RDONLY, is_append, key, *offset))
            }
            FdEntry::FuseFile {
                offset,
                writable,
                append,
                ..
            } => Ok((is_readable, *writable, is_append || *append, None, *offset)),
            FdEntry::Directory { .. }
            | FdEntry::VirtualDirectory { .. }
            | FdEntry::FuseDirectory { .. }
            | FdEntry::TmpfsDirectory { .. } => Err(EISDIR),
            _ => Err(EINVAL),
        }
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
        let flags = (if cloexec { O_CLOEXEC } else { 0 })
            | (if nonblocking { O_NONBLOCK } else { 0 });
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
        self.create_landlock_ruleset_v6(handled_access_fs, 0, 0)
    }

    pub fn create_landlock_ruleset_ex(
        &mut self,
        handled_access_fs: u64,
        handled_access_net: u64,
    ) -> Result<i32, i32> {
        self.create_landlock_ruleset_v6(handled_access_fs, handled_access_net, 0)
    }

    pub fn create_landlock_ruleset_v6(
        &mut self,
        handled_access_fs: u64,
        handled_access_net: u64,
        scoped: u64,
    ) -> Result<i32, i32> {
        if (handled_access_fs & !LANDLOCK_ACCESS_FS_ABI_V5) != 0
            || (handled_access_net & !LANDLOCK_ACCESS_NET_ABI_V4) != 0
            || (scoped & !LANDLOCK_SCOPE_ABI_V6) != 0
        {
            return Err(EINVAL);
        }
        if handled_access_fs == 0 && handled_access_net == 0 && scoped == 0 {
            return Err(ENOMSG);
        }
        self.alloc_fd(
            FdEntry::LandlockRuleset(PendingLandlockRuleset {
                handled_access_fs,
                handled_access_net,
                scoped,
                rules: Vec::new(),
                net_rules: Vec::new(),
            }),
            O_CLOEXEC,
        )
    }

    pub fn check_landlock_ruleset_fd(&self, ruleset_fd: i32) -> Result<(), i32> {
        match self.fds.get(&ruleset_fd) {
            None => Err(EBADF),
            Some(FdSlot {
                entry: FdEntry::LandlockRuleset(_),
                ..
            }) => Ok(()),
            Some(_) => Err(EBADFD),
        }
    }

    pub fn landlock_scope_layers(&self) -> Vec<(u64, u64)> {
        self.landlock_domains
            .iter()
            .map(|d| (d.domain_id, d.scoped))
            .collect()
    }

    pub fn check_landlock_signal(&self, target_pid: i32) -> Result<(), i32> {
        if !self
            .landlock_domains
            .iter()
            .any(|d| (d.scoped & LANDLOCK_SCOPE_SIGNAL) != 0)
        {
            return Ok(());
        }
        let caller_layers = self.landlock_scope_layers();
        if let Some(target_layers) = self
            .landlock_scope_registry
            .lookup_process_domains(target_pid)
        {
            if landlock_domain_is_scoped(&caller_layers, &target_layers, LANDLOCK_SCOPE_SIGNAL) {
                return Err(EPERM);
            }
        }
        Ok(())
    }

    pub fn add_landlock_path_rule(
        &mut self,
        ruleset_fd: i32,
        parent_fd: i32,
        allowed_access: u64,
    ) -> Result<(), i32> {
        if allowed_access == 0 {
            return Err(ENOMSG);
        }
        let handled_fs = match self.fds.get(&ruleset_fd) {
            None => return Err(EBADF),
            Some(FdSlot {
                entry: FdEntry::LandlockRuleset(rs),
                ..
            }) => rs.handled_access_fs,
            Some(_) => return Err(EBADFD),
        };
        if (allowed_access & !handled_fs) != 0 {
            return Err(EINVAL);
        }
        let is_transparent = self.root_dir == Path::new("/")
            && self.bind_mounts.is_empty()
            && self.tmpfs_mounts.is_empty();
        let (vpath, host_path, is_dir) = match self.fds.get(&parent_fd).map(|s| &s.entry) {
            None => return Err(EBADF),
            Some(FdEntry::Directory {
                virtual_path,
                host_path,
                ..
            }) => {
                let vp = if is_transparent {
                    std::fs::canonicalize(host_path).unwrap_or_else(|_| virtual_path.clone())
                } else {
                    virtual_path.clone()
                };
                (vp, host_path.clone(), true)
            }
            Some(FdEntry::PathOnly {
                virtual_path,
                host_path,
                ..
            }) => {
                let d = std::fs::metadata(host_path)
                    .map(|m| m.is_dir())
                    .unwrap_or(false);
                let vp = if is_transparent {
                    std::fs::canonicalize(host_path).unwrap_or_else(|_| virtual_path.clone())
                } else {
                    virtual_path.clone()
                };
                (vp, host_path.clone(), d)
            }
            Some(FdEntry::RegularFile {
                virtual_path,
                host_path,
                ..
            }) => {
                let vp = if is_transparent {
                    std::fs::canonicalize(host_path).unwrap_or_else(|_| virtual_path.clone())
                } else {
                    virtual_path.clone()
                };
                (vp, host_path.clone(), false)
            }
            Some(FdEntry::TmpfsDirectory { virtual_path, .. }) => {
                (virtual_path.clone(), virtual_path.clone(), true)
            }
            Some(FdEntry::TmpfsFile { virtual_path, .. }) => {
                (virtual_path.clone(), virtual_path.clone(), false)
            }
            Some(FdEntry::VirtualDirectory { virtual_path, .. }) => {
                (virtual_path.clone(), virtual_path.clone(), true)
            }
            Some(FdEntry::VirtualDevNull) => {
                (PathBuf::from("/dev/null"), PathBuf::from("/dev/null"), false)
            }
            Some(FdEntry::VirtualDevZero) => {
                (PathBuf::from("/dev/zero"), PathBuf::from("/dev/zero"), false)
            }
            Some(FdEntry::VirtualDevUrandom) => (
                PathBuf::from("/dev/urandom"),
                PathBuf::from("/dev/urandom"),
                false,
            ),
            Some(FdEntry::VirtualDevFull) => {
                (PathBuf::from("/dev/full"), PathBuf::from("/dev/full"), false)
            }
            Some(_) => return Err(EBADFD),
        };
        if !is_dir && (allowed_access & !LANDLOCK_ACCESS_FS_FILE_ONLY) != 0 {
            return Err(EINVAL);
        }

        let Some(FdSlot {
            entry: FdEntry::LandlockRuleset(rs),
            ..
        }) = self.fds.get_mut(&ruleset_fd)
        else {
            return Err(EBADFD);
        };
        if let Some((_, _, existing)) = rs.rules.iter_mut().find(|(vp, _, _)| vp == &vpath) {
            *existing |= allowed_access;
        } else {
            rs.rules.push((vpath, host_path, allowed_access));
        }
        Ok(())
    }

    pub fn add_landlock_net_port_rule(
        &mut self,
        ruleset_fd: i32,
        port: u64,
        allowed_access: u64,
    ) -> Result<(), i32> {
        if allowed_access == 0 {
            return Err(ENOMSG);
        }
        if port > u64::from(u16::MAX) {
            return Err(EINVAL);
        }
        let Some(slot) = self.fds.get_mut(&ruleset_fd) else {
            return Err(EBADF);
        };
        let FdEntry::LandlockRuleset(rs) = &mut slot.entry else {
            return Err(EBADFD);
        };
        if (allowed_access & !rs.handled_access_net) != 0 {
            return Err(EINVAL);
        }
        let p = port as u16;
        if let Some((_, existing)) = rs.net_rules.iter_mut().find(|(rp, _)| *rp == p) {
            *existing |= allowed_access;
        } else {
            rs.net_rules.push((p, allowed_access));
        }
        Ok(())
    }

    /// Enforce a virtual Landlock ruleset inside `JailedFs` and return the host
    /// `(handled_access, Vec<FsPathRule>)` to mirror onto the outer host kernel.
    pub fn enforce_landlock_ruleset(
        &mut self,
        ruleset_fd: i32,
    ) -> Result<(u64, Vec<FsPathRule>), i32> {
        let (handled_fs, _handled_net, _has_net_rules, host_rules) =
            self.enforce_landlock_ruleset_v2(ruleset_fd)?;
        Ok((handled_fs, host_rules))
    }

    /// Enforce a virtual Landlock ruleset (FS + optional net access rights) and
    /// return `(handled_access_fs, handled_access_net, Vec<FsPathRule>)`.
    pub fn enforce_landlock_ruleset_ex(
        &mut self,
        ruleset_fd: i32,
    ) -> Result<(u64, u64, Vec<FsPathRule>), i32> {
        let (handled_fs, handled_net, _has_net_rules, host_rules) =
            self.enforce_landlock_ruleset_v2(ruleset_fd)?;
        Ok((handled_fs, handled_net, host_rules))
    }

    /// Enforce a virtual Landlock ruleset and also indicate whether explicit net port
    /// allow-rules were attached (so caller only hard-denies all host egress when empty).
    pub fn enforce_landlock_ruleset_v2(
        &mut self,
        ruleset_fd: i32,
    ) -> Result<(u64, u64, bool, Vec<FsPathRule>), i32> {
        let (hfs, hnet, _scoped, has_net, host_rules) =
            self.enforce_landlock_ruleset_v6(ruleset_fd)?;
        Ok((hfs, hnet, has_net, host_rules))
    }

    /// Enforce a virtual Landlock ABI v6 ruleset (FS + net + scoped) and register
    /// the updated domain hierarchy in `landlock_scope_registry`.
    #[allow(clippy::type_complexity)]
    pub fn enforce_landlock_ruleset_v6(
        &mut self,
        ruleset_fd: i32,
    ) -> Result<(u64, u64, u64, bool, Vec<FsPathRule>), i32> {
        const LANDLOCK_MAX_NUM_LAYERS: usize = 16;
        static NEXT_LL_DOMAIN_SEQ: AtomicU64 = AtomicU64::new(1);
        let Some(slot) = self.fds.get(&ruleset_fd) else {
            return Err(EBADF);
        };
        let FdEntry::LandlockRuleset(rs) = &slot.entry else {
            return Err(EBADFD);
        };
        if self.landlock_domains.len() >= LANDLOCK_MAX_NUM_LAYERS {
            return Err(E2BIG);
        }
        let handled = rs.handled_access_fs;
        let handled_net = rs.handled_access_net;
        let scoped = rs.scoped;
        let has_net_rules = !rs.net_rules.is_empty();
        let virtual_rules = rs
            .rules
            .iter()
            .map(|(vp, _, acc)| (vp.clone(), *acc))
            .collect();
        let net_rules = rs.net_rules.clone();
        let host_rules = rs
            .rules
            .iter()
            .map(|(_, hp, acc)| FsPathRule {
                host_path: hp.clone(),
                allowed_access: *acc,
            })
            .collect();

        if handled != 0 || handled_net != 0 || scoped != 0 {
            let seq = NEXT_LL_DOMAIN_SEQ.fetch_add(1, Ordering::Relaxed) & 0xFFFF_FFFF;
            let domain_id = ((std::process::id() as u64) << 32) | seq;
            self.landlock_domains.push(EnforcedLandlockDomain {
                domain_id,
                handled_access_fs: handled,
                handled_access_net: handled_net,
                scoped,
                rules: virtual_rules,
                net_rules,
            });
            let layers = self.landlock_scope_layers();
            self.landlock_scope_registry
                .register_process_domains(self.owner_guest_pid, &layers);
        }
        Ok((handled, handled_net, scoped, has_net_rules, host_rules))
    }

    pub fn pipe2(&mut self, flags: i32, euid: u32, cap_effective: u64) -> Result<(i32, i32), i32> {
        const O_DIRECT: i32 = 0o40000;
        if (flags & !(O_CLOEXEC | O_NONBLOCK | O_DIRECT)) != 0 {
            return Err(EINVAL);
        }
        let (r, w) = create_pipe_pair_with_backend(
            Arc::clone(&self.event_bus),
            self.host_lock_backend.clone(),
        );
        let unpriv = euid != 0 && (cap_effective & (1u64 << 24)) == 0; // CAP_SYS_RESOURCE
        if unpriv && self.virt.pipe_max_size > 0 && self.virt.pipe_max_size < r.pipe_size() as u64 {
            let _ = r.set_pipe_size(self.virt.pipe_max_size);
        }
        if let (Some(r_raw), Some(w_raw), Some(ref backend)) =
            (r.os_raw_fd(), w.os_raw_fd(), &self.host_lock_backend)
        {
            backend.tune_pipe_fds(r_raw, w_raw, r.pipe_size());
        }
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

    pub fn unix_socketpair_typed(
        &mut self,
        is_dgram: bool,
        is_seqpacket: bool,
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
        let (mut a, mut b) = if is_seqpacket {
            if let Some(Ok((f0, f1))) = self
                .host_lock_backend
                .as_ref()
                .map(|bk| bk.unix_socketpair_seqpacket())
            {
                use std::os::fd::OwnedFd;
                use std::os::unix::net::UnixStream;
                let s0 = UnixStream::from(OwnedFd::from(f0));
                let s1 = UnixStream::from(OwnedFd::from(f1));
                (
                    UnixSocketEnd::from_host_stream_typed(s0, true, Arc::clone(&self.event_bus)),
                    UnixSocketEnd::from_host_stream_typed(s1, true, Arc::clone(&self.event_bus)),
                )
            } else if self.host_lock_backend.is_some() {
                if let Ok((s0, s1)) = std::os::unix::net::UnixStream::pair() {
                    (
                        UnixSocketEnd::from_host_stream_typed(s0, true, Arc::clone(&self.event_bus)),
                        UnixSocketEnd::from_host_stream_typed(s1, true, Arc::clone(&self.event_bus)),
                    )
                } else {
                    create_unix_socketpair_typed(is_dgram, is_seqpacket, Arc::clone(&self.event_bus))
                }
            } else {
                create_unix_socketpair_typed(is_dgram, is_seqpacket, Arc::clone(&self.event_bus))
            }
        } else if !is_dgram && self.host_lock_backend.is_some() {
            if let Ok((s0, s1)) = std::os::unix::net::UnixStream::pair() {
                (
                    UnixSocketEnd::from_host_stream_typed(s0, false, Arc::clone(&self.event_bus)),
                    UnixSocketEnd::from_host_stream_typed(s1, false, Arc::clone(&self.event_bus)),
                )
            } else {
                create_unix_socketpair_typed(is_dgram, is_seqpacket, Arc::clone(&self.event_bus))
            }
        } else if is_dgram && self.host_lock_backend.is_some() {
            if let Ok((d0, d1)) = std::os::unix::net::UnixDatagram::pair() {
                (
                    UnixSocketEnd::from_host_dgram(d0, Arc::clone(&self.event_bus)),
                    UnixSocketEnd::from_host_dgram(d1, Arc::clone(&self.event_bus)),
                )
            } else {
                create_unix_socketpair_typed(is_dgram, is_seqpacket, Arc::clone(&self.event_bus))
            }
        } else {
            create_unix_socketpair_typed(is_dgram, is_seqpacket, Arc::clone(&self.event_bus))
        };
        UnixSocketEnd::link_bpf_peers(&mut a, &mut b);
        if let (Some(ra), Some(rb), Some(ref backend)) = (
            a.any_raw_fd(),
            b.any_raw_fd(),
            &self.host_lock_backend,
        ) {
            backend.tune_pipe_fds(ra, rb, 262_144);
        }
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

    pub fn prepare_inotify_add_watch(
        &self,
        fd: i32,
        raw_path: &str,
        mask: u32,
        proc_snap: &ProcSnapshot,
    ) -> Result<(Arc<InotifyInstance>, PathBuf), i32> {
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
        self.check_landlock_resolved(&vpath, nofollow, LANDLOCK_ACCESS_FS_READ_DIR)?;
        Ok((inst, vpath))
    }

    pub fn inotify_add_watch(
        &self,
        fd: i32,
        raw_path: &str,
        mask: u32,
        proc_snap: &ProcSnapshot,
    ) -> Result<i32, i32> {
        let (inst, vpath) = self.prepare_inotify_add_watch(fd, raw_path, mask, proc_snap)?;
        let wd = inst.add_watch(vpath, mask)?;
        if let Some(ref hook) = self.on_inotify_watch_added {
            hook();
        }
        Ok(wd)
    }

    pub fn get_inotify_instance(&self, fd: i32) -> Result<Arc<InotifyInstance>, i32> {
        match &self.fds.get(&fd).ok_or(EBADF)?.entry {
            FdEntry::Inotify(i) => Ok(Arc::clone(i)),
            _ => Err(EINVAL),
        }
    }

    pub fn inotify_rm_watch(&self, fd: i32, wd: i32) -> Result<(), i32> {
        let inst = self.get_inotify_instance(fd)?;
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
        if matches!(
            target_slot.entry,
            FdEntry::PathOnly { .. } | FdEntry::MountTree(_)
        ) {
            return Err(EBADF);
        }
        let ep = match &self.fds.get(&epfd).ok_or(EBADF)?.entry {
            FdEntry::Epoll(e) => Arc::clone(e),
            _ => return Err(EINVAL),
        };
        if op == EPOLL_CTL_ADD {
            match &target_slot.entry {
                FdEntry::VirtualReadOnly { virtual_path, .. }
                    if virtual_path.starts_with("/proc")
                        && virtual_path
                            .file_name()
                            .is_some_and(|n| n == "mounts" || n == "mountinfo") => {}
                FdEntry::RegularFile { .. }
                | FdEntry::Directory { .. }
                | FdEntry::VirtualReadOnly { .. }
                | FdEntry::VirtualDirectory { .. }
                | FdEntry::VirtualProcWritable { .. }
                | FdEntry::VirtualDevNull
                | FdEntry::VirtualDevZero
                | FdEntry::VirtualDevUrandom
                | FdEntry::VirtualDevFull
                | FdEntry::VirtualDevLoopControl
                | FdEntry::VirtualDevLoop(_)
                | FdEntry::VirtualDevUserfaultFd
                | FdEntry::FuseFile { .. }
                | FdEntry::FuseDirectory { .. }
                | FdEntry::TmpfsFile { .. }
                | FdEntry::TmpfsDirectory { .. }
                | FdEntry::MemFd { .. } => return Err(EPERM),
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
                let (m, seq) =
                    r.poll_readiness_with_seq_and_backend(self.host_lock_backend.as_ref());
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
            FdEntry::VirtualDevPty { end, .. } => {
                let (m, seq) = end.poll_readiness_with_backend(self.host_lock_backend.as_ref());
                (m, seq, None)
            }
            FdEntry::Inotify(i) => (i.poll_readiness(), 0, None),
            FdEntry::UserfaultFd(u) => {
                let (m, seq) = u.poll_readiness_with_seq();
                (m, seq, None)
            }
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
                    let (mut mask, seq, host_info) = {
                        let router = net.router.lock().unwrap();
                        let (m, s) = router
                            .poll_readiness_with_seq(**sock_id)
                            .unwrap_or((0, 0));
                        let hi = router.host_socket_poll_info(**sock_id);
                        (m, s, hi)
                    };
                    if let Some((raw_fd, has_buf, rd_shut, wr_shut)) = host_info {
                        if let Some(bk) = self.host_lock_backend.as_ref() {
                            const POLLRDHUP: u32 = 0x2000;
                            let mut hmask = bk.poll_raw_fd(raw_fd, POLLIN | POLLOUT | POLLRDHUP);
                            if has_buf || rd_shut {
                                hmask |= POLLIN;
                            }
                            if wr_shut {
                                hmask &= !POLLOUT;
                            }
                            mask = hmask;
                        }
                    }
                    if let Some(bl) = net.get_bridge_listener(**sock_id) {
                        if bl.has_pending() {
                            mask |= POLLIN;
                        }
                    }
                    (mask, seq, None)
                } else {
                    (0, 0, None)
                }
            }
            FdEntry::PosixMq { queue, .. } => {
                let mut m = 0u32;
                if queue.is_readable() {
                    m |= POLLIN;
                }
                if queue.is_writable() {
                    m |= POLLOUT;
                }
                (m, 0, None)
            }
            FdEntry::NetlinkSocket { pending, .. } => {
                let mut m = POLLOUT;
                if !pending.lock().unwrap().is_empty() {
                    m |= POLLIN;
                }
                (m, 0, None)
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
            FdEntry::VirtualReadOnly { virtual_path, .. }
                if virtual_path.starts_with("/proc")
                    && virtual_path
                        .file_name()
                        .is_some_and(|n| n == "mounts" || n == "mountinfo") =>
            {
                const POLLPRI: u32 = 0x0002;
                const POLLERR: u32 = 0x0008;
                let mut m = POLLIN;
                if self.mount_gen > 0 {
                    m |= POLLPRI | POLLERR;
                }
                (m, self.mount_gen, None)
            }
            FdEntry::Stdin => {
                if matches!(self.stdio_mode, StdioMode::InheritHost) {
                    if let Some(bk) = self.host_lock_backend.as_ref() {
                        const POLLRDHUP: u32 = 0x2000;
                        let m = bk.poll_raw_fd(0, POLLIN | POLLRDHUP);
                        (m, 0, None)
                    } else {
                        (POLLIN, 0, None)
                    }
                } else {
                    (POLLIN, 0, None)
                }
            }
            FdEntry::VirtualReadOnly { .. } | FdEntry::VirtualDevZero => (POLLIN, 0, None),
            FdEntry::VirtualDevNull => (POLLIN | POLLOUT, 0, None),
            _ => (POLLIN | POLLOUT, 0, None),
        };
        Some(res)
    }

    fn extract_blocking_read_handle(&self, fd: i32) -> Option<BlockingReadHandle> {
        let slot = self.fds.get(&fd)?;
        let nb = (slot.status_flags & O_NONBLOCK) != 0;
        match &slot.entry {
            FdEntry::Stdin if matches!(self.stdio_mode, StdioMode::InheritHost) => {
                Some(BlockingReadHandle::Stdin(
                    self.host_lock_backend.clone(),
                    Arc::clone(&self.event_bus),
                    nb,
                ))
            }
            FdEntry::PipeRead(r) => Some(BlockingReadHandle::Pipe(r.try_clone(), nb)),
            FdEntry::EventFd(e) => Some(BlockingReadHandle::EventFd(Arc::clone(e), nb)),
            FdEntry::TimerFd(t) => Some(BlockingReadHandle::TimerFd(Arc::clone(t), nb)),
            FdEntry::SignalFd(s) => Some(BlockingReadHandle::SignalFd(Arc::clone(s), nb)),
            FdEntry::UnixSocket(u) => Some(BlockingReadHandle::UnixSocket(u.try_clone(), nb)),
            FdEntry::VirtualDevPty {
                is_master, end, ..
            } => {
                if *is_master {
                    Some(BlockingReadHandle::PtyMaster(end.try_clone(), nb))
                } else {
                    Some(BlockingReadHandle::UnixSocket(end.try_clone(), nb))
                }
            }
            FdEntry::Inotify(i) => Some(BlockingReadHandle::Inotify(Arc::clone(i), nb)),
            FdEntry::UserfaultFd(u) => Some(BlockingReadHandle::UserfaultFd(Arc::clone(u), nb)),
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
            FdEntry::RegularFile {
                file,
                virtual_path,
                writable: true,
                ..
            } => Some(BlockingWriteHandle::RegularFile(
                Arc::clone(file),
                virtual_path.clone(),
            )),
            FdEntry::PipeWrite(w) => Some(BlockingWriteHandle::Pipe(
                w.try_clone(),
                nb,
                self.host_lock_backend.clone(),
            )),
            FdEntry::EventFd(e) => Some(BlockingWriteHandle::EventFd(Arc::clone(e), nb)),
            FdEntry::UnixSocket(u) => Some(BlockingWriteHandle::UnixSocket(u.try_clone(), nb)),
            FdEntry::VirtualDevPty { end, .. } => {
                Some(BlockingWriteHandle::UnixSocket(end.try_clone(), nb))
            }
            FdEntry::VirtSocket {
                sock_id,
                nonblocking,
            } => self.virt_net.as_ref().map(|net| {
                BlockingWriteHandle::VirtSocket(net.clone(), **sock_id, *nonblocking || nb)
            }),
            _ => None,
        }
    }
}

enum BlockingReadHandle {
    Stdin(Option<Arc<dyn HostFileLockBackend>>, Arc<EventBus>, bool),
    Pipe(PipeReader, bool),
    EventFd(Arc<EventFd>, bool),
    TimerFd(Arc<TimerFd>, bool),
    SignalFd(Arc<SignalFd>, bool),
    UnixSocket(UnixSocketEnd, bool),
    PtyMaster(UnixSocketEnd, bool),
    Inotify(Arc<InotifyInstance>, bool),
    UserfaultFd(Arc<crate::uffd::UserfaultFd>, bool),
    VirtSocket(VirtNetContext, VirtSockId, bool),
}

enum BlockingWriteHandle {
    RegularFile(Arc<File>, PathBuf),
    Pipe(PipeWriter, bool, Option<Arc<dyn HostFileLockBackend>>),
    EventFd(Arc<EventFd>, bool),
    UnixSocket(UnixSocketEnd, bool),
    VirtSocket(VirtNetContext, VirtSockId, bool),
}

/// Thread-safe, cloneable canonical host-backed virtual filesystem with zero `..` escape,
/// virtual `/proc`/`/sys`/`/dev` overlay, stacked Landlock domains, and shared FD table
/// accessible from `hypercage-uring` `SQPOLL` and async worker threads.
#[derive(Clone)]
pub struct JailedFs {
    inner: Arc<Mutex<JailedFsCore>>,
}

/// Weak handle to [`JailedFs`] so auxiliary watcher state (such as `SharedChildrenState`)
/// can deliver cross-process inotify events without keeping parent pipe/file FDs alive
/// if forgotten across a fork boundary.
#[derive(Clone)]
pub struct WeakJailedFs {
    inner: Weak<Mutex<JailedFsCore>>,
}

impl WeakJailedFs {
    pub fn upgrade(&self) -> Option<JailedFs> {
        self.inner.upgrade().map(|inner| JailedFs { inner })
    }
}

impl JailedFs {
    pub fn downgrade(&self) -> WeakJailedFs {
        WeakJailedFs {
            inner: Arc::downgrade(&self.inner),
        }
    }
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

    pub fn cwd_is_proc_or_dev(&self) -> bool {
        let g = self.inner.lock().unwrap();
        let c = g.cwd();
        c.starts_with("/proc") || c.starts_with("/dev")
    }

    pub fn fd_count(&self) -> usize {
        self.inner.lock().unwrap().fd_count()
    }

    pub fn list_open_fds(&self) -> Vec<(i32, String)> {
        self.inner.lock().unwrap().list_open_fds()
    }

    pub fn list_fdinfo_extras(&self) -> Vec<(i32, String)> {
        self.inner.lock().unwrap().list_fdinfo_extras()
    }

    pub fn current_regular_write_offset(&self, fd: i32) -> Option<u64> {
        self.inner.lock().unwrap().current_regular_write_offset(fd)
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

    pub fn read_fd_bytes(&self, fd: i32) -> Result<Vec<u8>, i32> {
        self.inner.lock().unwrap().read_fd_bytes(fd)
    }

    pub fn fd_memfd_seals(&self, fd: i32) -> Option<u32> {
        let g = self.inner.lock().unwrap();
        match &g.fds.get(&fd)?.entry {
            FdEntry::MemFd { seals, .. } => Some(*seals.lock().unwrap()),
            _ => None,
        }
    }

    pub fn set_exec_memfd(&self, info: Option<(u32, Vec<u8>)>) {
        let mut g = self.inner.lock().unwrap();
        g.exec_memfd = info.map(|(s, b)| (s, Arc::new(Mutex::new(b))));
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

    pub fn set_user_ns(&self, user_ns: Arc<Mutex<UserNsState>>) {
        self.inner.lock().unwrap().virt.user_ns = user_ns;
    }

    pub fn set_guest_cred_sources(
        &self,
        initial_uid: u32,
        initial_gid: u32,
        groups: Arc<Mutex<Vec<u32>>>,
        cap_effective: u64,
    ) {
        let mut g = self.inner.lock().unwrap();
        g.initial_owner_uid = initial_uid;
        g.initial_owner_gid = initial_gid;
        g.guest_groups = groups;
        g.guest_cap_effective.store(cap_effective, Ordering::Release);
        g.guest_dac_enforced = true;
    }

    pub fn sync_cap_effective(&self, cap_effective: u64) {
        self.inner
            .lock()
            .unwrap()
            .guest_cap_effective
            .store(cap_effective, Ordering::Release);
    }

    pub fn set_sysvipc(&self, sysvipc: Arc<crate::sysvipc::SysvIpcState>) {
        self.inner.lock().unwrap().virt.sysvipc = Some(sysvipc);
    }

    pub fn set_vtime(&self, vtime: Arc<Mutex<VirtualTimeState>>) {
        self.inner.lock().unwrap().virt.vtime = vtime;
    }

    pub fn set_next_child_pid(&self, next_child_pid: Arc<AtomicI32>) {
        self.inner.lock().unwrap().virt.next_child_pid = next_child_pid;
    }

    pub fn set_known_children(&self, kc: Arc<Mutex<BTreeMap<i32, Arc<AtomicBool>>>>) {
        self.inner.lock().unwrap().virt.known_children = kc;
    }

    pub fn is_under_nosuid(&self, vpath: &Path) -> bool {
        self.inner.lock().unwrap().is_under_nosuid(vpath)
    }

    pub fn is_under_noexec(&self, vpath: &Path) -> bool {
        (self.inner.lock().unwrap().effective_mount_flags(vpath) & MS_NOEXEC) != 0
    }

    pub fn check_not_immutable_or_append_path(
        &self,
        dirfd: i32,
        raw_path: &str,
        allow_append_only: bool,
    ) -> Result<(), i32> {
        let g = self.inner.lock().unwrap();
        let vp = g.normalize_at(dirfd, raw_path)?;
        g.check_not_immutable_or_append(&vp, allow_append_only)
    }

    pub fn check_not_immutable_or_append_fd(
        &self,
        fd: i32,
        allow_append_only: bool,
    ) -> Result<(), i32> {
        let g = self.inner.lock().unwrap();
        let vp = match &g.fds.get(&fd).ok_or(EBADF)?.entry {
            FdEntry::RegularFile { virtual_path, .. }
            | FdEntry::Directory { virtual_path, .. }
            | FdEntry::TmpfsFile { virtual_path, .. }
            | FdEntry::TmpfsDirectory { virtual_path, .. } => virtual_path.clone(),
            _ => return Ok(()),
        };
        g.check_not_immutable_or_append(&vp, allow_append_only)
    }

    pub fn get_inode_flags(&self, fd: i32) -> Result<u32, i32> {
        let g = self.inner.lock().unwrap();
        let vp = match &g.fds.get(&fd).ok_or(EBADF)?.entry {
            FdEntry::RegularFile { virtual_path, .. }
            | FdEntry::Directory { virtual_path, .. }
            | FdEntry::TmpfsFile { virtual_path, .. }
            | FdEntry::TmpfsDirectory { virtual_path, .. } => virtual_path.clone(),
            _ => return Err(ENOTTY),
        };
        Ok(g.inode_flags_for(&vp))
    }

    pub fn set_inode_flags(&self, fd: i32, flags: u32, cap_effective: u64) -> Result<(), i32> {
        let mut g = self.inner.lock().unwrap();
        let vp = match &g.fds.get(&fd).ok_or(EBADF)?.entry {
            FdEntry::RegularFile { virtual_path, .. }
            | FdEntry::Directory { virtual_path, .. }
            | FdEntry::TmpfsFile { virtual_path, .. }
            | FdEntry::TmpfsDirectory { virtual_path, .. } => virtual_path.clone(),
            _ => return Err(ENOTTY),
        };
        if let Ok((_, _, writable)) = g.resolve_vpath(&vp, true) {
            if !writable {
                return Err(EROFS);
            }
        }
        let cur = g.inode_flags_for(&vp);
        let imm_mask = FS_IMMUTABLE_FL | FS_APPEND_FL;
        if ((cur ^ flags) & imm_mask) != 0 && (cap_effective & (1u64 << 9)) == 0 {
            // CAP_LINUX_IMMUTABLE (9) required to toggle immutable/append flags.
            return Err(EPERM);
        }
        if flags == 0 {
            g.inode_flags.remove(&vp);
        } else {
            g.inode_flags.insert(vp, flags);
        }
        Ok(())
    }

    /// Return `(virtual_path, optional_host_path, is_dir, is_symlink_opath, seals)` for
    /// `execveat(AT_EMPTY_PATH)` without ever fabricating a host `/proc/self/fd/<N>` path.
    pub fn fd_exec_info(
        &self,
        fd: i32,
    ) -> Result<(PathBuf, Option<PathBuf>, bool, bool, Option<u32>), i32> {
        let g = self.inner.lock().unwrap();
        if fd == AT_FDCWD {
            return Ok((g.cwd.clone(), None, true, false, None));
        }
        let slot = g.fds.get(&fd).ok_or(EBADF)?;
        match &slot.entry {
            FdEntry::RegularFile {
                virtual_path,
                host_path,
                ..
            } => Ok((
                virtual_path.clone(),
                Some(host_path.clone()),
                false,
                false,
                None,
            )),
            FdEntry::PathOnly {
                virtual_path,
                host_path,
                path_fd,
                nofollow,
            } => {
                let st_opt = if let Some(pfd) = path_fd {
                    sysfs::fstat_fd(pfd.as_fd()).ok()
                } else if let Ok(anc) = g.resolve_vpath_anchored(virtual_path, *nofollow) {
                    sysfs::stat_beneath_root(anc.anchor_fd.as_fd(), &anc.rel, !*nofollow).ok()
                } else {
                    None
                };
                let is_sym = *nofollow && st_opt.is_some_and(|m| m.is_symlink());
                let is_dir = if is_sym {
                    false
                } else {
                    st_opt.is_some_and(|m| m.is_dir())
                };
                Ok((
                    virtual_path.clone(),
                    Some(host_path.clone()),
                    is_dir,
                    is_sym,
                    None,
                ))
            }
            FdEntry::Directory { virtual_path, .. }
            | FdEntry::TmpfsDirectory { virtual_path, .. }
            | FdEntry::VirtualDirectory { virtual_path, .. } => {
                Ok((virtual_path.clone(), None, true, false, None))
            }
            FdEntry::TmpfsFile { virtual_path, .. } => {
                Ok((virtual_path.clone(), None, false, false, None))
            }
            FdEntry::MemFd { name, seals, .. } => Ok((
                PathBuf::from(format!("/memfd:{name}")),
                None,
                false,
                false,
                Some(*seals.lock().unwrap()),
            )),
            _ => Err(EACCES),
        }
    }

    pub fn is_tun_fd(&self, fd: i32) -> bool {
        let g = self.inner.lock().unwrap();
        match g.fds.get(&fd).map(|s| &s.entry) {
            Some(FdEntry::RegularFile {
                virtual_path,
                host_path,
                ..
            }) => {
                virtual_path == Path::new("/dev/net/tun")
                    || host_path == Path::new("/dev/net/tun")
            }
            _ => false,
        }
    }

    pub fn vm_max_map_count_shared(&self) -> Arc<std::sync::atomic::AtomicU32> {
        Arc::clone(&self.inner.lock().unwrap().virt.vm_max_map_count)
    }

    /// Return `(gc_delay, root_maxkeys, maxkeys, root_maxbytes, maxbytes)` from virtual sysctls.
    pub fn keys_sysctl_limits(&self) -> (u32, u32, u32, u32, u32) {
        let g = self.inner.lock().unwrap();
        let gc_raw = g.virt.keys_gc_delay.load(Ordering::Acquire);
        let gc_delay = if gc_raw == 0 { 300 } else { gc_raw - 1 };
        let rmk = g.virt.keys_root_maxkeys.load(Ordering::Acquire);
        let root_maxkeys = if rmk == 0 { 1_000_000 } else { rmk };
        let mk = g.virt.keys_maxkeys.load(Ordering::Acquire);
        let maxkeys = if mk == 0 { 200 } else { mk };
        let rmb = g.virt.keys_root_maxbytes.load(Ordering::Acquire);
        let root_maxbytes = if rmb == 0 { 25_000_000 } else { rmb };
        let mb = g.virt.keys_maxbytes.load(Ordering::Acquire);
        let maxbytes = if mb == 0 { 20_000 } else { mb };
        (gc_delay, root_maxkeys, maxkeys, root_maxbytes, maxbytes)
    }

    /// Return `(has_conflicting_lease, newly_triggered_signals)` for an `open()` of `host_path`.
    /// Also auto-expires any breaking lease whose `lease-break-time` has elapsed.
    pub fn check_and_break_leases(
        &self,
        host_path: &Path,
        is_write: bool,
    ) -> (bool, Vec<u32>) {
        let mut g = self.inner.lock().unwrap();
        let break_secs = u64::from(if g.virt.lease_break_time == 0 {
            45
        } else {
            g.virt.lease_break_time
        });
        let now = std::time::Instant::now();
        let mut active_conflict = false;
        let mut signals = Vec::new();
        for slot in g.fds.values_mut() {
            if slot.lease == F_UNLCK {
                continue;
            }
            let same_file = match &slot.entry {
                FdEntry::RegularFile { host_path: hp, .. } => hp == host_path,
                _ => false,
            };
            if !same_file {
                continue;
            }
            let conflicts = slot.lease == F_WRLCK || (slot.lease == F_RDLCK && is_write);
            if !conflicts {
                continue;
            }
            if let Some(started) = slot.lease_break_started {
                if now.duration_since(started).as_secs() >= break_secs {
                    // Lease-break timeout elapsed: forcibly revoke lease.
                    slot.lease = F_UNLCK;
                    slot.lease_breaking = false;
                    slot.lease_break_wants_write = false;
                    slot.lease_break_started = None;
                    continue;
                }
            }
            active_conflict = true;
            if is_write {
                slot.lease_break_wants_write = true;
            }
            if !slot.lease_breaking {
                slot.lease_breaking = true;
                slot.lease_break_wants_write = is_write;
                slot.lease_break_started = Some(now);
                let sig = if slot.sig > 0 && slot.sig <= 64 {
                    slot.sig as u32
                } else {
                    29 // SIGIO
                };
                signals.push(sig);
            }
        }
        (active_conflict, signals)
    }

    pub fn lease_break_time_secs(&self) -> u64 {
        let v = self.inner.lock().unwrap().virt.lease_break_time;
        u64::from(if v == 0 { 45 } else { v })
    }

    /// True if any open descriptor currently holds a non-unlocked `F_SETLEASE` lease.
    pub fn has_any_lease(&self) -> bool {
        self.inner
            .lock()
            .unwrap()
            .fds
            .values()
            .any(|s| s.lease != F_UNLCK)
    }

    pub fn inode_flags_for_target(&self, dirfd: i32, raw_path: &str, flags: i32) -> u32 {
        let g = self.inner.lock().unwrap();
        let vpath = if raw_path.is_empty() && (flags & AT_EMPTY_PATH) != 0 {
            match g.fds.get(&dirfd).map(|s| &s.entry) {
                Some(FdEntry::RegularFile { virtual_path, .. })
                | Some(FdEntry::Directory { virtual_path, .. })
                | Some(FdEntry::TmpfsFile { virtual_path, .. })
                | Some(FdEntry::TmpfsDirectory { virtual_path, .. })
                | Some(FdEntry::PathOnly { virtual_path, .. }) => virtual_path.clone(),
                _ => return 0,
            }
        } else if let Ok(vp) = g.normalize_at(dirfd, raw_path) {
            vp
        } else {
            return 0;
        };
        g.inode_flags_for(&vpath)
    }

    pub fn reset_netns_sysctls(&self) {
        let mut g = self.inner.lock().unwrap();
        g.virt.net_ipv4_conf_lo_tag = 0;
        g.virt.net_ipv4_conf_default_tag = 0;
    }

    pub fn mqueue_queues_max(&self) -> usize {
        let v = self.inner.lock().unwrap().virt.mqueue_queues_max;
        if v == 0 { 256 } else { v as usize }
    }

    pub fn is_cwd_outside_chroot(&self) -> bool {
        self.inner.lock().unwrap().cwd_outside_chroot
    }

    pub(crate) fn from_core(inner: Arc<Mutex<JailedFsCore>>) -> Self {
        Self { inner }
    }

    pub fn check_exec_access(&self, vpath: &Path, host_path: &Path) -> Result<(), i32> {
        self.inner
            .lock()
            .unwrap()
            .check_exec_access(vpath, host_path)
    }

    pub fn is_tmpfs_path(&self, dirfd: i32, raw_path: &str) -> bool {
        let g = self.inner.lock().unwrap();
        let Ok(vpath) = g.normalize_at(dirfd, raw_path) else {
            return false;
        };
        g.resolve_tmpfs_mount(&vpath).is_some()
            || g.shared_tmpfs_paths
                .iter()
                .any(|mp| vpath == *mp || vpath.starts_with(mp))
    }

    pub fn set_proc_pid_maps(
        &self,
        proc_pid_maps: Arc<Mutex<hypercage_container::ProcPidNamespaceMap>>,
    ) {
        self.inner.lock().unwrap().virt.proc_pid_maps = proc_pid_maps;
    }

    pub fn proc_writable_pid_kind(&self, fd: i32) -> Option<(u32, ProcWritableKind)> {
        let g = self.inner.lock().unwrap();
        match g.fds.get(&fd).map(|s| &s.entry) {
            Some(FdEntry::VirtualProcWritable { kind, .. }) => match *kind {
                ProcWritableKind::PidUidMap(pid)
                | ProcWritableKind::PidGidMap(pid)
                | ProcWritableKind::PidSetgroups(pid) => Some((pid, *kind)),
                _ => None,
            },
            _ => None,
        }
    }

    /// Apply a forwarded cross-PID `/proc/<pid>/{setgroups,uid_map,gid_map}` write
    /// onto this process's own `UserNsState` (`kind_code`: 1=setgroups, 2=uid_map, 3=gid_map).
    pub fn apply_forwarded_userns_write(&self, kind_code: u8, data: &[u8]) {
        let g = self.inner.lock().unwrap();
        let mut uns = g.virt.user_ns.lock().unwrap();
        if !uns.active {
            uns.active = true;
        }
        match kind_code {
            1 => {
                let _ = uns.write_setgroups(data);
            }
            2 => {
                let _ = uns.write_uid_map(data, u64::MAX);
            }
            3 => {
                let _ = uns.write_gid_map(data, u64::MAX);
            }
            _ => {}
        }
    }

    pub fn mount_tmpfs(&self, guest_path: &Path) -> Result<(), i32> {
        let mut g = self.inner.lock().unwrap();
        let norm = g.normalize_at(AT_FDCWD, &guest_path.to_string_lossy())?;
        g.tmpfs_mounts
            .insert(norm, Arc::new(Mutex::new(TmpfsMount::new(true))));
        g.mount_gen = g.mount_gen.wrapping_add(1);
        let bus = Arc::clone(&g.event_bus);
        drop(g);
        bus.notify();
        Ok(())
    }

    /// Mount an ephemeral in-memory tmpfs backed by a private directory under `/dev/shm`
    /// (or `std::env::temp_dir()` on macOS where `/dev/shm` does not exist)
    /// so all forked child processes share the same writable tmpfs even under `--ro-root`.
    /// Falls back to the in-process pure-Rust `TmpfsMount` if creation fails.
    pub fn mount_shared_tmpfs(&self, guest_path: &Path) -> Result<(), i32> {
        static NEXT_TMPFS: AtomicU64 = AtomicU64::new(1);
        let pid = std::process::id();
        let seq = NEXT_TMPFS.fetch_add(1, Ordering::Relaxed);
        let shm_base = Path::new("/dev/shm");
        let dir_name = format!(".hc_tmpfs_{pid}_{seq}");
        let base = if shm_base.is_dir() {
            shm_base.to_path_buf()
        } else {
            std::env::temp_dir()
        };
        let host_dir = if base.is_dir() {
            let candidate = base.join(&dir_name);
            if DirBuilder::new().mode(0o700).create(&candidate).is_ok() {
                Some(candidate)
            } else {
                None
            }
        } else {
            None
        };
        let Some(host_path) = host_dir else {
            return self.mount_tmpfs(guest_path);
        };
        let canonical = std::fs::canonicalize(&host_path).unwrap_or(host_path);
        let mut g = self.inner.lock().unwrap();
        let norm = g.normalize_at(AT_FDCWD, &guest_path.to_string_lossy())?;
        g.bind_mounts.retain(|b| b.guest_path != norm);
        g.tmpfs_mounts.remove(&norm);
        g.bind_mounts.push(BindMount::new(
            canonical.clone(),
            norm.clone(),
            true,
            false,
        ));
        g.shared_tmpfs_paths.push(norm);
        g.ephemeral_dirs.push(EphemeralTmpfsDir {
            path: canonical,
            creator_pid: pid,
        });
        g.mount_gen = g.mount_gen.wrapping_add(1);
        let bus = Arc::clone(&g.event_bus);
        drop(g);
        bus.notify();
        Ok(())
    }

    /// Mount a writable host directory bind at `guest_path`.
    pub fn mount_rw_bind(&self, host_path: &Path, guest_path: &Path) -> Result<(), i32> {
        let canonical = std::fs::canonicalize(host_path).map_err(|e| errno::from_io_error(&e))?;
        let mut g = self.inner.lock().unwrap();
        let norm = g.normalize_at(AT_FDCWD, &guest_path.to_string_lossy())?;
        g.bind_mounts.retain(|b| b.guest_path != norm);
        g.bind_mounts
            .push(BindMount::new(canonical, norm, true, false));
        Ok(())
    }

    /// Host paths of writable bind mounts (e.g. ephemeral `--tmpfs` mounts) that need
    /// read+write access in outer host Landlock while `--ro-root` stays strictly read-only.
    pub fn rw_bind_host_paths(&self) -> Vec<PathBuf> {
        let g = self.inner.lock().unwrap();
        g.bind_mounts
            .iter()
            .filter(|b| b.writable && !b.is_old_root)
            .map(|b| b.host_path.clone())
            .collect()
    }

    pub fn prepare_capture_for_fork(&mut self) {
        self.inner.lock().unwrap().prepare_capture_for_fork();
    }

    /// Prepare capture buffers, mark pipes/eventfds cross-process, attach VirtNet fork bridge
    /// listeners for any listening sockets, and hold ALL `EpollInstance` mutexes, `JailedFs`'s
    /// mutex, open FD IPC mutexes, `InProcessPosixLockTable`, and `EventBus` lock in canonical
    /// lock order (`ep.inner` -> `fs.inner` -> FD IPC mutexes -> `InProcessPosixLockTable` ->
    /// `event_bus`) across host `fork()` so no peer guest thread can leave any lock held in the
    /// forked child.
    pub fn with_fork_quiesce<R>(&mut self, f: impl FnOnce() -> R) -> R {
        enum FdLockTarget<'a> {
            PipeRead(&'a PipeReader),
            PipeWrite(&'a PipeWriter),
            EventFd(&'a EventFd),
            TimerFd(&'a TimerFd),
            SignalFd(&'a SignalFd),
            Inotify(&'a InotifyInstance),
            UserfaultFd(&'a crate::uffd::UserfaultFd),
        }

        fn with_fd_locks<R>(items: &[FdLockTarget<'_>], f: impl FnOnce() -> R) -> R {
            match items.split_first() {
                None => f(),
                Some((FdLockTarget::PipeRead(r), rest)) => {
                    r.with_fork_locked(|| with_fd_locks(rest, f))
                }
                Some((FdLockTarget::PipeWrite(w), rest)) => {
                    w.with_fork_locked(|| with_fd_locks(rest, f))
                }
                Some((FdLockTarget::EventFd(e), rest)) => {
                    e.with_fork_locked(|| with_fd_locks(rest, f))
                }
                Some((FdLockTarget::TimerFd(t), rest)) => {
                    t.with_fork_locked(|| with_fd_locks(rest, f))
                }
                Some((FdLockTarget::SignalFd(s), rest)) => {
                    s.with_fork_locked(|| with_fd_locks(rest, f))
                }
                Some((FdLockTarget::Inotify(i), rest)) => {
                    i.with_fork_locked(|| with_fd_locks(rest, f))
                }
                Some((FdLockTarget::UserfaultFd(u), rest)) => {
                    u.with_fork_locked(|| with_fd_locks(rest, f))
                }
            }
        }

        // Global lock order: `EpollInstance::inner` MUST be acquired BEFORE `fs.inner`
        // (matching `epoll_pwait`). Loop in case a sibling thread opens a new epoll FD
        // during the brief window between snapshotting and acquiring `fs.inner`.
        let mut f_opt = Some(f);
        loop {
            let mut eps: Vec<Arc<EpollInstance>> = {
                let core = self.inner.lock().unwrap();
                core.fds
                    .values()
                    .filter_map(|slot| match &slot.entry {
                        FdEntry::Epoll(ep) => Some(Arc::clone(ep)),
                        _ => None,
                    })
                    .collect()
            };
            eps.sort_by_key(|ep| Arc::as_ptr(ep) as usize);
            eps.dedup_by_key(|ep| Arc::as_ptr(ep) as usize);

            let maybe_out: Option<R> = EpollInstance::with_all_locked(&eps, || {
                let mut core = self.inner.lock().unwrap();
                // Verify every currently open EpollInstance is already locked in `eps`.
                let all_covered = core.fds.values().all(|slot| match &slot.entry {
                    FdEntry::Epoll(ep) => {
                        let ptr = Arc::as_ptr(ep) as usize;
                        eps.binary_search_by_key(&ptr, |e| Arc::as_ptr(e) as usize)
                            .is_ok()
                    }
                    _ => true,
                });
                if !all_covered {
                    return None;
                }
                core.prepare_capture_for_fork();
                if let Some(ref net) = core.virt_net {
                    let _ = net.ensure_fork_bridge_dir();
                    for slot in core.fds.values() {
                        if let FdEntry::VirtSocket { sock_id, .. } = &slot.entry {
                            let listen_addr =
                                net.router.lock().unwrap().listening_local_addr(**sock_id);
                            if let Some(addr) = listen_addr {
                                let _ = net.attach_bridge_listener(**sock_id, addr);
                            }
                        }
                    }
                }
                let mut fd_locks: Vec<(usize, FdLockTarget<'_>)> = Vec::new();
                for slot in core.fds.values() {
                    match &slot.entry {
                        FdEntry::PipeRead(r) => {
                            r.mark_cross_process();
                            fd_locks.push((r.lock_identity_ptr(), FdLockTarget::PipeRead(r)));
                        }
                        FdEntry::PipeWrite(w) => {
                            w.mark_cross_process();
                            if let Some(ptr) = w.lock_identity_ptr() {
                                fd_locks.push((ptr, FdLockTarget::PipeWrite(w)));
                            }
                        }
                        FdEntry::EventFd(e) => {
                            e.prepare_for_fork();
                            fd_locks.push((Arc::as_ptr(e) as usize, FdLockTarget::EventFd(e)));
                        }
                        FdEntry::TimerFd(t) => {
                            fd_locks.push((Arc::as_ptr(t) as usize, FdLockTarget::TimerFd(t)));
                        }
                        FdEntry::SignalFd(s) => {
                            fd_locks.push((Arc::as_ptr(s) as usize, FdLockTarget::SignalFd(s)));
                        }
                        FdEntry::Inotify(i) => {
                            fd_locks.push((Arc::as_ptr(i) as usize, FdLockTarget::Inotify(i)));
                        }
                        FdEntry::UserfaultFd(u) => {
                            fd_locks.push((Arc::as_ptr(u) as usize, FdLockTarget::UserfaultFd(u)));
                        }
                        _ => {}
                    }
                }
                fd_locks.sort_by_key(|(ptr, _)| *ptr);
                fd_locks.dedup_by_key(|(ptr, _)| *ptr);
                let lock_targets: Vec<FdLockTarget<'_>> =
                    fd_locks.into_iter().map(|(_, t)| t).collect();

                let bus = Arc::clone(&core.event_bus);
                let func = f_opt.take().expect("fork closure called once");
                Some(with_fd_locks(&lock_targets, || {
                    let _posix_locks = InProcessPosixLockTable::global().locks.lock().unwrap();
                    bus.with_locked(func)
                }))
            });
            if let Some(res) = maybe_out {
                return res;
            }
        }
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

    pub fn close_cloexec_fds(&mut self) -> Vec<PathBuf> {
        let (rings, epoll_cleanups, closed_writable_paths) = {
            let mut g = self.inner.lock().unwrap();
            let to_close: Vec<i32> = g
                .fds
                .iter()
                .filter_map(|(&fd, slot)| if slot.cloexec { Some(fd) } else { None })
                .collect();
            let mut removed = Vec::new();
            let mut ep_clean = Vec::new();
            let mut writable_paths = Vec::new();
            for fd in to_close {
                if let Some(slot) = g.fds.get(&fd) {
                    if let FdEntry::RegularFile {
                        host_path,
                        writable: true,
                        ..
                    } = &slot.entry
                    {
                        writable_paths.push(host_path.clone());
                    }
                }
                if let Ok((r, eps)) = g.close_returning_ring(fd) {
                    if let Some(ring) = r {
                        removed.push(ring);
                    }
                    if !eps.is_empty() {
                        ep_clean.push((fd, eps));
                    }
                }
            }
            (removed, ep_clean, writable_paths)
        };
        for (fd, eps) in epoll_cleanups {
            for ep in eps {
                ep.remove_closed_fd(fd);
            }
        }
        for r in rings {
            r.shutdown();
        }
        closed_writable_paths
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
        if (flags & CLOSE_RANGE_UNSHARE) != 0 && Arc::strong_count(&self.inner) > 1 {
            // Detach this thread/child's FD table from any `CLONE_FILES` sibling before
            // mutating or closing descriptors.
            let unshared = self.clone_for_vfork(true);
            self.inner = unshared.inner;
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

    /// Create a guest memfd pre-populated with `data` and locked with `seals`
    /// (used by `DRM_IOCTL_PRIME_HANDLE_TO_FD` to emit `WC_HL_MEMFD` / `SVDMABF1` tokens).
    pub fn create_sealed_memfd_bytes(
        &mut self,
        name: &str,
        data: &[u8],
        seals: u32,
        cloexec: bool,
    ) -> Result<i32, i32> {
        let mut g = self.inner.lock().unwrap();
        let flags = MFD_ALLOW_SEALING | if cloexec { MFD_CLOEXEC } else { 0 };
        let fd = g.memfd_create(name, flags)?;
        if let Some(slot) = g.fds.get_mut(&fd) {
            if let FdEntry::MemFd {
                file: ref backing,
                data: ref buf,
                seals: ref seal_lock,
                ..
            } = slot.entry
            {
                if let Some(ref f) = backing {
                    use std::os::unix::fs::FileExt;
                    f.write_all_at(data, 0)
                        .map_err(|e| e.raw_os_error().unwrap_or(hypercage_abi::errno::EIO))?;
                }
                *buf.lock().unwrap() = data.to_vec();
                *seal_lock.lock().unwrap() = seals;
            }
        }
        Ok(fd)
    }

    /// Extract the shared `DrmNodeSession` from a guest `/dev/dri/card0` or `/dev/dri/renderD128` FD.
    pub fn drm_device_session(
        &self,
        fd: i32,
    ) -> Option<Arc<Mutex<hypercage_android::DrmNodeSession>>> {
        self.inner.lock().unwrap().drm_device_session(fd)
    }

    /// Attach a cross-process `wc-hl-manager` `/proc/<vpid>` bridge.
    pub fn set_container_proc_bridge(
        &mut self,
        bridge: Arc<dyn crate::virtfs::ContainerProcBridge>,
    ) {
        self.inner.lock().unwrap().set_container_proc_bridge(bridge);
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

    pub fn pidfd_info(&self, fd: i32) -> Option<(i32, bool, bool)> {
        let g = self.inner.lock().unwrap();
        match &g.fds.get(&fd)?.entry {
            FdEntry::PidFd(p) => Some((p.pid, p.is_exited(), p.is_unmapped_in_ns())),
            _ => None,
        }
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

    /// Bind an `AF_UNIX` socket to a jailed host filesystem path.
    pub fn unix_socket_bind_host(&self, fd: i32, raw_path: &str) -> Result<(), i32> {
        let (sock, host_path, vpath_str) = {
            let g = self.inner.lock().unwrap();
            let slot = g.fds.get(&fd).ok_or(EBADF)?;
            let FdEntry::UnixSocket(ref u) = slot.entry else {
                return Err(EBADF);
            };
            let vpath = g.normalize_at(AT_FDCWD, raw_path)?;
            g.capability_policy.check_path(&vpath)?;
            g.check_landlock(&vpath, LANDLOCK_ACCESS_FS_MAKE_REG)?;
            let (_, host_path, writable) = g.resolve_vpath(&vpath, true)?;
            if !writable {
                return Err(EROFS);
            }
            if let Some(parent) = host_path.parent() {
                match std::fs::metadata(parent) {
                    Ok(m) if !m.is_dir() => return Err(ENOTDIR),
                    Ok(_) => {}
                    Err(e) => return Err(errno::from_io_error(&e)),
                }
            }
            (u.try_clone(), host_path, vpath.to_string_lossy().into_owned())
        };
        sock.bind_host(&host_path, vpath_str)
    }

    pub fn set_seccomp_vmm(&mut self, enabled: bool) {
        self.inner.lock().unwrap().seccomp_vmm = enabled;
    }

    /// Bind an `AF_UNIX` socket to a Linux abstract namespace name.
    /// Under `--seccomp-vmm` (where host `SYS_BIND`/`SYS_LISTEN`/`SYS_ACCEPT` are blocked),
    /// routes cleanly through the pure-Rust in-VMM abstract socket registry using
    /// `socketpair(AF_UNIX)` with zero host `bind(2)` or `/tmp` access.
    /// Outside `--seccomp-vmm`, uses native Linux abstract sockets (scoped per sandbox in
    /// jailed roots so containers stay isolated without touching `/tmp`), with automatic
    /// fallback to the in-VMM registry if host bind is denied.
    pub fn unix_socket_bind_abstract(&self, fd: i32, name: &[u8]) -> Result<(), i32> {
        let (
            sock,
            seccomp_vmm,
            reg,
            is_jailed,
            root_hash,
            mapped_path,
            ll_reg,
            owner_pid,
            ll_layers,
        ) = {
            let g = self.inner.lock().unwrap();
            let slot = g.fds.get(&fd).ok_or(EBADF)?;
            let FdEntry::UnixSocket(ref u) = slot.entry else {
                return Err(EBADF);
            };
            let is_jailed = g.root_dir != Path::new("/");
            let root_hash = fnv1a_path_hash(&g.root_dir) as u32;
            let mapped = if cfg!(not(target_os = "linux")) && !g.seccomp_vmm {
                Some(resolve_abstract_unix_sock_path(&g, u.is_dgram(), name, true))
            } else {
                None
            };
            (
                u.try_clone(),
                g.seccomp_vmm,
                Arc::clone(&g.abstract_unix_registry),
                is_jailed,
                root_hash,
                mapped,
                Arc::clone(&g.landlock_scope_registry),
                g.owner_guest_pid,
                g.landlock_scope_layers(),
            )
        };
        let bind_res = if seccomp_vmm {
            sock.bind_vmm_abstract(&reg, name)
        } else if let Some(hp) = mapped_path {
            if hp.exists() {
                if sock.is_dgram() {
                    let _ = std::fs::remove_file(&hp);
                } else {
                    match UnixStream::connect(&hp) {
                        Ok(_) => return Err(hypercage_abi::errno::EADDRINUSE),
                        Err(_) => {
                            let _ = std::fs::remove_file(&hp);
                        }
                    }
                }
            }
            let mut raw = Vec::with_capacity(1 + name.len());
            raw.push(0);
            raw.extend_from_slice(name);
            match sock.bind_host(&hp, String::from_utf8_lossy(&raw).into_owned()) {
                Ok(()) => Ok(()),
                Err(e) if matches!(e, EPERM | EACCES | EROFS | ENOENT | EOPNOTSUPP) => {
                    sock.bind_vmm_abstract(&reg, name)
                }
                Err(e) => Err(e),
            }
        } else {
            let host_res = if is_jailed {
                let prefix = format!("hc_{root_hash:08x}_");
                if prefix.len() + name.len() <= 107 {
                    let mut scoped = Vec::with_capacity(prefix.len() + name.len());
                    scoped.extend_from_slice(prefix.as_bytes());
                    scoped.extend_from_slice(name);
                    sock.bind_abstract_as(&scoped, name)
                } else {
                    Err(EINVAL)
                }
            } else {
                sock.bind_abstract(name)
            };
            match host_res {
                Ok(()) => Ok(()),
                Err(e) if matches!(e, EPERM | EACCES | EOPNOTSUPP | EINVAL) => {
                    sock.bind_vmm_abstract(&reg, name)
                }
                Err(e) => Err(e),
            }
        };
        if bind_res.is_ok() {
            ll_reg.register_abstract_unix(fnv1a_bytes(name), owner_pid, &ll_layers);
        }
        bind_res
    }

    /// Connect an `AF_UNIX` socket to a Linux abstract namespace name.
    pub fn unix_socket_connect_abstract(&self, fd: i32, name: &[u8]) -> Result<(), i32> {
        let (
            sock,
            seccomp_vmm,
            reg,
            is_jailed,
            root_hash,
            mapped_path,
            ll_reg,
            caller_layers,
            has_abstract_scope,
        ) = {
            let g = self.inner.lock().unwrap();
            let slot = g.fds.get(&fd).ok_or(EBADF)?;
            let FdEntry::UnixSocket(ref u) = slot.entry else {
                return Err(EBADF);
            };
            let is_jailed = g.root_dir != Path::new("/");
            let root_hash = fnv1a_path_hash(&g.root_dir) as u32;
            let mapped = if cfg!(not(target_os = "linux")) && !g.seccomp_vmm {
                Some(resolve_abstract_unix_sock_path(&g, u.is_dgram(), name, false))
            } else {
                None
            };
            let has_scope = g
                .landlock_domains
                .iter()
                .any(|d| (d.scoped & LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET) != 0);
            let layers = if has_scope {
                g.landlock_scope_layers()
            } else {
                Vec::new()
            };
            (
                u.try_clone(),
                g.seccomp_vmm,
                Arc::clone(&g.abstract_unix_registry),
                is_jailed,
                root_hash,
                mapped,
                Arc::clone(&g.landlock_scope_registry),
                layers,
                has_scope,
            )
        };
        if has_abstract_scope {
            if let Some(target_layers) = ll_reg.lookup_abstract_unix(fnv1a_bytes(name)) {
                if landlock_domain_is_scoped(
                    &caller_layers,
                    &target_layers,
                    LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET,
                ) {
                    return Err(EPERM);
                }
            }
        }
        match sock.connect_vmm_abstract(&reg, name)? {
            Some(None) => return Ok(()),
            Some(Some(replacement)) => {
                let mut g = self.inner.lock().unwrap();
                if let Some(slot) = g.fds.get_mut(&fd) {
                    slot.entry = FdEntry::UnixSocket(replacement);
                }
                return Ok(());
            }
            None => {}
        }
        if seccomp_vmm {
            return Err(hypercage_abi::errno::ECONNREFUSED);
        }
        if let Some(hp) = mapped_path {
            return sock.connect_host(&hp);
        }
        if is_jailed {
            let prefix = format!("hc_{root_hash:08x}_");
            if prefix.len() + name.len() <= 107 {
                let mut scoped = Vec::with_capacity(prefix.len() + name.len());
                scoped.extend_from_slice(prefix.as_bytes());
                scoped.extend_from_slice(name);
                return sock.connect_abstract(&scoped);
            }
            return Err(hypercage_abi::errno::ECONNREFUSED);
        }
        sock.connect_abstract(name)
    }

    pub fn unix_socket_listen(&self, fd: i32) -> Result<(), i32> {
        let sock = {
            let g = self.inner.lock().unwrap();
            let slot = g.fds.get(&fd).ok_or(EBADF)?;
            let FdEntry::UnixSocket(ref u) = slot.entry else {
                return Err(EBADF);
            };
            u.try_clone()
        };
        sock.listen_host()
    }

    pub fn unix_socket_accept<F>(
        &self,
        fd: i32,
        child_nonblocking: bool,
        child_cloexec: bool,
        should_interrupt: F,
    ) -> Result<i32, i32>
    where
        F: Fn() -> bool,
    {
        let (sock, nonblocking) = {
            let g = self.inner.lock().unwrap();
            let slot = g.fds.get(&fd).ok_or(EBADF)?;
            let FdEntry::UnixSocket(ref u) = slot.entry else {
                return Err(EBADF);
            };
            (u.try_clone(), (slot.status_flags & O_NONBLOCK) != 0)
        };
        let accepted = sock.accept_host(nonblocking, should_interrupt)?;
        let mut g = self.inner.lock().unwrap();
        let flags = O_RDWR
            | if child_nonblocking { O_NONBLOCK } else { 0 }
            | if child_cloexec { O_CLOEXEC } else { 0 };
        g.alloc_fd(FdEntry::UnixSocket(accepted), flags)
    }

    pub fn unix_socket_bound_path(&self, fd: i32) -> Option<Vec<u8>> {
        let g = self.inner.lock().unwrap();
        match &g.fds.get(&fd)?.entry {
            FdEntry::UnixSocket(u) => u.bound_path(),
            _ => None,
        }
    }

    pub fn unix_socket_is_listening(&self, fd: i32) -> bool {
        let g = self.inner.lock().unwrap();
        match g.fds.get(&fd).map(|s| &s.entry) {
            Some(FdEntry::UnixSocket(u)) => u.is_listening(),
            _ => false,
        }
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
            let host_path = if g.capability_policy.classify_portal_path(&vpath).is_some() {
                match g.resolve_vpath(&vpath, false) {
                    Ok((_, hp, _)) if hp.exists() => hp,
                    _ => vpath,
                }
            } else {
                g.resolve_vpath(&vpath, false)?.1
            };
            (
                u.try_clone(),
                host_path,
                u.passcred(),
                g.host_lock_backend.clone(),
            )
        };
        // Reject non-existent socket path with `ENOENT` before calling `connect_host`, so
        // chroot-rewritten paths exceeding 108 bytes return `ENOENT` instead of `EINVAL`
        // (`io_uring02`).
        if !host_path.exists() {
            return Err(ENOENT);
        }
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
            (u.any_raw_fd(), g.host_lock_backend.clone())
        };
        if let (Some(raw_fd), Some(bk)) = (raw_opt, backend) {
            let _ = bk.unix_set_passcred(raw_fd, enabled);
        }
        Ok(())
    }

    pub fn unix_socket_set_bpf_prog(&self, sockfd: i32, prog_id: u32) -> Result<(), i32> {
        let g = self.inner.lock().unwrap();
        let slot = g.fds.get(&sockfd).ok_or(EBADF)?;
        let FdEntry::UnixSocket(ref u) = slot.entry else {
            return Err(EBADF);
        };
        u.set_rx_bpf_prog(prog_id);
        Ok(())
    }

    pub fn unix_socket_rx_bpf_prog(&self, sockfd: i32) -> Option<u32> {
        let g = self.inner.lock().unwrap();
        let slot = g.fds.get(&sockfd)?;
        let FdEntry::UnixSocket(ref u) = slot.entry else {
            return None;
        };
        u.rx_bpf_prog()
    }

    pub fn unix_socket_peer_bpf_prog(&self, sockfd: i32) -> Option<u32> {
        let g = self.inner.lock().unwrap();
        let slot = g.fds.get(&sockfd)?;
        if let FdEntry::UnixSocket(ref u) = slot.entry {
            u.peer_rx_bpf_prog()
        } else {
            None
        }
    }

    pub fn unix_socket_passcred(&self, sockfd: i32) -> bool {
        let g = self.inner.lock().unwrap();
        match g.fds.get(&sockfd).map(|s| &s.entry) {
            Some(FdEntry::UnixSocket(u)) => u.passcred(),
            _ => false,
        }
    }

    pub fn unix_socket_push_cred(&self, sockfd: i32, cred: (i32, u32, u32)) {
        let g = self.inner.lock().unwrap();
        if let Some(FdEntry::UnixSocket(u)) = g.fds.get(&sockfd).map(|s| &s.entry) {
            u.push_cred(cred);
        }
    }

    pub fn unix_socket_pop_cred(&self, sockfd: i32, peek: bool) -> Option<(i32, u32, u32)> {
        let g = self.inner.lock().unwrap();
        match g.fds.get(&sockfd).map(|s| &s.entry) {
            Some(FdEntry::UnixSocket(u)) => u.pop_cred(peek),
            _ => None,
        }
    }

    pub fn unix_socket_get_peercred(&self, sockfd: i32) -> Option<(i32, u32, u32)> {
        let (raw_fd, backend) = {
            let g = self.inner.lock().unwrap();
            let slot = g.fds.get(&sockfd)?;
            let FdEntry::UnixSocket(ref u) = slot.entry else {
                return None;
            };
            (u.any_raw_fd()?, g.host_lock_backend.clone()?)
        };
        backend.unix_get_peercred(raw_fd)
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
        let (raw_sock, backend, raw_fds, _keepalive_files, nonblocking) = {
            let g = self.inner.lock().unwrap();
            let slot = g.fds.get(&sockfd)?;
            let FdEntry::UnixSocket(ref u) = slot.entry else {
                return None;
            };
            let Some(ref bk) = g.host_lock_backend else {
                if u.is_host_client() {
                    return Some(Err(ENOSYS));
                }
                return None;
            };
            let raw_sock = match u.scm_raw_fd() {
                Some(fd) => fd,
                None if u.is_host_client() => return Some(Err(hypercage_abi::errno::ENOTCONN)),
                None => return None,
            };
            let mut raw_fds = Vec::with_capacity(guest_fds.len());
            let mut keepalive_files: Vec<std::fs::File> = Vec::new();
            for &gfd in guest_fds {
                match g.fds.get(&gfd).map(|s| &s.entry) {
                    Some(FdEntry::RegularFile { file, .. }) => raw_fds.push(file.as_raw_fd()),
                    Some(FdEntry::MemFd {
                        file: Some(file), ..
                    }) => raw_fds.push(file.as_raw_fd()),
                    Some(FdEntry::MemFd {
                        name,
                        file: None,
                        data,
                        offset,
                        ..
                    }) => {
                        let Some(mut tmp) = bk.create_memfd(name) else {
                            return Some(Err(EBADF));
                        };
                        let bytes = data.lock().unwrap().clone();
                        if tmp.write_all(&bytes).is_err()
                            || tmp.seek(SeekFrom::Start(*offset)).is_err()
                        {
                            return Some(Err(EBADF));
                        }
                        raw_fds.push(tmp.as_raw_fd());
                        keepalive_files.push(tmp);
                    }
                    Some(FdEntry::TmpfsFile { data, offset, .. }) => {
                        let Some(mut tmp) = bk.create_memfd("tmpfs_scm") else {
                            return Some(Err(EBADF));
                        };
                        let bytes = data.lock().unwrap().clone();
                        if tmp.write_all(&bytes).is_err()
                            || tmp.seek(SeekFrom::Start(*offset)).is_err()
                        {
                            return Some(Err(EBADF));
                        }
                        raw_fds.push(tmp.as_raw_fd());
                        keepalive_files.push(tmp);
                    }
                    Some(FdEntry::PipeRead(r)) => {
                        r.mark_cross_process();
                        if let Some(rfd) = r.raw_fd() {
                            raw_fds.push(rfd);
                        } else {
                            return Some(Err(EBADF));
                        }
                    }
                    Some(FdEntry::PipeWrite(w)) => {
                        w.mark_cross_process();
                        if let Some(rfd) = w.raw_fd() {
                            raw_fds.push(rfd);
                        } else {
                            return Some(Err(EBADF));
                        }
                    }
                    Some(FdEntry::UnixSocket(other)) => {
                        if let Some(rfd) = other.any_raw_fd() {
                            raw_fds.push(rfd);
                        } else {
                            return Some(Err(EBADF));
                        }
                    }
                    Some(FdEntry::VirtualDevPty { end, .. }) => {
                        if let Some(rfd) = end.any_raw_fd() {
                            raw_fds.push(rfd);
                        } else {
                            return Some(Err(EBADF));
                        }
                    }
                    Some(FdEntry::VirtualDevNull) => {
                        let Ok(devnull) = std::fs::OpenOptions::new()
                            .read(true)
                            .write(true)
                            .open("/dev/null")
                        else {
                            return Some(Err(EBADF));
                        };
                        raw_fds.push(devnull.as_raw_fd());
                        keepalive_files.push(devnull);
                    }
                    _ => return Some(Err(EBADF)),
                }
            }
            let nb = (slot.status_flags & O_NONBLOCK) != 0
                || (flags & hypercage_abi::syscall::MSG_DONTWAIT) != 0;
            (raw_sock, Arc::clone(bk), raw_fds, keepalive_files, nb)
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
        let (sock_ref, raw_sock, backend, nonblocking) = {
            let g = self.inner.lock().unwrap();
            let slot = g.fds.get(&sockfd)?;
            let FdEntry::UnixSocket(ref u) = slot.entry else {
                return None;
            };
            let Some(ref bk) = g.host_lock_backend else {
                if u.is_host_client() {
                    return Some(Err(ENOSYS));
                }
                return None;
            };
            let raw_sock = match u.scm_raw_fd() {
                Some(fd) => fd,
                None if u.is_host_client() => return Some(Err(hypercage_abi::errno::ENOTCONN)),
                None => return None,
            };
            let nb = (slot.status_flags & O_NONBLOCK) != 0
                || (flags & hypercage_abi::syscall::MSG_DONTWAIT) != 0;
            (u.try_clone(), raw_sock, Arc::clone(bk), nb)
        };
        let eff_flags = if nonblocking {
            flags | hypercage_abi::syscall::MSG_DONTWAIT
        } else {
            flags
        };
        let (n, truncated, files, cred) = loop {
            match backend.unix_recvmsg_ancillary(raw_sock, buf, eff_flags) {
                Ok(quad) => {
                    if (flags & hypercage_abi::syscall::MSG_PEEK) == 0 {
                        sock_ref.bump_host_seq();
                    }
                    break quad;
                }
                Err(e) if e == EAGAIN && !nonblocking => {
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(e) => return Some(Err(e)),
            }
        };
        let mut installed = Vec::with_capacity(files.len());
        if !files.is_empty() {
            let mut g = self.inner.lock().unwrap();
            let bus = Arc::clone(&g.event_bus);
            for (idx, file) in files.into_iter().enumerate() {
                let (so_type, fl) = backend.inspect_fd_kind(file.as_raw_fd());
                // HyperCage sets `set_nonblocking(true)` internally on every host Unix
                // socket and pipe backing FD so VMM reads remain interruptible; never leak
                // that host-internal O_NONBLOCK into guest `status_flags` for received
                // sockets/pipes, or blocking guest `read()` fails spuriously with EAGAIN!
                let is_nb = so_type.is_none() && (fl & O_NONBLOCK) != 0;
                let acc = fl & O_ACCMODE;
                let writable = acc != O_RDONLY;
                let status = (if writable || so_type.is_some() {
                    O_RDWR
                } else {
                    O_RDONLY
                }) | if is_nb { O_NONBLOCK } else { 0 };
                let entry = if let Some(st) = so_type {
                    use std::os::fd::OwnedFd;
                    use std::os::unix::net::{UnixDatagram, UnixStream};
                    if st == hypercage_abi::syscall::SOCK_DGRAM {
                        FdEntry::UnixSocket(UnixSocketEnd::from_host_dgram(
                            UnixDatagram::from(OwnedFd::from(file)),
                            Arc::clone(&bus),
                        ))
                    } else {
                        let is_seq = st == hypercage_abi::syscall::SOCK_SEQPACKET;
                        FdEntry::UnixSocket(UnixSocketEnd::from_host_stream_typed(
                            UnixStream::from(OwnedFd::from(file)),
                            is_seq,
                            Arc::clone(&bus),
                        ))
                    }
                } else {
                    let vpath = PathBuf::from(format!("/anon_scm_rights_{idx}"));
                    FdEntry::RegularFile {
                        file: Arc::new(file),
                        virtual_path: vpath.clone(),
                        host_path: vpath,
                        writable,
                        inode_key: Arc::new(OnceLock::new()),
                        ofd_id: InProcessPosixLockTable::next_ofd_id(),
                    }
                };
                let slot = FdSlot::new(entry, cloexec, status);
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

    pub fn effective_nofile_limit(&self) -> i32 {
        self.inner.lock().unwrap().effective_fd_limit()
    }

    pub fn max_host_fds(&self) -> i32 {
        self.inner.lock().unwrap().max_host_fds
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
        // coordinate in-process multi-VM isolation via `InProcessPosixLockTable`
        // AND delegate to the host kernel inode lock table AFTER releasing
        // `JailedFsCore` so blocking `F_SETLKW` never stalls peer threads.
        let host_call = {
            let mut core = self.inner.lock().unwrap();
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
                    FdEntry::RegularFile {
                        file,
                        writable,
                        inode_key,
                        ofd_id,
                        ..
                    } => {
                        let is_set = matches!(
                            cmd,
                            F_SETLK | F_SETLKW | F_OFD_SETLK | F_OFD_SETLKW
                        );
                        if is_set && req.l_type == F_WRLCK && !*writable {
                            return Err(EBADF);
                        }
                        let file = Arc::clone(file);
                        let backend = Arc::clone(backend);
                        let inode_key = Arc::clone(inode_key);
                        let owner_id = core.vm_lock_owner_id;
                        let ofd_id = *ofd_id;
                        if is_set {
                            core.has_posix_locks = true;
                        }
                        Some((file, backend, inode_key, owner_id, ofd_id))
                    }
                    _ => None,
                }
            } else {
                None
            }
        };
        if let Some((file, backend, inode_key, owner_id, ofd_id)) = host_call {
            let is_ofd = matches!(cmd, F_OFD_GETLK | F_OFD_SETLK | F_OFD_SETLKW);
            let is_posix = matches!(cmd, F_GETLK | F_SETLK | F_SETLKW);
            if is_posix || is_ofd {
                let lock_owner = if is_ofd { ofd_id } else { owner_id };
                let lock_pid = if is_ofd { -1 } else { caller_pid };
                let is_get = matches!(cmd, F_GETLK | F_OFD_GETLK);
                let cached_key = inode_key.get().copied().or_else(|| {
                    let meta = file.metadata().ok()?;
                    let k = (meta.dev(), meta.ino());
                    let _ = inode_key.set(k);
                    Some(k)
                });
                if let Some(key) = cached_key {
                    let (start, end) = resolve_flock_range(&file, &req)?;
                    let tbl = InProcessPosixLockTable::global();
                    if is_get {
                        if let Some(conflict) =
                            tbl.check_conflict(key, lock_owner, req.l_type, start, end)
                        {
                            return Ok(Some(conflict));
                        }
                        return backend.fcntl_lock(&file, cmd, req);
                    }
                    let wait = matches!(cmd, F_SETLKW | F_OFD_SETLKW);
                    let has_other =
                        tbl.set_lock(key, lock_owner, lock_pid, req.l_type, start, end, wait)?;
                    if req.l_type == F_UNLCK {
                        if !has_other {
                            let _ = backend.fcntl_lock(&file, cmd, req);
                        }
                        self.event_bus().notify();
                        return Ok(None);
                    }
                    match backend.fcntl_lock(&file, cmd, req) {
                        Ok(res) => return Ok(res),
                        Err(e) => {
                            let _ = tbl.set_lock(
                                key,
                                lock_owner,
                                lock_pid,
                                F_UNLCK,
                                start,
                                end,
                                false,
                            );
                            return Err(e);
                        }
                    }
                }
            }
            return backend.fcntl_lock(&file, cmd, req);
        }
        self.inner
            .lock()
            .unwrap()
            .fcntl_lock(fd, cmd, req, caller_pid)
    }

    pub fn flock(&mut self, fd: i32, operation: u32) -> Result<(), i32> {
        let op = operation & !LOCK_NB;
        let host_call = {
            let core = self.inner.lock().unwrap();
            let slot = core.fds.get(&fd).ok_or(EBADF)?;
            if matches!(slot.entry, FdEntry::PathOnly { .. }) {
                return Err(EBADF);
            }
            if !matches!(op, LOCK_SH | LOCK_EX | LOCK_UN) {
                return Err(EINVAL);
            }
            if let Some(ref backend) = core.host_lock_backend {
                match &slot.entry {
                    FdEntry::RegularFile { file, .. } => {
                        Some((Arc::clone(file), Arc::clone(backend)))
                    }
                    _ => None,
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

    /// Allocate a guest FD backing a virtual container BPF map/program handle.
    pub fn alloc_bpf_fd(&mut self, id: u32) -> Result<i32, i32> {
        let mut core = self.inner.lock().unwrap();
        core.alloc_fd(FdEntry::BpfObj { id }, O_RDWR | O_CLOEXEC)
    }

    /// Look up the container BPF object ID referenced by guest FD `fd`.
    pub fn bpf_obj_id(&self, fd: i32) -> Option<u32> {
        let core = self.inner.lock().unwrap();
        match core.fds.get(&fd).map(|s| &s.entry) {
            Some(FdEntry::BpfObj { id }) => Some(*id),
            _ => None,
        }
    }

    pub fn alloc_posix_mq_fd(
        &mut self,
        queue: Arc<crate::sysvipc::PosixMqQueue>,
        flags: i32,
    ) -> Result<i32, i32> {
        let mut core = self.inner.lock().unwrap();
        core.alloc_fd(FdEntry::PosixMq { queue, flags }, flags | O_CLOEXEC)
    }

    pub fn posix_mq_get(&self, fd: i32) -> Result<(Arc<crate::sysvipc::PosixMqQueue>, i32), i32> {
        let core = self.inner.lock().unwrap();
        match core.fds.get(&fd).map(|s| &s.entry) {
            Some(FdEntry::PosixMq { queue, flags }) => Ok((Arc::clone(queue), *flags)),
            Some(_) => Err(EBADF),
            None => Err(EBADF),
        }
    }

    pub fn posix_mq_set_flags(&mut self, fd: i32, new_flags: i32) -> Result<i32, i32> {
        let mut core = self.inner.lock().unwrap();
        match core.fds.get_mut(&fd).map(|s| &mut s.entry) {
            Some(FdEntry::PosixMq { flags, .. }) => {
                let old = *flags;
                *flags = (*flags & !O_NONBLOCK) | (new_flags & O_NONBLOCK);
                Ok(old)
            }
            _ => Err(EBADF),
        }
    }

    /// Record a canonical host executable path as active (so `open(O_WRONLY)` returns `ETXTBSY`).
    pub fn register_exec_path(&mut self, host_path: &Path) {
        let canon = std::fs::canonicalize(host_path).unwrap_or_else(|_| host_path.to_path_buf());
        self.inner.lock().unwrap().active_exec_paths.insert(canon);
    }

    /// Replace active executable paths (used on `execve`).
    pub fn set_exec_path(&mut self, host_path: &Path) {
        let canon = std::fs::canonicalize(host_path).unwrap_or_else(|_| host_path.to_path_buf());
        let mut core = self.inner.lock().unwrap();
        core.active_exec_paths.clear();
        core.active_exec_paths.insert(canon);
    }

    /// Check whether any open guest FD currently holds `host_path` open for writing (`ETXTBSY`).
    pub fn has_open_writable_host_path(&self, host_path: &Path) -> bool {
        let canon = std::fs::canonicalize(host_path).unwrap_or_else(|_| host_path.to_path_buf());
        let core = self.inner.lock().unwrap();
        core.fds.values().any(|slot| match &slot.entry {
            FdEntry::RegularFile {
                host_path: hp,
                writable: true,
                ..
            } => {
                let hc = std::fs::canonicalize(hp).unwrap_or_else(|_| hp.clone());
                hc == canon
            }
            _ => false,
        })
    }

    /// If `fd` is an open writable regular file, return its host path (for cross-process `ETXTBSY`).
    pub fn writable_regular_file_host_path(&self, fd: i32) -> Option<PathBuf> {
        let core = self.inner.lock().unwrap();
        match &core.fds.get(&fd)?.entry {
            FdEntry::RegularFile {
                host_path,
                writable: true,
                ..
            } => Some(host_path.clone()),
            _ => None,
        }
    }

    /// Return current `/proc/sys/kernel/msgmni` limit (default 32000).
    pub fn msgmni_limit(&self) -> usize {
        let v = self.inner.lock().unwrap().virt.msgmni;
        if v == 0 {
            crate::sysvipc::MSGMNI as usize
        } else {
            v as usize
        }
    }

    /// Classify `fd` for `vmsplice`: `Ok(true)` = PipeWrite, `Ok(false)` = PipeRead,
    /// `Err(EBADF)` = invalid or non-pipe FD (Linux `do_vmsplice` returns `EBADF` for non-pipes).
    pub fn vmsplice_pipe_direction(&self, fd: i32) -> Result<bool, i32> {
        let core = self.inner.lock().unwrap();
        let slot = core.fds.get(&fd).ok_or(EBADF)?;
        match &slot.entry {
            FdEntry::PipeWrite(_) => Ok(true),
            FdEntry::PipeRead(_) => Ok(false),
            _ => Err(EBADF),
        }
    }

    pub fn pipe_vmsplice_write(&self, fd: i32, data: &[u8], nonblocking: bool) -> Result<usize, i32> {
        let (writer, fd_nb, backend) = {
            let core = self.inner.lock().unwrap();
            let slot = core.fds.get(&fd).ok_or(EBADF)?;
            let nb = (slot.status_flags & O_NONBLOCK) != 0;
            match &slot.entry {
                FdEntry::PipeWrite(w) => (w.try_clone(), nb, core.host_lock_backend.clone()),
                _ => return Err(EBADF),
            }
        };
        writer.write_with_backend(data, nonblocking || fd_nb, backend.as_ref())
    }

    /// True if `fd` is a blocking (non-`O_NONBLOCK`) IPC/pipe/socket FD whose `read`/`write`
    /// may sleep waiting for a peer (used to update `/proc/<pid>/stat` `'S'` state).
    pub fn is_blocking_ipc_fd(&self, fd: i32) -> bool {
        let core = self.inner.lock().unwrap();
        let Some(slot) = core.fds.get(&fd) else {
            return false;
        };
        if (slot.status_flags & O_NONBLOCK) != 0 {
            return false;
        }
        matches!(
            &slot.entry,
            FdEntry::PipeRead(_)
                | FdEntry::PipeWrite(_)
                | FdEntry::EventFd(_)
                | FdEntry::TimerFd(_)
                | FdEntry::SignalFd(_)
                | FdEntry::UnixSocket(_)
                | FdEntry::Inotify(_)
                | FdEntry::UserfaultFd(_)
                | FdEntry::VirtSocket {
                    nonblocking: false,
                    ..
                }
        )
    }

    /// Claim exclusive `EPOLLEXCLUSIVE` wakeup for `(fd, seq)` so only one waiter wakes per edge.
    pub fn claim_epoll_exclusive(&self, fd: i32, seq: u64) -> bool {
        let mut core = self.inner.lock().unwrap();
        if core.epoll_exclusive_claimed.get(&fd).copied() == Some(seq) {
            return false;
        }
        core.epoll_exclusive_claimed.insert(fd, seq);
        true
    }

    /// Return the shared pipe inode number if `fd` refers to either end of a pipe.
    pub fn pipe_ino(&self, fd: i32) -> Option<u64> {
        let core = self.inner.lock().unwrap();
        match core.fds.get(&fd).map(|s| &s.entry) {
            Some(FdEntry::PipeRead(r)) => Some(r.ino()),
            Some(FdEntry::PipeWrite(w)) => Some(w.ino()),
            _ => None,
        }
    }

    /// Collect `(owner_pid, owner_type, signum)` targets for any peer FD registered with
    /// `O_ASYNC` (`F_SETOWN` / `F_SETSIG`) when data is written to `written_fd`.
    pub fn collect_async_io_signals_for_write(&self, written_fd: i32) -> Vec<(i32, i32, u32)> {
        let core = self.inner.lock().unwrap();
        let written_slot = core.fds.get(&written_fd);
        let pipe_ino = match written_slot.map(|s| &s.entry) {
            Some(FdEntry::PipeWrite(w)) => Some(w.ino()),
            _ => None,
        };
        let is_sock = matches!(
            written_slot.map(|s| &s.entry),
            Some(FdEntry::UnixSocket(_) | FdEntry::VirtSocket { .. })
        );
        let mut out = Vec::new();
        if let Some(target) = written_slot.and_then(|s| s.async_peer_owner) {
            out.push(target);
        }
        for (&fd, slot) in &core.fds {
            if (slot.status_flags & hypercage_abi::syscall::O_ASYNC) == 0 || slot.owner_pid == 0 {
                continue;
            }
            let matched = match &slot.entry {
                FdEntry::PipeRead(r) => pipe_ino == Some(r.ino()),
                FdEntry::UnixSocket(_) | FdEntry::VirtSocket { .. } => is_sock && fd != written_fd,
                _ => fd == written_fd,
            };
            if matched {
                let sig = if slot.sig > 0 {
                    slot.sig as u32
                } else {
                    hypercage_abi::syscall::SIGIO
                };
                let target = (slot.owner_pid, slot.owner_type, sig);
                if !out.contains(&target) {
                    out.push(target);
                }
            }
        }
        out
    }

    pub fn pipe_vmsplice_read(&self, fd: i32, buf: &mut [u8], nonblocking: bool) -> Result<usize, i32> {
        let (reader, fd_nb) = {
            let core = self.inner.lock().unwrap();
            let slot = core.fds.get(&fd).ok_or(EBADF)?;
            let nb = (slot.status_flags & O_NONBLOCK) != 0;
            match &slot.entry {
                FdEntry::PipeRead(r) => (r.try_clone(), nb),
                _ => return Err(EBADF),
            }
        };
        reader.read(buf, nonblocking || fd_nb)
    }

    /// Pure-safe `name_to_handle_at` resolution returning `(handle_id, mount_id)`.
    pub fn name_to_handle_at(
        &mut self,
        dirfd: i32,
        raw_path: &str,
        flags: i32,
        proc_snap: &ProcSnapshot,
    ) -> Result<(u64, i32), i32> {
        const AT_EMPTY_PATH: i32 = 0x1000;
        const AT_SYMLINK_FOLLOW: i32 = 0x400;
        const AT_HANDLE_FID: i32 = 0x200;
        const AT_HANDLE_CONNECTABLE: i32 = 0x002;
        const AT_HANDLE_MNT_ID_UNIQUE: i32 = 0x001;
        let allowed = AT_EMPTY_PATH
            | AT_SYMLINK_FOLLOW
            | AT_HANDLE_FID
            | AT_HANDLE_CONNECTABLE
            | AT_HANDLE_MNT_ID_UNIQUE;
        if (flags & !allowed) != 0 {
            return Err(EINVAL);
        }
        // Linux rejects combining AT_HANDLE_CONNECTABLE with AT_HANDLE_FID or AT_EMPTY_PATH.
        if (flags & AT_HANDLE_CONNECTABLE) != 0
            && (flags & (AT_HANDLE_FID | AT_EMPTY_PATH)) != 0
        {
            return Err(EINVAL);
        }
        let mut core = self.inner.lock().unwrap();
        let vpath = if raw_path.is_empty() {
            if (flags & AT_EMPTY_PATH) == 0 {
                return Err(ENOENT);
            }
            if dirfd == AT_FDCWD {
                core.cwd.clone()
            } else {
                match core.fds.get(&dirfd).map(|s| &s.entry) {
                    Some(FdEntry::RegularFile { virtual_path, .. })
                    | Some(FdEntry::Directory { virtual_path, .. })
                    | Some(FdEntry::PathOnly { virtual_path, .. })
                    | Some(FdEntry::TmpfsFile { virtual_path, .. })
                    | Some(FdEntry::TmpfsDirectory { virtual_path, .. })
                    | Some(FdEntry::FuseFile { virtual_path, .. })
                    | Some(FdEntry::FuseDirectory { virtual_path, .. }) => virtual_path.clone(),
                    Some(FdEntry::VirtualReadOnly { .. })
                    | Some(FdEntry::VirtualProcWritable { .. })
                    | Some(FdEntry::VirtualDirectory { .. }) => {
                        return Err(EOPNOTSUPP);
                    }
                    Some(_) => return Err(EOPNOTSUPP),
                    None => return Err(EBADF),
                }
            }
        } else {
            let nofollow = (flags & AT_SYMLINK_FOLLOW) == 0;
            let base = if raw_path.starts_with('/') {
                PathBuf::from("/")
            } else if dirfd == AT_FDCWD {
                core.cwd.clone()
            } else {
                match core.fds.get(&dirfd).map(|s| &s.entry) {
                    Some(FdEntry::Directory { virtual_path, .. })
                    | Some(FdEntry::PathOnly { virtual_path, .. })
                    | Some(FdEntry::TmpfsDirectory { virtual_path, .. })
                    | Some(FdEntry::FuseDirectory { virtual_path, .. }) => virtual_path.clone(),
                    Some(_) => return Err(ENOTDIR),
                    None => return Err(EBADF),
                }
            };
            let vp = core.resolve_virtual_walk(
                &base,
                raw_path,
                nofollow,
                Path::new("/"),
                None,
                false,
                false,
                Some(proc_snap),
            )?;
            if vp.starts_with("/proc") || vp.starts_with("/sys") {
                if (flags & AT_HANDLE_FID) != 0 {
                    // AT_HANDLE_FID allows non-exportable filesystems on Linux 6.5+
                } else {
                    return Err(EOPNOTSUPP);
                }
            }
            vp
        };
        let mut is_symlink = false;
        if core.resolve_tmpfs_mount(&vpath).is_none()
            && !vpath.starts_with("/proc")
            && !vpath.starts_with("/sys")
        {
            let (_vp, hp, _) = core.resolve_vpath(&vpath, (flags & AT_SYMLINK_FOLLOW) == 0)?;
            let meta = if (flags & AT_SYMLINK_FOLLOW) == 0 {
                std::fs::symlink_metadata(&hp)
            } else {
                std::fs::metadata(&hp)
            }
            .map_err(|e| errno::from_io_error(&e))?;
            is_symlink = meta.file_type().is_symlink();
            // AT_HANDLE_CONNECTABLE cannot be used on symlinks or non-connectable nodes
            if (flags & AT_HANDLE_CONNECTABLE) != 0 && is_symlink {
                return Err(EINVAL);
            }
        }
        let mount_id = core.effective_mount_id(&vpath);
        let hid = core.next_file_handle_id;
        core.next_file_handle_id = core.next_file_handle_id.wrapping_add(1).max(1);
        core.file_handles.insert(
            hid,
            FileHandleRecord {
                vpath,
                mount_id,
                is_symlink,
            },
        );
        Ok((hid, mount_id as i32))
    }

    /// Pure-safe `open_by_handle_at` lookup returning the recorded handle metadata.
    pub fn lookup_file_handle(&self, handle_id: u64) -> Option<FileHandleRecord> {
        self.inner.lock().unwrap().file_handles.get(&handle_id).cloned()
    }

    /// Validate `mount_fd` for `open_by_handle_at(2)`: must be a real filesystem fd
    /// residing on the same mount as `expected_mount_id` (else `EBADF` or `ESTALE`).
    pub fn validate_open_by_handle_mount_fd(
        &self,
        mount_fd: i32,
        expected_mount_id: u32,
    ) -> Result<(), i32> {
        let g = self.inner.lock().unwrap();
        if mount_fd == AT_FDCWD {
            let cwd_mid = g.effective_mount_id(&g.cwd);
            if cwd_mid != expected_mount_id {
                return Err(ESTALE);
            }
            return Ok(());
        }
        let slot = g.fds.get(&mount_fd).ok_or(EBADF)?;
        let fd_vpath = match &slot.entry {
            FdEntry::RegularFile {
                virtual_path,
                host_path,
                ..
            }
            | FdEntry::Directory {
                virtual_path,
                host_path,
                ..
            }
            | FdEntry::PathOnly {
                virtual_path,
                host_path,
                ..
            } => {
                if !host_path.exists() {
                    return Err(ESTALE);
                }
                virtual_path.clone()
            }
            FdEntry::TmpfsFile { virtual_path, .. }
            | FdEntry::TmpfsDirectory { virtual_path, .. }
            | FdEntry::FuseFile { virtual_path, .. }
            | FdEntry::FuseDirectory { virtual_path, .. } => virtual_path.clone(),
            // Non-filesystem / stdio / pipe / socket / proc fds are stale/wrong mount!
            _ => return Err(ESTALE),
        };
        if g.effective_mount_id(&fd_vpath) != expected_mount_id {
            return Err(ESTALE);
        }
        Ok(())
    }

    pub fn alloc_netlink_fd(&mut self, protocol: i32, status_flags: i32) -> Result<i32, i32> {
        let mut core = self.inner.lock().unwrap();
        core.alloc_fd(
            FdEntry::NetlinkSocket {
                protocol,
                pid: 0,
                groups: 0,
                pending: Arc::new(Mutex::new(std::collections::VecDeque::new())),
                blocking_wait: Arc::new(AtomicBool::new(false)),
            },
            status_flags,
        )
    }

    pub fn netlink_enable_blocking(&self, fd: i32) -> Result<(), i32> {
        let core = self.inner.lock().unwrap();
        let slot = core.fds.get(&fd).ok_or(EBADF)?;
        match &slot.entry {
            FdEntry::NetlinkSocket { blocking_wait, .. } => {
                blocking_wait.store(true, Ordering::Release);
                Ok(())
            }
            _ => Err(EBADF),
        }
    }

    pub fn netlink_push_msg(&self, fd: i32, msg: Vec<u8>) {
        let (pending, bus) = {
            let core = self.inner.lock().unwrap();
            match core.fds.get(&fd).map(|s| &s.entry) {
                Some(FdEntry::NetlinkSocket { pending, .. }) => {
                    (Arc::clone(pending), Arc::clone(&core.event_bus))
                }
                _ => return,
            }
        };
        pending.lock().unwrap().push_back(msg);
        bus.notify();
    }

    pub fn is_netlink_socket(&self, fd: i32) -> bool {
        let core = self.inner.lock().unwrap();
        matches!(
            core.fds.get(&fd).map(|s| &s.entry),
            Some(FdEntry::NetlinkSocket { .. })
        )
    }

    pub fn netlink_bind(&mut self, fd: i32, nl_pid: u32, nl_groups: u32, default_pid: u32) -> Result<(), i32> {
        let mut core = self.inner.lock().unwrap();
        match core.fds.get_mut(&fd).map(|s| &mut s.entry) {
            Some(FdEntry::NetlinkSocket { pid, groups, .. }) => {
                *pid = if nl_pid == 0 { default_pid } else { nl_pid };
                *groups = nl_groups;
                Ok(())
            }
            _ => Err(ENOTSOCK),
        }
    }

    pub fn netlink_getsockname(&self, fd: i32) -> Result<(u32, u32), i32> {
        let core = self.inner.lock().unwrap();
        match core.fds.get(&fd).map(|s| &s.entry) {
            Some(FdEntry::NetlinkSocket { pid, groups, .. }) => Ok((*pid, *groups)),
            _ => Err(ENOTSOCK),
        }
    }

    pub fn netlink_send(&self, fd: i32, data: &[u8]) -> Result<usize, i32> {
        let (protocol, nl_pid, pending, bus) = {
            let core = self.inner.lock().unwrap();
            match core.fds.get(&fd).map(|s| &s.entry) {
                Some(FdEntry::NetlinkSocket {
                    protocol,
                    pid,
                    pending,
                    ..
                }) => (*protocol, *pid, Arc::clone(pending), Arc::clone(&core.event_bus)),
                _ => return Err(ENOTSOCK),
            }
        };
        if protocol == hypercage_abi::syscall::NETLINK_ROUTE && data.len() >= 16 {
            let nlmsg_type = u16::from_le_bytes(data[4..6].try_into().unwrap());
            let nlmsg_flags = u16::from_le_bytes(data[6..8].try_into().unwrap());
            let nlmsg_seq = u32::from_le_bytes(data[8..12].try_into().unwrap());
            let mut reply = Vec::new();
            const RTM_NEWLINK: u16 = 16;
            const RTM_GETLINK: u16 = 18;
            const RTM_NEWADDR: u16 = 20;
            const RTM_GETADDR: u16 = 22;
            const NLMSG_ERROR: u16 = 2;
            const NLMSG_DONE: u16 = 3;
            const NLM_F_MULTI: u16 = 2;
            const NLM_F_ACK: u16 = 4;
            if nlmsg_type == RTM_GETLINK {
                // Synthesize loopback `lo` interface (ifindex 1, UP|LOOPBACK|RUNNING).
                // nlmsghdr (16) + ifinfomsg (16) + IFLA_IFNAME attr (8: len=7, type=3, "lo\0\0")
                let mut msg = vec![0u8; 40];
                msg[0..4].copy_from_slice(&40u32.to_le_bytes());
                msg[4..6].copy_from_slice(&RTM_NEWLINK.to_le_bytes());
                msg[6..8].copy_from_slice(&NLM_F_MULTI.to_le_bytes());
                msg[8..12].copy_from_slice(&nlmsg_seq.to_le_bytes());
                msg[12..16].copy_from_slice(&nl_pid.to_le_bytes());
                msg[18..20].copy_from_slice(&772u16.to_le_bytes()); // ARPHRD_LOOPBACK
                msg[20..24].copy_from_slice(&1i32.to_le_bytes()); // ifi_index = 1
                msg[24..28].copy_from_slice(&0x49u32.to_le_bytes()); // IFF_UP|IFF_LOOPBACK|IFF_RUNNING
                msg[32..34].copy_from_slice(&7u16.to_le_bytes()); // rta_len = 4 + 3
                msg[34..36].copy_from_slice(&3u16.to_le_bytes()); // IFLA_IFNAME
                msg[36..39].copy_from_slice(b"lo\0");
                reply.extend_from_slice(&msg);
            } else if nlmsg_type == RTM_GETADDR {
                // Synthesize 127.0.0.1/8 on ifindex 1.
                // nlmsghdr (16) + ifaddrmsg (8) + IFA_ADDRESS (8) + IFA_LOCAL (8) = 40
                let mut msg = vec![0u8; 40];
                msg[0..4].copy_from_slice(&40u32.to_le_bytes());
                msg[4..6].copy_from_slice(&RTM_NEWADDR.to_le_bytes());
                msg[6..8].copy_from_slice(&NLM_F_MULTI.to_le_bytes());
                msg[8..12].copy_from_slice(&nlmsg_seq.to_le_bytes());
                msg[12..16].copy_from_slice(&nl_pid.to_le_bytes());
                msg[16] = 2; // AF_INET
                msg[17] = 8; // prefixlen
                msg[18] = 0x80; // IFA_F_PERMANENT
                msg[19] = 254; // RT_SCOPE_HOST
                msg[20..24].copy_from_slice(&1u32.to_le_bytes()); // ifa_index = 1
                msg[24..26].copy_from_slice(&8u16.to_le_bytes());
                msg[26..28].copy_from_slice(&1u16.to_le_bytes()); // IFA_ADDRESS
                msg[28..32].copy_from_slice(&[127, 0, 0, 1]);
                msg[32..34].copy_from_slice(&8u16.to_le_bytes());
                msg[34..36].copy_from_slice(&2u16.to_le_bytes()); // IFA_LOCAL
                msg[36..40].copy_from_slice(&[127, 0, 0, 1]);
                reply.extend_from_slice(&msg);
            }
            if nlmsg_type == RTM_GETLINK || nlmsg_type == RTM_GETADDR || (nlmsg_flags & 0x300) != 0 {
                // Append NLMSG_DONE (20 bytes)
                let mut done = vec![0u8; 20];
                done[0..4].copy_from_slice(&20u32.to_le_bytes());
                done[4..6].copy_from_slice(&NLMSG_DONE.to_le_bytes());
                done[6..8].copy_from_slice(&NLM_F_MULTI.to_le_bytes());
                done[8..12].copy_from_slice(&nlmsg_seq.to_le_bytes());
                done[12..16].copy_from_slice(&nl_pid.to_le_bytes());
                reply.extend_from_slice(&done);
            } else if (nlmsg_flags & NLM_F_ACK) != 0 {
                let mut ack = vec![0u8; 36];
                ack[0..4].copy_from_slice(&36u32.to_le_bytes());
                ack[4..6].copy_from_slice(&NLMSG_ERROR.to_le_bytes());
                ack[8..12].copy_from_slice(&nlmsg_seq.to_le_bytes());
                ack[12..16].copy_from_slice(&nl_pid.to_le_bytes());
                ack[20..36].copy_from_slice(&data[0..16]);
                reply.extend_from_slice(&ack);
            }
            if !reply.is_empty() {
                pending.lock().unwrap().push_back(reply);
                bus.notify();
            }
        }
        Ok(data.len())
    }

    pub fn netlink_recv(&self, fd: i32, flags: u32) -> Result<Vec<u8>, i32> {
        self.netlink_recv_blocking(fd, flags, || true)
    }

    pub fn netlink_recv_blocking(
        &self,
        fd: i32,
        flags: u32,
        mut should_stop: impl FnMut() -> bool,
    ) -> Result<Vec<u8>, i32> {
        let (pending, nonblock, blocking_wait, bus) = {
            let core = self.inner.lock().unwrap();
            let slot = core.fds.get(&fd).ok_or(EBADF)?;
            let nb = (slot.status_flags & O_NONBLOCK) != 0
                || (flags & hypercage_abi::syscall::MSG_DONTWAIT) != 0;
            match &slot.entry {
                FdEntry::NetlinkSocket {
                    pending,
                    blocking_wait,
                    ..
                } => (
                    Arc::clone(pending),
                    nb,
                    Arc::clone(blocking_wait),
                    Arc::clone(&core.event_bus),
                ),
                _ => return Err(ENOTSOCK),
            }
        };
        loop {
            let gen = bus.snapshot();
            {
                let mut q = pending.lock().unwrap();
                if (flags & hypercage_abi::syscall::MSG_PEEK) != 0 {
                    if let Some(front) = q.front() {
                        return Ok(front.clone());
                    }
                } else if let Some(msg) = q.pop_front() {
                    return Ok(msg);
                }
            }
            if nonblock || !blocking_wait.load(Ordering::Acquire) {
                return Err(EAGAIN);
            }
            if should_stop() {
                return Err(hypercage_abi::errno::EINTR);
            }
            bus.wait_until(gen, Some(Instant::now() + Duration::from_millis(20)));
        }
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

    pub fn unix_socket_is_seqpacket(&self, fd: i32) -> bool {
        self.inner.lock().unwrap().unix_socket_is_seqpacket(fd)
    }

    pub fn set_cloexec(&mut self, fd: i32, cloexec: bool) -> Result<(), i32> {
        self.inner.lock().unwrap().set_cloexec(fd, cloexec)
    }

    pub fn set_nonblocking(&mut self, fd: i32, nonblocking: bool) -> Result<(), i32> {
        self.inner.lock().unwrap().set_nonblocking(fd, nonblocking)
    }

    pub fn set_async_flag(&mut self, fd: i32, enabled: bool) -> Result<(), i32> {
        self.inner.lock().unwrap().set_async_flag(fd, enabled)
    }

    pub fn ioctl_char_dev(&mut self, fd: i32, req: u64, arg: u64) -> Option<Result<i64, i32>> {
        self.inner.lock().unwrap().ioctl_char_dev(fd, req, arg)
    }

    pub fn is_urandom_fd(&self, fd: i32) -> bool {
        matches!(
            self.inner.lock().unwrap().fds.get(&fd).map(|s| &s.entry),
            Some(FdEntry::VirtualDevUrandom)
        )
    }

    pub fn is_proc_maps_fd(&self, fd: i32) -> bool {
        matches!(
            self.inner.lock().unwrap().fds.get(&fd).map(|s| &s.entry),
            Some(FdEntry::VirtualReadOnly { virtual_path, .. })
                if virtual_path.starts_with("/proc")
                    && virtual_path.file_name().is_some_and(|n| n == "maps")
        )
    }

    pub fn is_proc_pagemap_fd(&self, fd: i32) -> bool {
        matches!(
            self.inner.lock().unwrap().fds.get(&fd).map(|s| &s.entry),
            Some(FdEntry::VirtualReadOnly { virtual_path, .. })
                if virtual_path.starts_with("/proc")
                    && virtual_path.file_name().is_some_and(|n| n == "pagemap")
        )
    }

    pub fn proc_pagemap_cursor(&self, fd: i32) -> Option<u64> {
        match self.inner.lock().unwrap().fds.get(&fd).map(|s| &s.entry) {
            Some(FdEntry::VirtualReadOnly { cursor, .. }) => Some(*cursor as u64),
            _ => None,
        }
    }

    pub fn set_proc_pagemap_cursor(&self, fd: i32, new_off: u64) -> Result<u64, i32> {
        let mut g = self.inner.lock().unwrap();
        let slot = g.fds.get_mut(&fd).ok_or(EBADF)?;
        match &mut slot.entry {
            FdEntry::VirtualReadOnly { cursor, .. } => {
                *cursor = usize::try_from(new_off).map_err(|_| EINVAL)?;
                Ok(new_off)
            }
            _ => Err(EBADF),
        }
    }

    /// If `fd` points to `/proc/<self|pid>/ns/<kind>`, return `(other_pid_opt, ns_kind)`.
    pub fn proc_ns_info(&self, fd: i32, self_pid: u32) -> Option<(Option<i32>, String)> {
        let g = self.inner.lock().unwrap();
        let FdEntry::VirtualReadOnly { virtual_path, .. } = &g.fds.get(&fd)?.entry else {
            return None;
        };
        let s = virtual_path.to_str()?;
        let rest = s.strip_prefix("/proc/")?;
        let (pid_part, ns_rest) = rest.split_once("/ns/")?;
        if ns_rest.is_empty() || ns_rest.contains('/') {
            return None;
        }
        let other_pid = if pid_part == "self" || pid_part == "thread-self" {
            None
        } else if let Ok(p) = pid_part.parse::<i32>() {
            if p == self_pid as i32 {
                None
            } else {
                Some(p)
            }
        } else {
            return None;
        };
        Some((other_pid, ns_rest.to_string()))
    }

    /// Return the snapshotted `(nodename, domainname)` encoded in an open
    /// `/proc/<self|pid>/ns/uts` fd for `setns(CLONE_NEWUTS)`.
    pub fn proc_ns_uts_snapshot(&self, fd: i32) -> Option<(String, String)> {
        let g = self.inner.lock().unwrap();
        let FdEntry::VirtualReadOnly {
            virtual_path,
            content,
            ..
        } = &g.fds.get(&fd)?.entry
        else {
            return None;
        };
        let s = virtual_path.to_str()?;
        if !s.ends_with("/ns/uts") {
            return None;
        }
        let text = std::str::from_utf8(content).ok()?.trim_end_matches('\n');
        let rest = text.strip_prefix("uts:[")?.split_once("]:")?.1;
        let (node, domain) = rest.split_once('\0')?;
        Some((node.to_string(), domain.to_string()))
    }

    /// Return the snapshotted `(mono_offset_ns, boottime_offset_ns)` encoded in an open
    /// `/proc/<self|pid>/ns/time` or `/proc/<self|pid>/ns/time_for_children` fd.
    pub fn proc_ns_time_offsets(&self, fd: i32) -> Option<(i64, i64)> {
        let g = self.inner.lock().unwrap();
        let FdEntry::VirtualReadOnly {
            virtual_path,
            content,
            ..
        } = &g.fds.get(&fd)?.entry
        else {
            return None;
        };
        let s = virtual_path.to_str()?;
        if !s.ends_with("/ns/time") && !s.ends_with("/ns/time_for_children") {
            return None;
        }
        let text = std::str::from_utf8(content).ok()?.trim();
        let parts: Vec<&str> = text.split(':').collect();
        if parts.len() >= 4 {
            let m = parts[2].parse::<i64>().ok()?;
            let b = parts[3].parse::<i64>().ok()?;
            return Some((m, b));
        }
        None
    }

    /// Return true when `fd` is a `PidFd` opened with `PIDFD_NONBLOCK` (`O_NONBLOCK`).
    pub fn is_pidfd_nonblock(&self, fd: i32) -> bool {
        let g = self.inner.lock().unwrap();
        match g.fds.get(&fd) {
            Some(slot) => {
                matches!(slot.entry, FdEntry::PidFd(_)) && (slot.status_flags & O_NONBLOCK) != 0
            }
            None => false,
        }
    }

    /// Return true when the target path (or `dirfd` with `AT_EMPTY_PATH`) refers to
    /// the root of a filesystem mount (`STATX_ATTR_MOUNT_ROOT`).
    pub fn is_mount_root(&self, dirfd: i32, raw_path: &str, flags: i32) -> bool {
        let g = self.inner.lock().unwrap();
        let vpath = if raw_path.is_empty() && (flags & AT_EMPTY_PATH) != 0 {
            match g.fds.get(&dirfd).map(|s| &s.entry) {
                Some(FdEntry::Directory { virtual_path, .. })
                | Some(FdEntry::TmpfsDirectory { virtual_path, .. })
                | Some(FdEntry::VirtualDirectory { virtual_path, .. })
                | Some(FdEntry::FuseDirectory { virtual_path, .. })
                | Some(FdEntry::RegularFile { virtual_path, .. })
                | Some(FdEntry::TmpfsFile { virtual_path, .. })
                | Some(FdEntry::PathOnly { virtual_path, .. }) => virtual_path.clone(),
                _ => return false,
            }
        } else {
            match g.normalize_at(dirfd, raw_path) {
                Ok(p) => p,
                Err(_) => return false,
            }
        };
        vpath == Path::new("/")
            || vpath == Path::new("/proc")
            || vpath == Path::new("/sys")
            || vpath == Path::new("/dev")
            || g.tmpfs_mounts.contains_key(&vpath)
            || g.virtual_mounts.contains_key(&vpath)
            || g.resolve_fuse_mount(&vpath)
                .is_some_and(|(_, rel)| rel == "/" || rel.is_empty())
            || g.overlay_mounts.contains_key(&vpath)
            || g.shared_tmpfs_paths.iter().any(|p| p == &vpath)
            || g.bind_mounts.iter().any(|b| b.guest_path == vpath)
    }

    pub fn is_loop_control_fd(&self, fd: i32) -> bool {
        matches!(
            self.inner.lock().unwrap().fds.get(&fd).map(|s| &s.entry),
            Some(FdEntry::VirtualDevLoopControl)
        )
    }

    pub fn is_dev_userfaultfd(&self, fd: i32) -> bool {
        matches!(
            self.inner.lock().unwrap().fds.get(&fd).map(|s| &s.entry),
            Some(FdEntry::VirtualDevUserfaultFd)
        )
    }

    /// Perform `fchown(fd, uid, gid)` updating `virt_owners` and clearing SUID/SGID
    /// bits on regular files (`fchown02`, `fchown05`).
    pub fn fchown_fd(
        &self,
        fd: i32,
        uid: u32,
        gid: u32,
        euid: u32,
        egid: u32,
        cap_effective: u64,
        in_uns: bool,
        proc_snap: &ProcSnapshot,
    ) -> Result<(), i32> {
        let mut g = self.inner.lock().unwrap();
        let vpath = match g.fds.get(&fd).map(|s| &s.entry) {
            Some(FdEntry::RegularFile { virtual_path, .. })
            | Some(FdEntry::Directory { virtual_path, .. })
            | Some(FdEntry::TmpfsFile { virtual_path, .. })
            | Some(FdEntry::TmpfsDirectory { virtual_path, .. }) => Some(virtual_path.clone()),
            Some(FdEntry::PathOnly { .. }) => return Err(EBADF),
            Some(_) => None,
            None => return Err(EBADF),
        };
        let has_cap_chown = euid == 0 || (cap_effective & 1) != 0 || in_uns;
        if let Some(vp) = vpath {
            let vp_str = vp.to_string_lossy().into_owned();
            g.chown_path(
                AT_FDCWD,
                &vp_str,
                uid,
                gid,
                false,
                euid,
                egid,
                cap_effective,
                in_uns,
                proc_snap,
            )
        } else if has_cap_chown {
            Ok(())
        } else {
            g.check_chown_allowed(uid, gid, euid, egid)
        }
    }

    pub fn pty_index(&self, fd: i32) -> Option<(u8, bool)> {
        match self.inner.lock().unwrap().fds.get(&fd).map(|s| &s.entry) {
            Some(FdEntry::VirtualDevPty { idx, is_master, .. }) => Some((*idx, *is_master)),
            _ => None,
        }
    }

    pub fn pty_state(&self, fd: i32) -> Option<(u8, bool, Arc<Mutex<VirtualPtyState>>)> {
        match self.inner.lock().unwrap().fds.get(&fd).map(|s| &s.entry) {
            Some(FdEntry::VirtualDevPty {
                idx,
                is_master,
                state,
                ..
            }) => Some((*idx, *is_master, Arc::clone(state))),
            _ => None,
        }
    }

    /// Implement Linux `TIOCGPTPEER` (`0x5441`): open the slave peer FD directly from
    /// a `/dev/ptmx` master FD, consuming `pending_slave` cleanly.
    pub fn open_pty_slave_peer(&self, master_fd: i32, open_flags: i32) -> Result<i32, i32> {
        let mut g = self.inner.lock().unwrap();
        let (idx, state) = match g.fds.get(&master_fd).map(|s| &s.entry) {
            Some(FdEntry::VirtualDevPty {
                idx,
                is_master: true,
                state,
                ..
            }) => (*idx, Arc::clone(state)),
            Some(_) => return Err(ENOTTY),
            None => return Err(EBADF),
        };
        let existing_open_slave = g.fds.values().find_map(|s| match &s.entry {
            FdEntry::VirtualDevPty {
                idx: p,
                is_master: false,
                end,
                ..
            } if *p == idx => Some(end.try_clone()),
            _ => None,
        });
        let slave_end = if let Some(end) = existing_open_slave {
            end
        } else if let Some(entry) = g.ptys.get(&idx) {
            if let Some(s) = entry.pending_slave.lock().unwrap().take() {
                s
            } else if let Ok((s0, _s1)) = std::os::unix::net::UnixStream::pair() {
                UnixSocketEnd::from_host_stream_typed(s0, false, Arc::clone(&g.event_bus))
            } else {
                create_unix_socketpair_typed(false, false, Arc::clone(&g.event_bus)).1
            }
        } else {
            create_unix_socketpair_typed(false, false, Arc::clone(&g.event_bus)).1
        };
        g.alloc_fd(
            FdEntry::VirtualDevPty {
                idx,
                is_master: false,
                state,
                end: slave_end,
            },
            open_flags,
        )
    }

    pub fn readahead_check(&self, fd: i32) -> Result<(), i32> {
        let g = self.inner.lock().unwrap();
        let slot = g.fds.get(&fd).ok_or(EBADF)?;
        if (slot.status_flags & O_ACCMODE) == O_WRONLY {
            return Err(EBADF);
        }
        match &slot.entry {
            FdEntry::RegularFile { .. }
            | FdEntry::TmpfsFile { .. }
            | FdEntry::MemFd { .. }
            | FdEntry::VirtualReadOnly { .. }
            | FdEntry::PidFd(_) => Ok(()),
            _ => Err(EINVAL),
        }
    }

    pub fn sync_file_range_check(&self, fd: i32) -> Result<(), i32> {
        let g = self.inner.lock().unwrap();
        let slot = g.fds.get(&fd).ok_or(EBADF)?;
        match &slot.entry {
            FdEntry::RegularFile { .. }
            | FdEntry::TmpfsFile { .. }
            | FdEntry::MemFd { .. }
            | FdEntry::FuseFile { .. } => Ok(()),
            _ => Err(ESPIPE),
        }
    }

    pub fn aio_check_fd(&self, fd: i32, is_write: bool) -> Result<bool, i32> {
        let g = self.inner.lock().unwrap();
        let slot = g.fds.get(&fd).ok_or(EBADF)?;
        let acc = slot.status_flags & O_ACCMODE;
        if is_write && acc == O_RDONLY {
            return Err(EBADF);
        }
        if !is_write && acc == O_WRONLY {
            return Err(EBADF);
        }
        let is_pipe_or_sock = matches!(
            slot.entry,
            FdEntry::PipeRead(_)
                | FdEntry::PipeWrite(_)
                | FdEntry::UnixSocket(_)
                | FdEntry::VirtSocket { .. }
        );
        Ok(is_pipe_or_sock)
    }

    pub fn loop_dev_index(&self, fd: i32) -> Option<u8> {
        match self.inner.lock().unwrap().fds.get(&fd).map(|s| &s.entry) {
            Some(FdEntry::VirtualDevLoop(idx)) => Some(*idx),
            _ => None,
        }
    }

    pub fn loop_ctl_get_free(&self) -> Result<i64, i32> {
        let g = self.inner.lock().unwrap();
        let devs = g.virt.loop_devices.lock().unwrap();
        for (i, slot) in devs.iter().enumerate() {
            if !slot.attached {
                return Ok(i as i64);
            }
        }
        Err(ENOSPC)
    }

    pub fn loop_set_fd(&self, idx: u8, backing_fd: i32) -> Result<(), i32> {
        let g = self.inner.lock().unwrap();
        let st = g.fstat(backing_fd)?;
        let mut devs = g.virt.loop_devices.lock().unwrap();
        let slot = devs.get_mut(idx as usize).ok_or(ENXIO)?;
        if slot.attached {
            return Err(EBUSY);
        }
        slot.attached = true;
        slot.backing_size = st.st_size.max(0) as u64;
        slot.lo_offset = 0;
        slot.lo_sizelimit = 0;
        slot.lo_flags = 0;
        slot.lo_name = [0u8; 64];
        Ok(())
    }

    pub fn loop_clr_fd(&self, idx: u8) -> Result<(), i32> {
        let g = self.inner.lock().unwrap();
        let mut devs = g.virt.loop_devices.lock().unwrap();
        let slot = devs.get_mut(idx as usize).ok_or(ENXIO)?;
        if !slot.attached {
            return Err(ENXIO);
        }
        *slot = crate::virtfs::LoopDeviceSlot::default();
        Ok(())
    }

    pub fn loop_get_slot(&self, idx: u8) -> Result<crate::virtfs::LoopDeviceSlot, i32> {
        let g = self.inner.lock().unwrap();
        let devs = g.virt.loop_devices.lock().unwrap();
        let slot = devs.get(idx as usize).ok_or(ENXIO)?;
        Ok(slot.clone())
    }

    pub fn loop_set_status(
        &self,
        idx: u8,
        lo_offset: u64,
        lo_sizelimit: u64,
        lo_flags: u32,
        lo_name: [u8; 64],
    ) -> Result<(), i32> {
        let g = self.inner.lock().unwrap();
        let mut devs = g.virt.loop_devices.lock().unwrap();
        let slot = devs.get_mut(idx as usize).ok_or(ENXIO)?;
        if !slot.attached {
            return Err(ENXIO);
        }
        slot.lo_offset = lo_offset;
        slot.lo_sizelimit = lo_sizelimit;
        slot.lo_flags = lo_flags;
        slot.lo_name = lo_name;
        Ok(())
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
                BlockingReadHandle::Stdin(bk, bus, nb) => {
                    if let Some(ref backend) = bk {
                        const POLLERR_BIT: u32 = 0x0008;
                        const POLLHUP_BIT: u32 = 0x0010;
                        const POLLRDHUP_BIT: u32 = 0x2000;
                        const READY_BITS: u32 = POLLIN | POLLHUP_BIT | POLLERR_BIT | POLLRDHUP_BIT;
                        loop {
                            let m = backend.poll_raw_fd(0, POLLIN | POLLRDHUP_BIT);
                            if (m & READY_BITS) != 0 {
                                break;
                            }
                            if nb {
                                return Err(EAGAIN);
                            }
                            if should_interrupt() {
                                return Err(hypercage_abi::errno::EINTR);
                            }
                            let gen = bus.snapshot();
                            bus.wait_until(gen, Some(Instant::now() + Duration::from_millis(2)));
                        }
                    }
                    io::stdin().read(buf).map_err(|e| errno::from_io_error(&e))
                }
                BlockingReadHandle::Pipe(r, nb) => r.read_interruptible(buf, nb, should_interrupt),
                BlockingReadHandle::EventFd(e, nb) => {
                    e.read_interruptible(buf, nb, should_interrupt)
                }
                BlockingReadHandle::TimerFd(t, nb) => {
                    t.read_interruptible(buf, nb, should_interrupt)
                }
                BlockingReadHandle::SignalFd(s, nb) => {
                    s.read_interruptible(tid, buf, nb, should_interrupt)
                }
                BlockingReadHandle::UnixSocket(u, nb) => {
                    u.read_interruptible(buf, nb, should_interrupt)
                }
                BlockingReadHandle::PtyMaster(u, nb) => {
                    match u.read_interruptible(buf, nb, should_interrupt) {
                        // Linux PTY master returns `-EIO` once all slave FDs close and
                        // buffered output has been drained.
                        Ok(0) if !buf.is_empty() => Err(EIO),
                        other => other,
                    }
                }
                BlockingReadHandle::Inotify(i, nb) => {
                    i.read_interruptible(buf, nb, should_interrupt)
                }
                BlockingReadHandle::UserfaultFd(u, nb) => {
                    u.wait_read(buf, nb, should_interrupt)
                }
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
                BlockingWriteHandle::RegularFile(file, vpath) => {
                    let quota_charge = {
                        let g = self.inner.lock().unwrap();
                        if !g.tmpfs_quota.is_empty() && !data.is_empty() {
                            let mp = g
                                .tmpfs_quota
                                .keys()
                                .filter(|m| vpath.as_path() == m.as_path() || vpath.starts_with(m))
                                .max_by_key(|m| m.as_os_str().len());
                            if let Some(mp) = mp {
                                if let Some(&(used, limit)) = g.tmpfs_quota.get(mp) {
                                    let cur_len = file.metadata().map(|m| m.len()).unwrap_or(0);
                                    let cur_pos = (&*file).stream_position().unwrap_or(cur_len);
                                    let end_pos = cur_pos.saturating_add(data.len() as u64);
                                    let grow = end_pos.saturating_sub(cur_len) as usize;
                                    let charge = data.len().min(grow);
                                    if charge > 0 && used.saturating_add(charge) > limit {
                                        return Err(ENOSPC);
                                    }
                                    charge
                                } else {
                                    0
                                }
                            } else {
                                0
                            }
                        } else {
                            0
                        }
                    };
                    let n = (&*file).write(data).map_err(|e| errno::from_io_error(&e))?;
                    if n > 0 {
                        let (fwd, live, target_exists) = {
                            let mut g = self.inner.lock().unwrap();
                            if quota_charge > 0 {
                                let _ = g.charge_tmpfs_quota(&vpath, quota_charge.min(n));
                            }
                            let fwd = g.inotify_forward.clone();
                            let mut live = Vec::new();
                            let mut need_exists = false;
                            if !g.inotify_instances.is_empty() {
                                g.inotify_instances.retain(|w| {
                                    if let Some(inst) = w.upgrade() {
                                        if inst.has_watches() {
                                            if inst.has_excl_unlink_watch() {
                                                need_exists = true;
                                            }
                                            live.push(inst);
                                        }
                                        true
                                    } else {
                                        false
                                    }
                                });
                            }
                            let exists = if need_exists {
                                g.resolve_vpath(&vpath, true)
                                    .map(|(_, hp, _)| hp.symlink_metadata().is_ok())
                                    .unwrap_or(true)
                            } else {
                                true
                            };
                            (fwd, live, exists)
                        };
                        if let Some(ref f) = fwd {
                            f(&vpath.to_string_lossy(), IN_MODIFY, 0);
                        }
                        for inst in live {
                            inst.emit_with_exists(&vpath, IN_MODIFY, 0, target_exists);
                        }
                    }
                    Ok(n)
                }
                BlockingWriteHandle::Pipe(w, nb, backend) => {
                    w.write_interruptible_with_backend(data, nb, backend.as_ref(), should_interrupt)
                }
                BlockingWriteHandle::EventFd(e, nb) => {
                    e.write_interruptible(data, nb, should_interrupt)
                }
                BlockingWriteHandle::UnixSocket(u, nb) => {
                    u.write_interruptible(data, nb, should_interrupt)
                }
                BlockingWriteHandle::VirtSocket(net, sid, nb) => {
                    let (n, wake) = net.sendto_wait_interruptible(
                        sid,
                        data,
                        None,
                        false,
                        nb,
                        should_interrupt,
                    )?;
                    if let Some(peer) = wake {
                        net.wake_sock(peer);
                    } else {
                        net.wake_all();
                    }
                    Ok(n)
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

    pub fn pipe2(&mut self, flags: i32, euid: u32, cap_effective: u64) -> Result<(i32, i32), i32> {
        self.inner.lock().unwrap().pipe2(flags, euid, cap_effective)
    }

    pub fn sysctl_nr_open(&self) -> u64 {
        let v = self.inner.lock().unwrap().virt.nr_open;
        if v == 0 { 1_048_576 } else { v }
    }

    pub fn open_fd_count(&self) -> usize {
        self.inner.lock().unwrap().fds.len()
    }

    pub fn max_open_fd(&self) -> i32 {
        self.inner
            .lock()
            .unwrap()
            .fds
            .keys()
            .next_back()
            .copied()
            .unwrap_or(-1)
    }

    pub fn set_inotify_forward(&self, hook: Arc<dyn Fn(&str, u32, u32) + Send + Sync>) {
        self.inner.lock().unwrap().inotify_forward = Some(hook);
    }

    pub fn set_on_inotify_watch_added(&self, hook: Arc<dyn Fn() + Send + Sync>) {
        self.inner.lock().unwrap().on_inotify_watch_added = Some(hook);
    }

    pub fn emit_remote_inotify(&self, vpath: &Path, mask: u32, cookie: u32) {
        self.inner.lock().unwrap().emit_remote_inotify(vpath, mask, cookie);
    }

    pub fn sysctl_pipe_max_size(&self) -> u64 {
        self.inner.lock().unwrap().virt.pipe_max_size
    }

    pub fn set_sysctl_pipe_max_size(&self, val: u64) {
        self.inner.lock().unwrap().virt.pipe_max_size = val;
    }

    pub fn set_sysctl_nr_open(&self, val: u64) {
        self.inner.lock().unwrap().virt.nr_open = val;
    }

    pub fn eventfd2(&mut self, initval: u32, flags: i32) -> Result<i32, i32> {
        self.inner.lock().unwrap().eventfd2(initval, flags)
    }

    pub fn timerfd_create(&mut self, clock_id: i32, flags: i32) -> Result<i32, i32> {
        self.inner.lock().unwrap().timerfd_create(clock_id, flags)
    }

    pub fn timerfd_clock_id(&self, fd: i32) -> Result<i32, i32> {
        let tfd = self.inner.lock().unwrap().timerfd_get(fd)?;
        Ok(tfd.clock_id())
    }

    pub fn timerfd_settime(
        &self,
        fd: i32,
        flags: i32,
        new_spec: &LinuxItimerspec,
        clock_now: Duration,
    ) -> Result<LinuxItimerspec, i32> {
        let tfd = self.inner.lock().unwrap().timerfd_get(fd)?;
        tfd.settime(flags, new_spec, clock_now)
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
        self.unix_socketpair_typed(is_dgram, false, nonblocking, cloexec)
    }

    pub fn unix_socketpair_typed(
        &mut self,
        is_dgram: bool,
        is_seqpacket: bool,
        nonblocking: bool,
        cloexec: bool,
    ) -> Result<(i32, i32), i32> {
        self.inner
            .lock()
            .unwrap()
            .unix_socketpair_typed(is_dgram, is_seqpacket, nonblocking, cloexec)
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

    pub fn unix_socket_recv_from_dgram(
        &self,
        fd: i32,
        buf: &mut [u8],
        dontwait: bool,
    ) -> Option<Result<(usize, Option<Vec<u8>>), i32>> {
        let (sock, nb, root_dir) = {
            let g = self.inner.lock().unwrap();
            let slot = g.fds.get(&fd)?;
            let FdEntry::UnixSocket(ref u) = slot.entry else {
                return None;
            };
            (
                u.try_clone(),
                (slot.status_flags & O_NONBLOCK) != 0 || dontwait,
                g.root_dir.clone(),
            )
        };
        let res = sock.recv_from_host_dgram(buf, nb, || false)?;
        Some(res.map(|(n, peer)| {
            let guest_peer = peer.map(|hp| {
                let rel = if root_dir != Path::new("/") {
                    hp.strip_prefix(&root_dir)
                        .map(|r| Path::new("/").join(r))
                        .unwrap_or(hp)
                } else {
                    hp
                };
                let mut bytes = rel.to_string_lossy().as_bytes().to_vec();
                bytes.push(0);
                bytes
            });
            (n, guest_peer)
        }))
    }

    pub fn unix_socket_recv_ex(
        &self,
        fd: i32,
        buf: &mut [u8],
        dontwait: bool,
        peek: bool,
        trunc: bool,
    ) -> Option<Result<(usize, bool), i32>> {
        let (sock, nb, host_peek_info) = {
            let g = self.inner.lock().unwrap();
            let slot = g.fds.get(&fd)?;
            let FdEntry::UnixSocket(ref u) = slot.entry else {
                return None;
            };
            let nb = (slot.status_flags & O_NONBLOCK) != 0 || dontwait;
            let host_info = if u.is_host_client() && (peek || trunc) {
                u.host_client_raw_fd()
                    .zip(g.host_lock_backend.as_ref().map(Arc::clone))
                    .map(|(raw_fd, bk)| (raw_fd, bk, Arc::clone(&g.event_bus)))
            } else {
                None
            };
            (u.try_clone(), nb, host_info)
        };
        if let Some((raw_fd, backend, bus)) = host_peek_info {
            let mut flags = hypercage_abi::syscall::MSG_DONTWAIT;
            if peek {
                flags |= hypercage_abi::syscall::MSG_PEEK;
            }
            if trunc {
                flags |= hypercage_abi::syscall::MSG_TRUNC;
            }
            loop {
                let gen = bus.snapshot();
                match backend.unix_recvmsg_fds(raw_fd, buf, flags) {
                    Ok((n, was_trunc, _files)) => {
                        if !peek {
                            sock.bump_host_seq();
                        }
                        return Some(Ok((n, was_trunc)));
                    }
                    Err(e) if e == EAGAIN && !nb => {
                        bus.wait_until(gen, Some(Instant::now() + Duration::from_millis(1)));
                    }
                    Err(e) => return Some(Err(e)),
                }
            }
        }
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
        let ((inst, vpath), on_added) = {
            let g = self.inner.lock().unwrap();
            let res = g.prepare_inotify_add_watch(fd, raw_path, mask, proc_snap)?;
            (res, g.on_inotify_watch_added.clone())
        };
        let wd = inst.add_watch(vpath, mask)?;
        if let Some(hook) = on_added {
            hook();
        }
        Ok(wd)
    }

    pub fn inotify_rm_watch(&self, fd: i32, wd: i32) -> Result<(), i32> {
        let inst = self.inner.lock().unwrap().get_inotify_instance(fd)?;
        inst.rm_watch(wd)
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

    pub fn fd_is_tmpfs_or_memfd(&self, fd: i32) -> bool {
        self.inner.lock().unwrap().fd_is_tmpfs_or_memfd(fd)
    }

    pub fn core_pattern(&self) -> String {
        self.inner.lock().unwrap().core_pattern()
    }

    pub fn read_file_at(&mut self, fd: i32, offset: u64, len: usize) -> Result<Vec<u8>, i32> {
        self.inner.lock().unwrap().read_file_at(fd, offset, len)
    }

    pub fn read_file_at_into(
        &mut self,
        fd: i32,
        offset: u64,
        dst: &mut [u8],
    ) -> Result<usize, i32> {
        self.inner
            .lock()
            .unwrap()
            .read_file_at_into(fd, offset, dst)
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

    fn sync_fs_struct_to_peer(&self) {
        let sync = {
            let g = self.inner.lock().unwrap();
            g.shared_fs_peer.as_ref().map(|peer| {
                (
                    Arc::clone(peer),
                    g.root_dir.clone(),
                    Arc::clone(&g.root_dir_fd),
                    g.virtual_overlay_disabled,
                    g.cwd.clone(),
                )
            })
        };
        if let Some((peer, root_dir, root_dir_fd, virtual_overlay_disabled, cwd)) = sync {
            let mut pg = peer.lock().unwrap();
            pg.root_dir = root_dir;
            pg.root_dir_fd = root_dir_fd;
            pg.virtual_overlay_disabled = virtual_overlay_disabled;
            pg.cwd = cwd;
        }
    }

    pub fn chdir(&mut self, raw_path: &str, proc_snap: &ProcSnapshot) -> Result<(), i32> {
        let res = self.inner.lock().unwrap().chdir(raw_path, proc_snap);
        if res.is_ok() {
            self.sync_fs_struct_to_peer();
        }
        res
    }

    pub fn fchdir(&mut self, fd: i32, euid: u32, cap_effective: u64) -> Result<(), i32> {
        let res = self
            .inner
            .lock()
            .unwrap()
            .fchdir(fd, euid, cap_effective);
        if res.is_ok() {
            self.sync_fs_struct_to_peer();
        }
        res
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

    pub fn access_ex(
        &self,
        dirfd: i32,
        raw_path: &str,
        mode: i32,
        nofollow: bool,
        proc_snap: &ProcSnapshot,
    ) -> Result<(), i32> {
        self.inner
            .lock()
            .unwrap()
            .access_ex(dirfd, raw_path, mode, nofollow, proc_snap)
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

    pub fn mark_pidfds_unmapped_in_ns(&self) {
        let g = self.inner.lock().unwrap();
        for slot in g.fds.values() {
            if let FdEntry::PidFd(p) = &slot.entry {
                p.mark_unmapped_in_ns();
            }
        }
    }

    pub fn drain_dnotify_signals(&self) -> Vec<(i32, u32)> {
        let mut g = self.inner.lock().unwrap();
        std::mem::take(&mut g.pending_dnotify)
    }

    pub fn slot_ofd_id(&self, fd: i32) -> Option<u64> {
        self.inner.lock().unwrap().fds.get(&fd).map(|s| s.slot_ofd_id)
    }

    pub fn parent_fork_ofd_id(&self, fd: i32) -> Option<u64> {
        self.inner.lock().unwrap().parent_fork_ofd_ids.get(&fd).copied()
    }

    pub fn cachestat_fd_size(&self, fd: i32) -> Result<u64, i32> {
        let g = self.inner.lock().unwrap();
        let slot = g.fds.get(&fd).ok_or(EBADF)?;
        match &slot.entry {
            FdEntry::RegularFile { file, .. } => {
                file.metadata().map(|m| m.len()).map_err(|e| errno::from_io_error(&e))
            }
            FdEntry::TmpfsFile { mount, rel_path, .. } => {
                let m = mount.lock().unwrap();
                match m.nodes.get(rel_path) {
                    Some(TmpfsNode::File { data, .. }) => Ok(data.lock().unwrap().len() as u64),
                    _ => Err(EBADF),
                }
            }
            FdEntry::MemFd { file, data, .. } => {
                if let Some(f) = file {
                    f.metadata().map(|m| m.len()).map_err(|e| errno::from_io_error(&e))
                } else {
                    Ok(data.lock().unwrap().len() as u64)
                }
            }
            FdEntry::Directory { .. } | FdEntry::TmpfsDirectory { .. } => Ok(0),
            _ => Err(EINVAL),
        }
    }

    pub fn unix_socket_inet_addrs(&self, fd: i32) -> Option<(std::net::SocketAddr, std::net::SocketAddr)> {
        let g = self.inner.lock().unwrap();
        match g.fds.get(&fd).map(|s| &s.entry) {
            Some(FdEntry::UnixSocket(u)) => u.inet_addrs(),
            _ => None,
        }
    }

    pub fn alloc_bridged_tcp_fd(
        &self,
        stream: UnixStream,
        local_addr: std::net::SocketAddr,
        peer_addr: std::net::SocketAddr,
        nonblocking: bool,
        cloexec: bool,
    ) -> Result<i32, i32> {
        let mut g = self.inner.lock().unwrap();
        let bus = Arc::clone(&g.event_bus);
        let flags = O_RDWR
            | if nonblocking { O_NONBLOCK } else { 0 }
            | if cloexec { O_CLOEXEC } else { 0 };
        g.alloc_fd(
            FdEntry::UnixSocket(UnixSocketEnd::from_bridged_tcp(
                stream, local_addr, peer_addr, bus,
            )),
            flags,
        )
    }

    pub fn replace_fd_with_bridged_tcp(
        &self,
        fd: i32,
        stream: UnixStream,
        local_addr: std::net::SocketAddr,
        peer_addr: std::net::SocketAddr,
    ) -> Result<(), i32> {
        let mut g = self.inner.lock().unwrap();
        let bus = Arc::clone(&g.event_bus);
        let old_slot = g.fds.get_mut(&fd).ok_or(EBADF)?;
        old_slot.entry = FdEntry::UnixSocket(UnixSocketEnd::from_bridged_tcp(
            stream, local_addr, peer_addr, bus,
        ));
        Ok(())
    }

    pub fn replace_fd_with_virt_socket(
        &self,
        fd: i32,
        sock_id: hypercage_net::VirtSockId,
        nonblocking: bool,
    ) -> Result<(), i32> {
        let mut g = self.inner.lock().unwrap();
        let old_slot = g.fds.get_mut(&fd).ok_or(EBADF)?;
        old_slot.entry = FdEntry::VirtSocket {
            sock_id: Arc::new(sock_id),
            nonblocking,
        };
        Ok(())
    }

    /// Export inheritable guest FDs for cross-process Darwin `posix_spawn("--fork-child")`
    /// (`SCM_RIGHTS` transfer of real OS pipes and open host files).
    pub fn export_fork_fd_specs(&self) -> (Vec<ForkFdSpec>, Vec<i32>) {
        let g = self.inner.lock().unwrap();
        let mut specs = Vec::new();
        let mut raw_fds = Vec::new();
        for (&guest_fd, slot) in &g.fds {
            match &slot.entry {
                FdEntry::Stdin => specs.push(ForkFdSpec {
                    guest_fd,
                    kind: ForkFdKind::Stdin,
                    cloexec: slot.cloexec,
                    status_flags: slot.status_flags,
                    writable: false,
                    vpath: String::new(),
                    hpath: String::new(),
                    scm_index: None,
                }),
                FdEntry::Stdout => specs.push(ForkFdSpec {
                    guest_fd,
                    kind: ForkFdKind::Stdout,
                    cloexec: slot.cloexec,
                    status_flags: slot.status_flags,
                    writable: true,
                    vpath: String::new(),
                    hpath: String::new(),
                    scm_index: None,
                }),
                FdEntry::Stderr => specs.push(ForkFdSpec {
                    guest_fd,
                    kind: ForkFdKind::Stderr,
                    cloexec: slot.cloexec,
                    status_flags: slot.status_flags,
                    writable: true,
                    vpath: String::new(),
                    hpath: String::new(),
                    scm_index: None,
                }),
                FdEntry::VirtualDevNull => specs.push(ForkFdSpec {
                    guest_fd,
                    kind: ForkFdKind::DevNull,
                    cloexec: slot.cloexec,
                    status_flags: slot.status_flags,
                    writable: true,
                    vpath: "/dev/null".to_string(),
                    hpath: String::new(),
                    scm_index: None,
                }),
                FdEntry::PipeRead(r) => {
                    r.mark_cross_process();
                    if let Some(raw) = r.raw_fd() {
                        let idx = raw_fds.len() as u32;
                        raw_fds.push(raw);
                        specs.push(ForkFdSpec {
                            guest_fd,
                            kind: ForkFdKind::PipeRead,
                            cloexec: slot.cloexec,
                            status_flags: slot.status_flags,
                            writable: false,
                            vpath: format!("{}:{}", r.pipe_size(), r.ino()),
                            hpath: String::new(),
                            scm_index: Some(idx),
                        });
                    }
                }
                FdEntry::PipeWrite(w) => {
                    w.mark_cross_process();
                    if let Some(raw) = w.raw_fd() {
                        let idx = raw_fds.len() as u32;
                        raw_fds.push(raw);
                        let pipe_ino = w.ino();
                        let peer_async = slot.async_peer_owner.or_else(|| {
                            g.fds.values().find_map(|other| {
                                if (other.status_flags & hypercage_abi::syscall::O_ASYNC) != 0
                                    && other.owner_pid != 0
                                {
                                    if let FdEntry::PipeRead(pr) = &other.entry {
                                        if pr.ino() == pipe_ino {
                                            let sig = if other.sig > 0 {
                                                other.sig as u32
                                            } else {
                                                hypercage_abi::syscall::SIGIO
                                            };
                                            return Some((other.owner_pid, other.owner_type, sig));
                                        }
                                    }
                                }
                                None
                            })
                        });
                        let meta = match peer_async {
                            Some((opid, otype, osig)) => {
                                format!("{}:{}:{}:{}:{}", w.pipe_size(), pipe_ino, opid, otype, osig)
                            }
                            None => format!("{}:{}", w.pipe_size(), pipe_ino),
                        };
                        specs.push(ForkFdSpec {
                            guest_fd,
                            kind: ForkFdKind::PipeWrite,
                            cloexec: slot.cloexec,
                            status_flags: slot.status_flags,
                            writable: true,
                            vpath: meta,
                            hpath: String::new(),
                            scm_index: Some(idx),
                        });
                    }
                }
                FdEntry::RegularFile {
                    file,
                    virtual_path,
                    host_path,
                    writable,
                    ..
                } => {
                    let idx = raw_fds.len() as u32;
                    raw_fds.push(file.as_raw_fd());
                    specs.push(ForkFdSpec {
                        guest_fd,
                        kind: ForkFdKind::RegularFile,
                        cloexec: slot.cloexec,
                        status_flags: slot.status_flags,
                        writable: *writable,
                        vpath: virtual_path.to_string_lossy().into_owned(),
                        hpath: host_path.to_string_lossy().into_owned(),
                        scm_index: Some(idx),
                    });
                }
                FdEntry::UnixSocket(u) => {
                    if let Some((raw, tag)) = u.fork_export_info() {
                        let kind = match tag {
                            0 => ForkFdKind::UnixStream,
                            1 => ForkFdKind::UnixSeqpacket,
                            2 => ForkFdKind::UnixDgram,
                            3 => ForkFdKind::UnixHostStream,
                            4 => ForkFdKind::UnixHostListener,
                            5 => ForkFdKind::UnixHostDgram,
                            6 => ForkFdKind::UnixHostSeqpacket,
                            _ => continue,
                        };
                        let idx = raw_fds.len() as u32;
                        raw_fds.push(raw);
                        specs.push(ForkFdSpec {
                            guest_fd,
                            kind,
                            cloexec: slot.cloexec,
                            status_flags: slot.status_flags,
                            writable: true,
                            vpath: String::new(),
                            hpath: String::new(),
                            scm_index: Some(idx),
                        });
                    }
                }
                FdEntry::MemFd {
                    name,
                    file: Some(f),
                    seals,
                    ..
                } => {
                    let idx = raw_fds.len() as u32;
                    raw_fds.push(f.as_raw_fd());
                    specs.push(ForkFdSpec {
                        guest_fd,
                        kind: ForkFdKind::MemFd,
                        cloexec: slot.cloexec,
                        status_flags: (*seals.lock().unwrap()) as i32,
                        writable: true,
                        vpath: name.clone(),
                        hpath: String::new(),
                        scm_index: Some(idx),
                    });
                }
                FdEntry::EventFd(ef) => {
                    if let Some((r_raw, w_raw, sem)) = ef.export_fork_raw_fds() {
                        let idx = raw_fds.len() as u32;
                        raw_fds.push(r_raw);
                        raw_fds.push(w_raw);
                        specs.push(ForkFdSpec {
                            guest_fd,
                            kind: ForkFdKind::EventFd,
                            cloexec: slot.cloexec,
                            status_flags: slot.status_flags,
                            writable: sem,
                            vpath: String::new(),
                            hpath: String::new(),
                            scm_index: Some(idx),
                        });
                    }
                }
                FdEntry::Epoll(ep) => {
                    let encoded = ep
                        .export_interests()
                        .into_iter()
                        .map(|(tfd, ev, data)| format!("{tfd}:{ev:x}:{data:x}"))
                        .collect::<Vec<_>>()
                        .join(";");
                    specs.push(ForkFdSpec {
                        guest_fd,
                        kind: ForkFdKind::Epoll,
                        cloexec: slot.cloexec,
                        status_flags: slot.status_flags,
                        writable: false,
                        vpath: encoded,
                        hpath: String::new(),
                        scm_index: None,
                    });
                }
                FdEntry::Inotify(ino) => {
                    let encoded = ino
                        .export_watches()
                        .into_iter()
                        .map(|(wd, mask, path)| format!("{wd}:{mask:x}:{path}"))
                        .collect::<Vec<_>>()
                        .join("\n");
                    specs.push(ForkFdSpec {
                        guest_fd,
                        kind: ForkFdKind::Inotify,
                        cloexec: slot.cloexec,
                        status_flags: slot.status_flags,
                        writable: false,
                        vpath: encoded,
                        hpath: String::new(),
                        scm_index: None,
                    });
                }
                FdEntry::Directory {
                    virtual_path,
                    host_path,
                    ..
                } => specs.push(ForkFdSpec {
                    guest_fd,
                    kind: ForkFdKind::Directory,
                    cloexec: slot.cloexec,
                    status_flags: slot.status_flags,
                    writable: false,
                    vpath: virtual_path.to_string_lossy().into_owned(),
                    hpath: host_path.to_string_lossy().into_owned(),
                    scm_index: None,
                }),
                FdEntry::PathOnly {
                    virtual_path,
                    host_path,
                    nofollow,
                    ..
                } => specs.push(ForkFdSpec {
                    guest_fd,
                    kind: ForkFdKind::PathOnly,
                    cloexec: slot.cloexec,
                    status_flags: slot.status_flags,
                    writable: *nofollow,
                    vpath: virtual_path.to_string_lossy().into_owned(),
                    hpath: host_path.to_string_lossy().into_owned(),
                    scm_index: None,
                }),
                FdEntry::VirtSocket {
                    sock_id,
                    nonblocking,
                } => {
                    let mut vpath = String::new();
                    let mut scm_index = None;
                    if let Some(ref net) = g.virt_net {
                        let listen_addr = net.router.lock().unwrap().listening_local_addr(**sock_id);
                        if let Some(addr) = listen_addr {
                            if let Some(bl) = net.attach_bridge_listener(**sock_id, addr) {
                                let idx = raw_fds.len() as u32;
                                raw_fds.push(bl.listener.as_raw_fd());
                                vpath = format!("listen:{addr}");
                                scm_index = Some(idx);
                            }
                        }
                    }
                    specs.push(ForkFdSpec {
                        guest_fd,
                        kind: ForkFdKind::VirtSocket,
                        cloexec: slot.cloexec,
                        status_flags: slot.status_flags,
                        writable: *nonblocking,
                        vpath,
                        hpath: String::new(),
                        scm_index,
                    });
                }
                FdEntry::PidFd(p) => {
                    specs.push(ForkFdSpec {
                        guest_fd,
                        kind: ForkFdKind::PidFd,
                        cloexec: slot.cloexec,
                        status_flags: p.pid,
                        writable: p.is_exited(),
                        vpath: String::new(),
                        hpath: String::new(),
                        scm_index: None,
                    });
                }
                FdEntry::PosixMq { queue, flags } => {
                    let (maxmsg, msgsize) = queue.maxmsg_and_msgsize();
                    specs.push(ForkFdSpec {
                        guest_fd,
                        kind: ForkFdKind::PosixMq,
                        cloexec: slot.cloexec,
                        status_flags: *flags,
                        writable: (*flags & O_NONBLOCK) != 0,
                        vpath: format!("{maxmsg}:{msgsize}"),
                        hpath: String::new(),
                        scm_index: None,
                    });
                }
                FdEntry::VirtualDevPty {
                    idx,
                    is_master,
                    state,
                    end,
                } => {
                    let scm_index = end.any_raw_fd().map(|raw| {
                        let i = raw_fds.len() as u32;
                        raw_fds.push(raw);
                        i
                    });
                    let (vpath, hpath) = state.lock().unwrap().encode_fork_meta(*idx);
                    specs.push(ForkFdSpec {
                        guest_fd,
                        kind: if *is_master {
                            ForkFdKind::PtyMaster
                        } else {
                            ForkFdKind::PtySlave
                        },
                        cloexec: slot.cloexec,
                        status_flags: slot.status_flags,
                        writable: true,
                        vpath: vpath.clone(),
                        hpath: hpath.clone(),
                        scm_index,
                    });
                    // If parent forked after opening `/dev/ptmx` but BEFORE opening `/dev/pts/<idx>`,
                    // transfer the pending slave socketpair end to the child so opening `/dev/pts/<idx>`
                    // in the child connects to the parent's master AND closing it triggers EOF/POLLHUP!
                    if *is_master {
                        if let Some(entry) = g.ptys.get(idx) {
                            if let Some(ref pend) = *entry.pending_slave.lock().unwrap() {
                                if let Some(raw) = pend.any_raw_fd() {
                                    let p_idx = raw_fds.len() as u32;
                                    raw_fds.push(raw);
                                    specs.push(ForkFdSpec {
                                        guest_fd: -1,
                                        kind: ForkFdKind::PtyPendingSlave,
                                        cloexec: true,
                                        status_flags: 0,
                                        writable: true,
                                        vpath,
                                        hpath,
                                        scm_index: Some(p_idx),
                                    });
                                }
                            }
                        }
                    }
                }
                FdEntry::TmpfsFile {
                    virtual_path,
                    offset,
                    writable,
                    ..
                } => {
                    specs.push(ForkFdSpec {
                        guest_fd,
                        kind: ForkFdKind::TmpfsFile,
                        cloexec: slot.cloexec,
                        status_flags: slot.status_flags,
                        writable: *writable,
                        vpath: virtual_path.to_string_lossy().into_owned(),
                        hpath: offset.to_string(),
                        scm_index: None,
                    });
                }
                _ => {}
            }
        }
        (specs, raw_fds)
    }

    /// Release parent-side `pending_slave` handles that were exported to a forked child
    /// via `export_fork_fd_specs` (called right after `SCM_RIGHTS` delivery succeeds so the
    /// parent never holds a lingering slave FD keeping the PTY master alive after child exit).
    pub fn release_exported_pty_pending_slaves(&self) {
        let g = self.inner.lock().unwrap();
        for entry in g.ptys.values() {
            let _ = entry.pending_slave.lock().unwrap().take();
        }
    }

    /// Replace the guest FD table in a freshly spawned fork child from `ForkFdSpec`
    /// descriptors and `SCM_RIGHTS`-received host `File` handles.
    pub fn import_fork_fd_specs(&mut self, specs: &[ForkFdSpec], files: Vec<File>) {
        self.import_fork_fd_specs_with_pidns(specs, files, false);
    }

    pub fn import_fork_fd_specs_with_pidns(
        &mut self,
        specs: &[ForkFdSpec],
        files: Vec<File>,
        new_pidns: bool,
    ) {
        let mut file_slots: Vec<Option<File>> = files.into_iter().map(Some).collect();
        let mut g = self.inner.lock().unwrap();
        let bus = Arc::clone(&g.event_bus);
        g.fds.clear();
        for spec in specs {
            let mut imported_async_peer_owner: Option<(i32, i32, u32)> = None;
            let entry = match spec.kind {
                ForkFdKind::Stdin => FdEntry::Stdin,
                ForkFdKind::Stdout => FdEntry::Stdout,
                ForkFdKind::Stderr => FdEntry::Stderr,
                ForkFdKind::DevNull => FdEntry::VirtualDevNull,
                ForkFdKind::PipeRead => {
                    let Some(idx) = spec.scm_index.map(|i| i as usize) else {
                        continue;
                    };
                    let Some(f) = file_slots.get_mut(idx).and_then(Option::take) else {
                        continue;
                    };
                    let stream = UnixStream::from(OwnedFd::from(f));
                    let mut parts = spec.vpath.split(':');
                    let psz = parts.next().and_then(|s| s.parse::<u64>().ok()).unwrap_or(65536);
                    let ino = parts.next().and_then(|s| s.parse::<u64>().ok());
                    FdEntry::PipeRead(PipeReader::from_os_stream_with_size_and_ino(
                        stream,
                        psz,
                        ino,
                        Arc::clone(&bus),
                    ))
                }
                ForkFdKind::PipeWrite => {
                    let Some(idx) = spec.scm_index.map(|i| i as usize) else {
                        continue;
                    };
                    let Some(f) = file_slots.get_mut(idx).and_then(Option::take) else {
                        continue;
                    };
                    let stream = UnixStream::from(OwnedFd::from(f));
                    let mut parts = spec.vpath.split(':');
                    let psz = parts.next().and_then(|s| s.parse::<u64>().ok()).unwrap_or(65536);
                    let ino = parts.next().and_then(|s| s.parse::<u64>().ok());
                    if let (Some(op), Some(ot), Some(os)) = (
                        parts.next().and_then(|s| s.parse::<i32>().ok()),
                        parts.next().and_then(|s| s.parse::<i32>().ok()),
                        parts.next().and_then(|s| s.parse::<u32>().ok()),
                    ) {
                        imported_async_peer_owner = Some((op, ot, os));
                    }
                    FdEntry::PipeWrite(PipeWriter::from_os_stream_with_size_and_ino(
                        stream,
                        psz,
                        ino,
                        Arc::clone(&bus),
                    ))
                }
                ForkFdKind::RegularFile => {
                    let Some(idx) = spec.scm_index.map(|i| i as usize) else {
                        continue;
                    };
                    let Some(f) = file_slots.get_mut(idx).and_then(Option::take) else {
                        continue;
                    };
                    FdEntry::RegularFile {
                        file: Arc::new(f),
                        virtual_path: PathBuf::from(&spec.vpath),
                        host_path: PathBuf::from(&spec.hpath),
                        writable: spec.writable,
                        inode_key: Arc::new(OnceLock::new()),
                        ofd_id: InProcessPosixLockTable::next_ofd_id(),
                    }
                }
                ForkFdKind::UnixStream | ForkFdKind::UnixSeqpacket => {
                    let Some(idx) = spec.scm_index.map(|i| i as usize) else {
                        continue;
                    };
                    let Some(f) = file_slots.get_mut(idx).and_then(Option::take) else {
                        continue;
                    };
                    let stream = UnixStream::from(OwnedFd::from(f));
                    FdEntry::UnixSocket(UnixSocketEnd::from_fork_os_stream(
                        stream,
                        spec.kind == ForkFdKind::UnixSeqpacket,
                        Arc::clone(&bus),
                    ))
                }
                ForkFdKind::UnixDgram => {
                    let Some(idx) = spec.scm_index.map(|i| i as usize) else {
                        continue;
                    };
                    let Some(f) = file_slots.get_mut(idx).and_then(Option::take) else {
                        continue;
                    };
                    let dgram = std::os::unix::net::UnixDatagram::from(OwnedFd::from(f));
                    FdEntry::UnixSocket(UnixSocketEnd::from_fork_os_dgram(
                        dgram,
                        Arc::clone(&bus),
                    ))
                }
                ForkFdKind::UnixHostStream => {
                    let Some(idx) = spec.scm_index.map(|i| i as usize) else {
                        continue;
                    };
                    let Some(f) = file_slots.get_mut(idx).and_then(Option::take) else {
                        continue;
                    };
                    let stream = UnixStream::from(OwnedFd::from(f));
                    FdEntry::UnixSocket(UnixSocketEnd::from_fork_host_stream(
                        stream,
                        Arc::clone(&bus),
                    ))
                }
                ForkFdKind::UnixHostSeqpacket => {
                    let Some(idx) = spec.scm_index.map(|i| i as usize) else {
                        continue;
                    };
                    let Some(f) = file_slots.get_mut(idx).and_then(Option::take) else {
                        continue;
                    };
                    let stream = UnixStream::from(OwnedFd::from(f));
                    FdEntry::UnixSocket(UnixSocketEnd::from_fork_host_seqpacket(
                        stream,
                        Arc::clone(&bus),
                    ))
                }
                ForkFdKind::UnixHostListener => {
                    let Some(idx) = spec.scm_index.map(|i| i as usize) else {
                        continue;
                    };
                    let Some(f) = file_slots.get_mut(idx).and_then(Option::take) else {
                        continue;
                    };
                    let listener = std::os::unix::net::UnixListener::from(OwnedFd::from(f));
                    FdEntry::UnixSocket(UnixSocketEnd::from_fork_host_listener(
                        listener,
                        Arc::clone(&bus),
                    ))
                }
                ForkFdKind::UnixHostDgram => {
                    let Some(idx) = spec.scm_index.map(|i| i as usize) else {
                        continue;
                    };
                    let Some(f) = file_slots.get_mut(idx).and_then(Option::take) else {
                        continue;
                    };
                    let dgram = std::os::unix::net::UnixDatagram::from(OwnedFd::from(f));
                    FdEntry::UnixSocket(UnixSocketEnd::from_fork_host_dgram(
                        dgram,
                        Arc::clone(&bus),
                    ))
                }
                ForkFdKind::MemFd => {
                    let Some(idx) = spec.scm_index.map(|i| i as usize) else {
                        continue;
                    };
                    let Some(f) = file_slots.get_mut(idx).and_then(Option::take) else {
                        continue;
                    };
                    FdEntry::MemFd {
                        name: spec.vpath.clone(),
                        file: Some(Arc::new(f)),
                        data: Arc::new(Mutex::new(Vec::new())),
                        offset: 0,
                        seals: Arc::new(Mutex::new(spec.status_flags as u32)),
                    }
                }
                ForkFdKind::EventFd => {
                    let Some(idx) = spec.scm_index.map(|i| i as usize) else {
                        continue;
                    };
                    let Some(rf) = file_slots.get_mut(idx).and_then(Option::take) else {
                        continue;
                    };
                    let Some(wf) = file_slots.get_mut(idx + 1).and_then(Option::take) else {
                        continue;
                    };
                    let r_stream = UnixStream::from(OwnedFd::from(rf));
                    let w_stream = UnixStream::from(OwnedFd::from(wf));
                    FdEntry::EventFd(EventFd::from_fork_os_pair(
                        r_stream,
                        w_stream,
                        spec.writable,
                        Arc::clone(&bus),
                    ))
                }
                ForkFdKind::Epoll => {
                    let mut entries = Vec::new();
                    for part in spec.vpath.split(';').filter(|s| !s.is_empty()) {
                        let mut it = part.splitn(3, ':');
                        if let (Some(fd_s), Some(ev_s), Some(data_s)) =
                            (it.next(), it.next(), it.next())
                        {
                            if let (Ok(tfd), Ok(ev), Ok(data)) = (
                                fd_s.parse::<i32>(),
                                u32::from_str_radix(ev_s, 16),
                                u64::from_str_radix(data_s, 16),
                            ) {
                                entries.push((tfd, ev, data));
                            }
                        }
                    }
                    FdEntry::Epoll(EpollInstance::from_interests(&entries))
                }
                ForkFdKind::Inotify => {
                    let mut watches = Vec::new();
                    for line in spec.vpath.lines().filter(|s| !s.is_empty()) {
                        let mut it = line.splitn(3, ':');
                        if let (Some(wd_s), Some(mask_s), Some(path_s)) =
                            (it.next(), it.next(), it.next())
                        {
                            if let (Ok(wd), Ok(mask)) =
                                (wd_s.parse::<i32>(), u32::from_str_radix(mask_s, 16))
                            {
                                watches.push((wd, mask, path_s.to_string()));
                            }
                        }
                    }
                    let inst = InotifyInstance::from_watches(Arc::clone(&bus), &watches);
                    g.inotify_instances.push(Arc::downgrade(&inst));
                    FdEntry::Inotify(inst)
                }
                ForkFdKind::Directory => {
                    let hp = PathBuf::from(&spec.hpath);
                    let dir_fd = sysfs::open_dir_anchor(&hp).ok().map(Arc::new);
                    FdEntry::Directory {
                        virtual_path: PathBuf::from(&spec.vpath),
                        host_path: hp,
                        dir_fd,
                        entries: None,
                        cursor: 0,
                    }
                }
                ForkFdKind::PathOnly => FdEntry::PathOnly {
                    virtual_path: PathBuf::from(&spec.vpath),
                    host_path: PathBuf::from(&spec.hpath),
                    path_fd: None,
                    nofollow: spec.writable,
                },
                ForkFdKind::VirtSocket => {
                    if let Some(ref net) = g.virt_net {
                        let listen_addr = spec
                            .vpath
                            .strip_prefix("listen:")
                            .and_then(|s| s.parse::<std::net::SocketAddr>().ok());
                        let domain = match listen_addr {
                            Some(std::net::SocketAddr::V6(_)) => hypercage_net::SockDomain::Inet6,
                            _ => hypercage_net::SockDomain::Inet,
                        };
                        let sock_res = {
                            let mut router = net.router.lock().unwrap();
                            router.socket(net.ns_id, domain, hypercage_net::SockType::Stream, 0)
                        };
                        if let Ok(sid) = sock_res {
                            if let Some(addr) = listen_addr {
                                {
                                    let mut router = net.router.lock().unwrap();
                                    let _ = router.bind(sid, addr);
                                    let _ = router.listen(sid, 128);
                                }
                                if let Some(idx) = spec.scm_index.map(|i| i as usize) {
                                    if let Some(f) = file_slots.get_mut(idx).and_then(Option::take) {
                                        let listener = std::os::unix::net::UnixListener::from(
                                            OwnedFd::from(f),
                                        );
                                        net.import_bridge_listener(sid, listener, addr);
                                    }
                                }
                            }
                            FdEntry::VirtSocket {
                                sock_id: Arc::new(sid),
                                nonblocking: spec.writable,
                            }
                        } else {
                            continue;
                        }
                    } else {
                        continue;
                    }
                }
                ForkFdKind::PidFd => {
                    let pfd = Arc::new(PidFd::new_with_ns(
                        spec.status_flags,
                        Arc::new(AtomicBool::new(spec.writable)),
                        new_pidns,
                        Arc::clone(&bus),
                    ));
                    FdEntry::PidFd(pfd)
                }
                ForkFdKind::PosixMq => {
                    let mut parts = spec.vpath.split(':');
                    let maxmsg = parts
                        .next()
                        .and_then(|s| s.parse::<usize>().ok())
                        .unwrap_or(10);
                    let msgsize = parts
                        .next()
                        .and_then(|s| s.parse::<usize>().ok())
                        .unwrap_or(8192);
                    FdEntry::PosixMq {
                        queue: crate::sysvipc::PosixMqQueue::new(maxmsg, msgsize),
                        flags: spec.status_flags,
                    }
                }
                ForkFdKind::PtyMaster | ForkFdKind::PtySlave => {
                    let (pty_idx, decoded_state) =
                        VirtualPtyState::decode_fork_meta(&spec.vpath, &spec.hpath)
                            .unwrap_or_else(|| (0, VirtualPtyState::default_linux(false)));
                    let state = if let Some(existing) = g.ptys.get(&pty_idx) {
                        Arc::clone(&existing.state)
                    } else {
                        let st = Arc::new(Mutex::new(decoded_state));
                        g.ptys.insert(
                            pty_idx,
                            VirtualPtyEntry {
                                state: Arc::clone(&st),
                                pending_slave: Arc::new(Mutex::new(None)),
                            },
                        );
                        st
                    };
                    let end = if let Some(f) = spec
                        .scm_index
                        .and_then(|i| file_slots.get_mut(i as usize))
                        .and_then(Option::take)
                    {
                        let stream = UnixStream::from(OwnedFd::from(f));
                        UnixSocketEnd::from_fork_host_stream(stream, Arc::clone(&bus))
                    } else {
                        create_unix_socketpair_typed(false, false, Arc::clone(&bus)).0
                    };
                    FdEntry::VirtualDevPty {
                        idx: pty_idx,
                        is_master: spec.kind == ForkFdKind::PtyMaster,
                        state,
                        end,
                    }
                }
                ForkFdKind::PtyPendingSlave => {
                    let (pty_idx, decoded_state) =
                        VirtualPtyState::decode_fork_meta(&spec.vpath, &spec.hpath)
                            .unwrap_or_else(|| (0, VirtualPtyState::default_linux(false)));
                    if let Some(f) = spec
                        .scm_index
                        .and_then(|i| file_slots.get_mut(i as usize))
                        .and_then(Option::take)
                    {
                        let stream = UnixStream::from(OwnedFd::from(f));
                        let end = UnixSocketEnd::from_fork_host_stream(stream, Arc::clone(&bus));
                        if let Some(existing) = g.ptys.get(&pty_idx) {
                            *existing.pending_slave.lock().unwrap() = Some(end);
                        } else {
                            g.ptys.insert(
                                pty_idx,
                                VirtualPtyEntry {
                                    state: Arc::new(Mutex::new(decoded_state)),
                                    pending_slave: Arc::new(Mutex::new(Some(end))),
                                },
                            );
                        }
                    }
                    continue;
                }
                ForkFdKind::TmpfsFile => {
                    let vpath = PathBuf::from(&spec.vpath);
                    let offset = spec.hpath.parse::<u64>().unwrap_or(0);
                    if let Some((_mp, mount, rel)) = g.resolve_tmpfs_mount(&vpath) {
                        let node_info = {
                            let m = mount.lock().unwrap();
                            match m.nodes.get(&rel) {
                                Some(TmpfsNode::File { ino, data, .. }) => {
                                    Some((*ino, Arc::clone(data)))
                                }
                                _ => None,
                            }
                        };
                        if let Some((ino, data)) = node_info {
                            FdEntry::TmpfsFile {
                                mount,
                                rel_path: rel,
                                virtual_path: vpath,
                                ino,
                                data,
                                offset,
                                writable: spec.writable,
                                append: (spec.status_flags & O_APPEND) != 0,
                            }
                        } else {
                            continue;
                        }
                    } else {
                        continue;
                    }
                }
            };
            let sflags = if spec.kind == ForkFdKind::MemFd {
                O_RDWR
            } else if spec.kind == ForkFdKind::PidFd {
                0
            } else {
                spec.status_flags
            };
            let mut slot = FdSlot::new(entry, spec.cloexec, sflags);
            slot.async_peer_owner = imported_async_peer_owner;
            g.fds.insert(spec.guest_fd, slot);
        }
    }

    pub fn root_writable(&self) -> bool {
        self.inner.lock().unwrap().root_writable
    }

    /// Create an independent `JailedFs` with a duplicated FD table (`!CLONE_FILES`) for
    /// in-process `CLONE_VM | CLONE_VFORK` children (e.g. glibc `posix_spawn`/`popen`),
    /// sharing virtual mounts, `event_bus`, `fuse_broker`, and `virt_net` with the parent
    /// while isolating `dup2`/`close` mutations from the parent's FD table.
    /// When `share_fs` is true (`CLONE_FS`), `chroot`/`chdir`/`pivot_root` mutations mirror
    /// immediately back into the parent's `JailedFsCore`.
    pub fn clone_for_vfork(&self, share_fs: bool) -> Self {
        let g = self.inner.lock().unwrap();
        let mut new_fds = BTreeMap::new();
        for (&fd, slot) in &g.fds {
            if let Ok(duped) = slot.try_dup(slot.cloexec) {
                new_fds.insert(fd, duped);
            }
        }
        let cloned = JailedFsCore {
            root_dir: g.root_dir.clone(),
            root_dir_fd: Arc::clone(&g.root_dir_fd),
            root_owner_uid: g.root_owner_uid,
            root_owner_gid: g.root_owner_gid,
            host_euid: g.host_euid,
            host_egid: g.host_egid,
            initial_owner_uid: g.initial_owner_uid,
            initial_owner_gid: g.initial_owner_gid,
            guest_dac_enforced: g.guest_dac_enforced,
            guest_groups: Arc::clone(&g.guest_groups),
            guest_cap_effective: Arc::clone(&g.guest_cap_effective),
            cwd_outside_chroot: g.cwd_outside_chroot,
            nosymfollow_mounts: g.nosymfollow_mounts.clone(),
            locked_ro_mounts: g.locked_ro_mounts.clone(),
            root_writable: g.root_writable,
            ro_binds: g.ro_binds.clone(),
            bind_mounts: g.bind_mounts.clone(),
            tmpfs_mounts: g.tmpfs_mounts.clone(),
            overlay_mounts: g.overlay_mounts.clone(),
            shared_tmpfs_paths: g.shared_tmpfs_paths.clone(),
            ephemeral_dirs: Vec::new(),
            virtual_mounts: g.virtual_mounts.clone(),
            virtual_overlay_disabled: g.virtual_overlay_disabled,
            cwd: g.cwd.clone(),
            fds: new_fds,
            next_fd: g.next_fd,
            nofile_limit: g.nofile_limit,
            max_host_fds: g.max_host_fds,
            landlock_domains: g.landlock_domains.clone(),
            capability_policy: g.capability_policy.clone(),
            stdio_mode: g.stdio_mode,
            virt: g.virt.clone(),
            fuse_broker: g.fuse_broker.clone(),
            fuse_daemon_listeners: BTreeMap::new(),
            virt_net: g.virt_net.clone(),
            rng_state: g.rng_state.wrapping_add(0x9e37_79b9_7f4a_7c15),
            captured_stdout: Vec::new(),
            captured_stderr: Vec::new(),
            capture_stdout_file: g
                .capture_stdout_file
                .as_ref()
                .and_then(|f| f.try_clone().ok()),
            capture_stderr_file: g
                .capture_stderr_file
                .as_ref()
                .and_then(|f| f.try_clone().ok()),
            event_bus: Arc::clone(&g.event_bus),
            inotify_instances: g.inotify_instances.clone(),
            inotify_cookie: g.inotify_cookie,
            posix_locks: g.posix_locks.clone(),
            flock_locks: g.flock_locks.clone(),
            xattrs: g.xattrs.clone(),
            host_lock_backend: g.host_lock_backend.clone(),
            vm_lock_owner_id: g.vm_lock_owner_id,
            has_posix_locks: false,
            virt_owners: g.virt_owners.clone(),
            virt_modes: g.virt_modes.clone(),
            virt_devs: g.virt_devs.clone(),
            punched_holes: g.punched_holes.clone(),
            tmpfs_quota: g.tmpfs_quota.clone(),
            mount_gen: g.mount_gen,
            inotify_forward: g.inotify_forward.clone(),
            on_inotify_watch_added: g.on_inotify_watch_added.clone(),
            exec_memfd: g.exec_memfd.clone(),
            active_exec_paths: g.active_exec_paths.clone(),
            file_handles: g.file_handles.clone(),
            next_file_handle_id: g.next_file_handle_id,
            mount_attrs: g.mount_attrs.clone(),
            next_mount_id: g.next_mount_id,
            next_peer_group_id: g.next_peer_group_id,
            beneath_mounts: g.beneath_mounts.clone(),
            inode_flags: g.inode_flags.clone(),
            epoll_exclusive_claimed: g.epoll_exclusive_claimed.clone(),
            shared_fs_peer: if share_fs {
                Some(Arc::clone(&self.inner))
            } else {
                None
            },
            parent_fork_ofd_ids: g.fds.iter().map(|(&fd, s)| (fd, s.slot_ofd_id)).collect(),
            pending_dnotify: Vec::new(),
            host_stdio_modes: g.host_stdio_modes,
            ptys: g
                .ptys
                .iter()
                .map(|(&k, v)| {
                    (
                        k,
                        VirtualPtyEntry {
                            state: Arc::clone(&v.state),
                            pending_slave: Arc::clone(&v.pending_slave),
                        },
                    )
                })
                .collect(),
            seccomp_vmm: g.seccomp_vmm,
            abstract_unix_registry: Arc::clone(&g.abstract_unix_registry),
            landlock_scope_registry: Arc::clone(&g.landlock_scope_registry),
            owner_guest_pid: g.owner_guest_pid,
        };
        Self {
            inner: Arc::new(Mutex::new(cloned)),
        }
    }

    /// Snapshot active bind mounts and in-memory `tmpfs` mounts for cross-process
    /// Darwin `posix_spawn("--fork-child")` container namespace parity.
    pub fn export_fork_mounts(&self) -> (Vec<ForkBindMount>, Vec<ForkTmpfsMount>) {
        let g = self.inner.lock().unwrap();
        let binds = g
            .bind_mounts
            .iter()
            .map(|b| ForkBindMount {
                host_path: b.host_path.to_string_lossy().into_owned(),
                guest_path: b.guest_path.to_string_lossy().into_owned(),
                writable: b.writable,
                is_old_root: b.is_old_root,
            })
            .collect();
        let mut tmpfs = Vec::with_capacity(g.tmpfs_mounts.len());
        for (mp, m_arc) in &g.tmpfs_mounts {
            let m = m_arc.lock().unwrap();
            let mut entries = Vec::with_capacity(m.nodes.len());
            for (path, node) in &m.nodes {
                match node {
                    TmpfsNode::Dir { mode, .. } => entries.push(ForkTmpfsEntry {
                        path: path.to_string_lossy().into_owned(),
                        kind: 0,
                        mode: *mode,
                        data: Vec::new(),
                        symlink_target: String::new(),
                    }),
                    TmpfsNode::File { data, mode, .. } => entries.push(ForkTmpfsEntry {
                        path: path.to_string_lossy().into_owned(),
                        kind: 1,
                        mode: *mode,
                        data: data.lock().unwrap().clone(),
                        symlink_target: String::new(),
                    }),
                    TmpfsNode::Symlink { target, .. } => entries.push(ForkTmpfsEntry {
                        path: path.to_string_lossy().into_owned(),
                        kind: 2,
                        mode: 0o777,
                        data: Vec::new(),
                        symlink_target: target.clone(),
                    }),
                    TmpfsNode::Dev { mode, rdev, .. } => entries.push(ForkTmpfsEntry {
                        path: path.to_string_lossy().into_owned(),
                        kind: 3,
                        mode: *mode,
                        data: rdev.to_le_bytes().to_vec(),
                        symlink_target: String::new(),
                    }),
                }
            }
            tmpfs.push(ForkTmpfsMount {
                mount_point: mp.to_string_lossy().into_owned(),
                writable: m.writable,
                entries,
            });
        }
        (binds, tmpfs)
    }

    /// Restore bind mounts and in-memory `tmpfs` mounts inside a freshly spawned
    /// Darwin `--fork-child` process (preserving `mount(MS_BIND)`, `mount("tmpfs")`,
    /// `pivot_root`, and `chroot` state across `fork()`).
    pub fn import_fork_mounts(&mut self, binds: &[ForkBindMount], tmpfs: &[ForkTmpfsMount]) {
        let mut g = self.inner.lock().unwrap();
        g.bind_mounts = binds
            .iter()
            .map(|b| {
                BindMount::new(
                    PathBuf::from(&b.host_path),
                    PathBuf::from(&b.guest_path),
                    b.writable,
                    b.is_old_root,
                )
            })
            .collect();
        g.shared_tmpfs_paths = g
            .bind_mounts
            .iter()
            .filter(|b| {
                b.host_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with(".hc_ctmpfs_"))
            })
            .map(|b| b.guest_path.clone())
            .collect();
        g.ro_binds = g
            .bind_mounts
            .iter()
            .filter(|b| !b.writable)
            .map(|b| MountSpec {
                host_path: b.host_path.clone(),
                guest_path: b.guest_path.clone(),
            })
            .collect();
        g.tmpfs_mounts.clear();
        let now = SystemTime::now();
        for tm in tmpfs {
            let mut mount = TmpfsMount::new(tm.writable);
            mount.nodes.clear();
            let mut next_ino = 1u64;
            for ent in &tm.entries {
                let ino = next_ino;
                next_ino += 1;
                let node = match ent.kind {
                    0 => TmpfsNode::Dir {
                        ino,
                        mode: ent.mode,
                        atime: now,
                        mtime: now,
                    },
                    1 => TmpfsNode::File {
                        ino,
                        data: Arc::new(Mutex::new(ent.data.clone())),
                        mode: ent.mode,
                        atime: now,
                        mtime: now,
                    },
                    3 => {
                        let rdev = if ent.data.len() == 8 {
                            u64::from_le_bytes(ent.data[0..8].try_into().unwrap())
                        } else {
                            0
                        };
                        TmpfsNode::Dev {
                            ino,
                            mode: ent.mode,
                            rdev,
                            atime: now,
                            mtime: now,
                        }
                    }
                    _ => {
                        mount.has_symlinks = true;
                        TmpfsNode::Symlink {
                            ino,
                            target: ent.symlink_target.clone(),
                            atime: now,
                            mtime: now,
                        }
                    }
                };
                mount.nodes.insert(PathBuf::from(&ent.path), node);
            }
            if !mount.nodes.contains_key(Path::new("/")) {
                mount.nodes.insert(
                    PathBuf::from("/"),
                    TmpfsNode::Dir {
                        ino: next_ino,
                        mode: 0o1777,
                        atime: now,
                        mtime: now,
                    },
                );
                next_ino += 1;
            }
            mount.next_ino = next_ino.max(2);
            g.tmpfs_mounts
                .insert(PathBuf::from(&tm.mount_point), Arc::new(Mutex::new(mount)));
        }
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

    pub fn utimensat_with_mode(
        &mut self,
        dirfd: i32,
        raw_path: Option<&str>,
        atime: Option<SystemTime>,
        mtime: Option<SystemTime>,
        nofollow: bool,
        times_is_now: bool,
    ) -> Result<(), i32> {
        self.inner
            .lock()
            .unwrap()
            .utimensat_with_mode(dirfd, raw_path, atime, mtime, nofollow, times_is_now)
    }

    pub fn chroot(
        &mut self,
        raw_path: &str,
        euid: u32,
        cap_effective: u64,
    ) -> Result<Vec<FsPathRule>, i32> {
        let res = self
            .inner
            .lock()
            .unwrap()
            .chroot(raw_path, euid, cap_effective);
        if res.is_ok() {
            self.sync_fs_struct_to_peer();
        }
        res
    }

    pub fn pivot_root(&mut self, new_root_raw: &str, put_old_raw: &str) -> Result<(), i32> {
        let res = self
            .inner
            .lock()
            .unwrap()
            .pivot_root(new_root_raw, put_old_raw);
        if res.is_ok() {
            self.sync_fs_struct_to_peer();
        }
        res
    }

    pub fn mount_container(
        &mut self,
        source_opt: Option<&str>,
        target_raw: &str,
        fstype_opt: Option<&str>,
        flags: u64,
        data: &str,
        proc_snap: &ProcSnapshot,
    ) -> Result<(), i32> {
        self.inner
            .lock()
            .unwrap()
            .mount_container(source_opt, target_raw, fstype_opt, flags, data, proc_snap)
    }

    pub fn umount_container(&mut self, target_raw: &str) -> Result<Option<Vec<FsPathRule>>, i32> {
        self.inner.lock().unwrap().umount_container(target_raw)
    }

    // -----------------------------------------------------------------------
    // Modern Linux Mount API (`fsopen`, `fsconfig`, `fsmount`, `fspick`,
    // `open_tree`, `move_mount`, `mount_setattr`) — 100% guest-virtualized
    // -----------------------------------------------------------------------

    pub fn fsopen(&mut self, fsname: &str, flags: u32) -> Result<i32, i32> {
        if (flags & !FSOPEN_CLOEXEC) != 0 {
            return Err(EINVAL);
        }
        if fsname.is_empty() || !is_supported_fsopen_type(fsname) {
            return Err(ENODEV);
        }
        let ctx = Arc::new(Mutex::new(FsContextState {
            fsname: fsname.to_string(),
            mode: FsContextMode::Creating,
            source: None,
            flags: MS_RELATIME,
            size_limit: None,
            total_opt_bytes: 0,
        }));
        let fd_flags = if (flags & FSOPEN_CLOEXEC) != 0 {
            O_CLOEXEC
        } else {
            0
        };
        self.inner
            .lock()
            .unwrap()
            .alloc_fd(FdEntry::FsContext(ctx), fd_flags)
    }

    pub fn fspick(
        &mut self,
        dfd: i32,
        raw_path: &str,
        flags: u32,
        proc_snap: &ProcSnapshot,
    ) -> Result<i32, i32> {
        let valid = FSPICK_CLOEXEC
            | FSPICK_SYMLINK_NOFOLLOW
            | FSPICK_NO_AUTOMOUNT
            | FSPICK_EMPTY_PATH;
        if (flags & !valid) != 0 {
            return Err(EINVAL);
        }
        let mut g = self.inner.lock().unwrap();
        let vpath = if raw_path.is_empty() {
            if (flags & FSPICK_EMPTY_PATH) == 0 {
                return Err(ENOENT);
            }
            if dfd == AT_FDCWD {
                g.cwd.clone()
            } else {
                match &g.fds.get(&dfd).ok_or(EBADF)?.entry {
                    FdEntry::Directory { virtual_path, .. }
                    | FdEntry::RegularFile { virtual_path, .. }
                    | FdEntry::PathOnly { virtual_path, .. }
                    | FdEntry::TmpfsDirectory { virtual_path, .. }
                    | FdEntry::TmpfsFile { virtual_path, .. } => virtual_path.clone(),
                    FdEntry::MountTree(mt) => mt.lock().unwrap().source_vpath.clone(),
                    _ => return Err(EINVAL),
                }
            }
        } else {
            if !raw_path.starts_with('/') && dfd != AT_FDCWD && !g.fds.contains_key(&dfd) {
                return Err(EBADF);
            }
            let nofollow = (flags & FSPICK_SYMLINK_NOFOLLOW) != 0;
            g.stat_path_ex(dfd, raw_path, nofollow, proc_snap)?;
            g.normalize_at(dfd, raw_path)?
        };
        let mp = g.effective_mount_point(&vpath);
        let cur_flags = g.effective_mount_flags(&mp);
        let fstype = if g.tmpfs_mounts.contains_key(&mp) || g.shared_tmpfs_paths.contains(&mp) {
            "tmpfs".to_string()
        } else {
            "ext4".to_string()
        };
        let ctx = Arc::new(Mutex::new(FsContextState {
            fsname: fstype,
            mode: FsContextMode::Reconfiguring(mp),
            source: None,
            flags: cur_flags,
            size_limit: None,
            total_opt_bytes: 0,
        }));
        let fd_flags = if (flags & FSPICK_CLOEXEC) != 0 {
            O_CLOEXEC
        } else {
            0
        };
        g.alloc_fd(FdEntry::FsContext(ctx), fd_flags)
    }

    pub fn fsconfig(
        &mut self,
        fs_fd: i32,
        cmd: u32,
        key: Option<&str>,
        value: Option<&[u8]>,
        aux: i32,
    ) -> Result<(), i32> {
        let mut g = self.inner.lock().unwrap();
        let ctx_arc = match &g.fds.get(&fs_fd).ok_or(EBADF)?.entry {
            FdEntry::FsContext(c) => Arc::clone(c),
            _ => return Err(EINVAL),
        };
        let mut ctx = ctx_arc.lock().unwrap();
        match cmd {
            FSCONFIG_SET_FLAG => {
                let k = key.ok_or(EINVAL)?;
                if value.is_some() || aux != 0 {
                    return Err(EINVAL);
                }
                if k.is_empty() || k.len() > 256 {
                    return Err(EINVAL);
                }
                if ctx.mode == FsContextMode::Created {
                    return Err(EBUSY);
                }
                ctx.total_opt_bytes = ctx.total_opt_bytes.saturating_add(k.len() + 1);
                if ctx.total_opt_bytes >= 4096 {
                    return Err(EINVAL);
                }
                match k {
                    "ro" => ctx.flags |= MS_RDONLY,
                    "rw" => ctx.flags &= !MS_RDONLY,
                    "nosuid" => ctx.flags |= MS_NOSUID,
                    "suid" => ctx.flags &= !MS_NOSUID,
                    "nodev" => ctx.flags |= MS_NODEV,
                    "dev" => ctx.flags &= !MS_NODEV,
                    "noexec" => ctx.flags |= MS_NOEXEC,
                    "exec" => ctx.flags &= !MS_NOEXEC,
                    "sync" => ctx.flags |= MS_SYNCHRONOUS,
                    "noatime" => {
                        ctx.flags &= !(MS_RELATIME | MS_STRICTATIME);
                        ctx.flags |= MS_NOATIME;
                    }
                    "nodiratime" => ctx.flags |= MS_NODIRATIME,
                    "relatime" => {
                        ctx.flags &= !(MS_NOATIME | MS_STRICTATIME);
                        ctx.flags |= MS_RELATIME;
                    }
                    "strictatime" => {
                        ctx.flags &= !(MS_NOATIME | MS_RELATIME);
                        ctx.flags |= MS_STRICTATIME;
                    }
                    "nosymfollow" => ctx.flags |= MS_NOSYMFOLLOW,
                    // `tmpfs` ignores unknown/benign flags? Linux `fsconfig` rejects
                    // unknown keys with `-EINVAL` (`fsconfig01`/`fsconfig03`).
                    _ => return Err(EINVAL),
                }
                Ok(())
            }
            FSCONFIG_SET_STRING => {
                let k = key.ok_or(EINVAL)?;
                let v_bytes = value.ok_or(EINVAL)?;
                if aux != 0 || k.is_empty() || k.len() > 256 {
                    return Err(EINVAL);
                }
                if ctx.mode == FsContextMode::Created {
                    return Err(EBUSY);
                }
                // Enforce CVE-2022-0185 (`fsconfig03`) page-size option buffer limit cleanly!
                let add_len = k.len().saturating_add(v_bytes.len()).saturating_add(2);
                let next_total = ctx.total_opt_bytes.saturating_add(add_len);
                if next_total >= 4096 {
                    return Err(EINVAL);
                }
                ctx.total_opt_bytes = next_total;
                let v = std::str::from_utf8(v_bytes).map_err(|_| EINVAL)?;
                match k {
                    "source" => {
                        ctx.source = Some(v.to_string());
                    }
                    "size" => {
                        let opt = format!("size={v}");
                        let Some(limit) = parse_tmpfs_size_opt(&opt) else {
                            return Err(EINVAL);
                        };
                        ctx.size_limit = Some(limit);
                    }
                    "mode" | "uid" | "gid" | "nr_blocks" | "nr_inodes" | "huge" | "mpol" => {}
                    "sync" => {
                        if v == "false" || v == "0" {
                            ctx.flags &= !MS_SYNCHRONOUS;
                        } else {
                            ctx.flags |= MS_SYNCHRONOUS;
                        }
                    }
                    "ro" => ctx.flags |= MS_RDONLY,
                    "rw" => ctx.flags &= !MS_RDONLY,
                    "nosuid" => ctx.flags |= MS_NOSUID,
                    "suid" => ctx.flags &= !MS_NOSUID,
                    "nodev" => ctx.flags |= MS_NODEV,
                    "dev" => ctx.flags &= !MS_NODEV,
                    "noexec" => ctx.flags |= MS_NOEXEC,
                    "exec" => ctx.flags &= !MS_NOEXEC,
                    "noatime" => ctx.flags |= MS_NOATIME,
                    "nodiratime" => ctx.flags |= MS_NODIRATIME,
                    "relatime" => ctx.flags |= MS_RELATIME,
                    "strictatime" => ctx.flags |= MS_STRICTATIME,
                    "nosymfollow" => ctx.flags |= MS_NOSYMFOLLOW,
                    _ => return Err(EINVAL),
                }
                Ok(())
            }
            FSCONFIG_SET_BINARY | FSCONFIG_SET_PATH | FSCONFIG_SET_PATH_EMPTY | FSCONFIG_SET_FD => {
                let k = key.ok_or(EINVAL)?;
                if k.is_empty() {
                    return Err(EINVAL);
                }
                if ctx.mode == FsContextMode::Created {
                    return Err(EBUSY);
                }
                if cmd == FSCONFIG_SET_BINARY && (value.is_none() || aux <= 0) {
                    return Err(EINVAL);
                }
                if matches!(cmd, FSCONFIG_SET_PATH | FSCONFIG_SET_PATH_EMPTY) {
                    let Some(vb) = value else {
                        return Err(EINVAL);
                    };
                    let pstr = std::str::from_utf8(vb).map_err(|_| EINVAL)?;
                    if cmd == FSCONFIG_SET_PATH && pstr.is_empty() {
                        return Err(ENOENT);
                    }
                    if !pstr.starts_with('/') && aux != AT_FDCWD && !g.fds.contains_key(&aux) {
                        return Err(EBADF);
                    }
                }
                if cmd == FSCONFIG_SET_FD && (value.is_some() || !g.fds.contains_key(&aux)) {
                    return Err(if value.is_some() { EINVAL } else { EBADF });
                }
                // Linux `vfs_parse_sb_flag` accepts generic VFS mount flags regardless of param
                // encoding (`fsconfig01` tests `FSCONFIG_SET_PATH`/`PATH_EMPTY`/`FD` with `"sync"`).
                match k {
                    "source" if matches!(cmd, FSCONFIG_SET_PATH | FSCONFIG_SET_PATH_EMPTY) => {
                        if let Some(vb) = value {
                            ctx.source = Some(String::from_utf8_lossy(vb).into_owned());
                            return Ok(());
                        }
                    }
                    "sync" => {
                        ctx.flags |= MS_SYNCHRONOUS;
                        return Ok(());
                    }
                    "ro" => {
                        ctx.flags |= MS_RDONLY;
                        return Ok(());
                    }
                    "rw" => {
                        ctx.flags &= !MS_RDONLY;
                        return Ok(());
                    }
                    "nosuid" | "suid" | "nodev" | "dev" | "noexec" | "exec" | "noatime"
                    | "nodiratime" | "relatime" | "strictatime" | "nosymfollow" => {
                        return Ok(());
                    }
                    _ => {}
                }
                Err(EINVAL)
            }
            FSCONFIG_CMD_CREATE | FSCONFIG_CMD_CREATE_EXCL => {
                if key.is_some() || value.is_some() || aux != 0 {
                    return Err(EINVAL);
                }
                match ctx.mode {
                    FsContextMode::Creating => {
                        ctx.mode = FsContextMode::Created;
                        Ok(())
                    }
                    FsContextMode::Created => Err(EBUSY),
                    FsContextMode::Reconfiguring(_) => Err(EINVAL),
                }
            }
            FSCONFIG_CMD_RECONFIGURE => {
                if key.is_some() || value.is_some() || aux != 0 {
                    return Err(EINVAL);
                }
                let mp = match &ctx.mode {
                    FsContextMode::Reconfiguring(p) => p.clone(),
                    _ => return Err(EINVAL),
                };
                let new_flags = ctx.flags;
                let new_writable = (new_flags & MS_RDONLY) == 0;
                drop(ctx);
                if new_writable && g.is_locked_ro_mount(&mp) {
                    return Err(EPERM);
                }
                if (new_flags & MS_NOSYMFOLLOW) != 0 {
                    g.nosymfollow_mounts.insert(mp.clone());
                } else {
                    g.nosymfollow_mounts.remove(&mp);
                }
                let mid = g
                    .mount_attrs
                    .get(&mp)
                    .map(|m| m.mount_id)
                    .unwrap_or_else(|| g.alloc_mount_id());
                let prop = g
                    .mount_attrs
                    .get(&mp)
                    .map(|m| m.propagation)
                    .unwrap_or(MountPropagation::Private);
                g.mount_attrs.insert(
                    mp.clone(),
                    MountAttrMeta {
                        flags: new_flags,
                        propagation: prop,
                        mount_id: mid,
                    },
                );
                if let Some(m) = g.tmpfs_mounts.get(&mp) {
                    m.lock().unwrap().writable = new_writable;
                }
                if let Some(b) = g.bind_mounts.iter_mut().find(|b| b.guest_path == mp) {
                    b.writable = new_writable;
                }
                g.ro_binds = g
                    .bind_mounts
                    .iter()
                    .filter(|m| !m.writable)
                    .map(|m| MountSpec {
                        host_path: m.host_path.clone(),
                        guest_path: m.guest_path.clone(),
                    })
                    .collect();
                g.mount_gen = g.mount_gen.wrapping_add(1);
                g.event_bus.notify();
                Ok(())
            }
            _ => Err(EOPNOTSUPP),
        }
    }

    pub fn fsmount(&mut self, fs_fd: i32, flags: u32, attr_flags: u64) -> Result<i32, i32> {
        if (flags & !FSMOUNT_CLOEXEC) != 0 {
            return Err(EINVAL);
        }
        let valid_attrs = MOUNT_ATTR_RDONLY
            | MOUNT_ATTR_NOSUID
            | MOUNT_ATTR_NODEV
            | MOUNT_ATTR_NOEXEC
            | MOUNT_ATTR__ATIME
            | MOUNT_ATTR_NODIRATIME
            | MOUNT_ATTR_NOSYMFOLLOW;
        if (attr_flags & !valid_attrs) != 0 {
            return Err(EINVAL);
        }
        let atime_bits = attr_flags & MOUNT_ATTR__ATIME;
        if !matches!(
            atime_bits,
            MOUNT_ATTR_RELATIME | MOUNT_ATTR_NOATIME | MOUNT_ATTR_STRICTATIME
        ) {
            return Err(EINVAL);
        }
        let mut g = self.inner.lock().unwrap();
        let ctx_arc = match &g.fds.get(&fs_fd).ok_or(EBADF)?.entry {
            FdEntry::FsContext(c) => Arc::clone(c),
            _ => return Err(EINVAL),
        };
        let (fsname, base_flags, size_limit) = {
            let ctx = ctx_arc.lock().unwrap();
            if ctx.mode != FsContextMode::Created {
                return Err(EINVAL);
            }
            (ctx.fsname.clone(), ctx.flags, ctx.size_limit)
        };
        let mut combined_flags = base_flags | mount_attr_bits_to_ms_flags(attr_flags);
        if atime_bits == MOUNT_ATTR_NOATIME {
            combined_flags &= !(MS_RELATIME | MS_STRICTATIME);
            combined_flags |= MS_NOATIME;
        } else if atime_bits == MOUNT_ATTR_STRICTATIME {
            combined_flags &= !(MS_RELATIME | MS_NOATIME);
            combined_flags |= MS_STRICTATIME;
        }
        // Back detached tmpfs/ramfs tree with an ephemeral host dir so files created inside
        // work seamlessly before and after `move_mount`. Enforce strict mount/dir caps and
        // NEVER fall back to `root_dir` if backing creation fails!
        if g.ephemeral_dirs.len() >= MAX_EPHEMERAL_TMPFS_DIRS
            || g.total_dynamic_mount_count() >= MAX_GUEST_MOUNTS
        {
            return Err(ENOSPC);
        }
        static NEXT_FSMOUNT: AtomicU64 = AtomicU64::new(1);
        let pid = std::process::id();
        let seq = NEXT_FSMOUNT.fetch_add(1, Ordering::Relaxed);
        let shm_base = Path::new("/dev/shm");
        let base = if shm_base.is_dir() {
            shm_base.to_path_buf()
        } else {
            std::env::temp_dir()
        };
        let candidate = base.join(format!(".hc_fsmnt_{pid}_{seq}"));
        let host_path = if DirBuilder::new().mode(0o755).create(&candidate).is_ok() {
            let _ = std::fs::set_permissions(&candidate, Permissions::from_mode(0o755));
            let canon = std::fs::canonicalize(&candidate).unwrap_or(candidate);
            g.ephemeral_dirs.push(EphemeralTmpfsDir {
                path: canon.clone(),
                creator_pid: pid,
            });
            canon
        } else {
            return Err(ENOSPC);
        };
        let tree = Arc::new(Mutex::new(MountTreeState {
            host_path,
            source_vpath: PathBuf::from("/"),
            fstype: fsname,
            flags: combined_flags,
            size_limit,
            propagation: MountPropagation::Private,
            detached: true,
            attached: false,
            is_dir: true,
            locked_ro: false,
        }));
        let fd_flags = if (flags & FSMOUNT_CLOEXEC) != 0 {
            O_CLOEXEC
        } else {
            0
        };
        g.alloc_fd(FdEntry::MountTree(tree), fd_flags)
    }

    pub fn open_tree(
        &mut self,
        dfd: i32,
        raw_path: &str,
        flags: u32,
        proc_snap: &ProcSnapshot,
    ) -> Result<i32, i32> {
        let valid = OPEN_TREE_CLONE
            | OPEN_TREE_CLOEXEC
            | (AT_EMPTY_PATH as u32)
            | (AT_SYMLINK_NOFOLLOW as u32)
            | (AT_NO_AUTOMOUNT as u32)
            | AT_RECURSIVE;
        if (flags & !valid) != 0 {
            return Err(EINVAL);
        }
        let mut g = self.inner.lock().unwrap();
        let vpath = if raw_path.is_empty() {
            if (flags & (AT_EMPTY_PATH as u32)) == 0 {
                return Err(ENOENT);
            }
            if dfd == AT_FDCWD {
                g.cwd.clone()
            } else {
                match &g.fds.get(&dfd).ok_or(EBADF)?.entry {
                    FdEntry::Directory { virtual_path, .. }
                    | FdEntry::RegularFile { virtual_path, .. }
                    | FdEntry::PathOnly { virtual_path, .. }
                    | FdEntry::TmpfsDirectory { virtual_path, .. }
                    | FdEntry::TmpfsFile { virtual_path, .. } => virtual_path.clone(),
                    FdEntry::MountTree(mt) => mt.lock().unwrap().source_vpath.clone(),
                    _ => return Err(EINVAL),
                }
            }
        } else {
            if !raw_path.starts_with('/') && dfd != AT_FDCWD && !g.fds.contains_key(&dfd) {
                return Err(EBADF);
            }
            let nofollow = (flags & (AT_SYMLINK_NOFOLLOW as u32)) != 0;
            g.stat_path_ex(dfd, raw_path, nofollow, proc_snap)?;
            g.normalize_at(dfd, raw_path)?
        };
        let nofollow = (flags & (AT_SYMLINK_NOFOLLOW as u32)) != 0;
        g.capability_policy.check_path(&vpath)?;
        let (_vp, host_path, src_writable) = g.resolve_vpath(&vpath, nofollow)?;
        let is_dir = std::fs::metadata(&host_path)
            .map(|m| m.is_dir())
            .unwrap_or(true);
        let locked_ro = !src_writable || g.is_locked_ro_mount(&vpath);
        let mut cur_flags = g.effective_mount_flags(&vpath);
        if locked_ro {
            cur_flags |= MS_RDONLY;
        }
        let fstype = if g.shared_tmpfs_paths.iter().any(|mp| vpath.starts_with(mp))
            || g.resolve_tmpfs_mount(&vpath).is_some()
        {
            "tmpfs".to_string()
        } else {
            "ext4".to_string()
        };
        let tree = Arc::new(Mutex::new(MountTreeState {
            host_path,
            source_vpath: vpath,
            fstype,
            flags: cur_flags,
            size_limit: None,
            propagation: MountPropagation::Private,
            detached: (flags & OPEN_TREE_CLONE) != 0,
            attached: false,
            is_dir,
            locked_ro,
        }));
        let fd_flags = if (flags & OPEN_TREE_CLOEXEC) != 0 {
            O_CLOEXEC
        } else {
            0
        };
        g.alloc_fd(FdEntry::MountTree(tree), fd_flags)
    }

    pub fn move_mount(
        &mut self,
        from_dfd: i32,
        from_path: &str,
        to_dfd: i32,
        to_path: &str,
        flags: u32,
        proc_snap: &ProcSnapshot,
    ) -> Result<(), i32> {
        let valid = MOVE_MOUNT_F_SYMLINKS
            | MOVE_MOUNT_F_AUTOMOUNTS
            | MOVE_MOUNT_F_EMPTY_PATH
            | MOVE_MOUNT_T_SYMLINKS
            | MOVE_MOUNT_T_AUTOMOUNTS
            | MOVE_MOUNT_T_EMPTY_PATH
            | MOVE_MOUNT_SET_GROUP
            | MOVE_MOUNT_BENEATH;
        if (flags & !valid) != 0 {
            return Err(EINVAL);
        }
        let mut g = self.inner.lock().unwrap();

        if g.total_dynamic_mount_count() >= MAX_GUEST_MOUNTS {
            return Err(ENOSPC);
        }

        // Resolve source (`from_dfd`, `from_path`).
        enum MoveSource {
            Tree(Arc<Mutex<MountTreeState>>),
            ExistingMount(PathBuf, PathBuf, u64, String, bool, bool),
        }
        let src = if from_path.is_empty() {
            if (flags & MOVE_MOUNT_F_EMPTY_PATH) == 0 {
                return Err(ENOENT);
            }
            if from_dfd == AT_FDCWD {
                let vp = g.cwd.clone();
                g.capability_policy.check_path(&vp)?;
                let (_rvp, hp, src_w) = g.resolve_vpath(&vp, false)?;
                let locked = !src_w || g.is_locked_ro_mount(&vp);
                let fl = g.effective_mount_flags(&vp) | if locked { MS_RDONLY } else { 0 };
                MoveSource::ExistingMount(vp, hp, fl, "ext4".to_string(), true, locked)
            } else {
                match &g.fds.get(&from_dfd).ok_or(EBADF)?.entry {
                    FdEntry::MountTree(mt) => MoveSource::Tree(Arc::clone(mt)),
                    FdEntry::Directory {
                        virtual_path,
                        host_path,
                        ..
                    }
                    | FdEntry::PathOnly {
                        virtual_path,
                        host_path,
                        ..
                    } => {
                        let vp = virtual_path.clone();
                        g.capability_policy.check_path(&vp)?;
                        let hp = host_path.clone();
                        let is_dir = std::fs::metadata(&hp).map(|m| m.is_dir()).unwrap_or(true);
                        let locked = g.is_locked_ro_mount(&vp);
                        let fl = g.effective_mount_flags(&vp) | if locked { MS_RDONLY } else { 0 };
                        MoveSource::ExistingMount(vp, hp, fl, "ext4".to_string(), is_dir, locked)
                    }
                    _ => return Err(EINVAL),
                }
            }
        } else {
            if !from_path.starts_with('/') && from_dfd != AT_FDCWD && !g.fds.contains_key(&from_dfd) {
                return Err(EBADF);
            }
            let nofollow = (flags & MOVE_MOUNT_F_SYMLINKS) == 0;
            g.stat_path_ex(from_dfd, from_path, nofollow, proc_snap)?;
            let vp = g.normalize_at(from_dfd, from_path)?;
            g.capability_policy.check_path(&vp)?;
            let (_rvp, hp, src_w) = g.resolve_vpath(&vp, nofollow)?;
            let is_dir = std::fs::metadata(&hp).map(|m| m.is_dir()).unwrap_or(true);
            let locked = !src_w || g.is_locked_ro_mount(&vp);
            let fl = g.effective_mount_flags(&vp) | if locked { MS_RDONLY } else { 0 };
            let fstype = if g.shared_tmpfs_paths.iter().any(|mp| vp.starts_with(mp)) {
                "tmpfs".to_string()
            } else {
                "ext4".to_string()
            };
            MoveSource::ExistingMount(vp, hp, fl, fstype, is_dir, locked)
        };

        // Resolve destination (`to_dfd`, `to_path`).
        let dst_vpath = if to_path.is_empty() {
            if (flags & MOVE_MOUNT_T_EMPTY_PATH) == 0 {
                return Err(ENOENT);
            }
            if to_dfd == AT_FDCWD {
                g.cwd.clone()
            } else {
                match &g.fds.get(&to_dfd).ok_or(EBADF)?.entry {
                    FdEntry::Directory { virtual_path, .. }
                    | FdEntry::RegularFile { virtual_path, .. }
                    | FdEntry::PathOnly { virtual_path, .. }
                    | FdEntry::TmpfsDirectory { virtual_path, .. }
                    | FdEntry::TmpfsFile { virtual_path, .. } => virtual_path.clone(),
                    FdEntry::MountTree(mt) => mt.lock().unwrap().source_vpath.clone(),
                    _ => return Err(EINVAL),
                }
            }
        } else {
            if !to_path.starts_with('/') && to_dfd != AT_FDCWD && !g.fds.contains_key(&to_dfd) {
                return Err(EBADF);
            }
            let nofollow = (flags & MOVE_MOUNT_T_SYMLINKS) == 0;
            g.stat_path_ex(to_dfd, to_path, nofollow, proc_snap)?;
            g.normalize_at(to_dfd, to_path)?
        };

        g.capability_policy.check_path(&dst_vpath)?;
        let (_dvp, dst_host, _) = g.resolve_vpath(&dst_vpath, (flags & MOVE_MOUNT_T_SYMLINKS) == 0)?;
        let dst_is_dir = std::fs::metadata(&dst_host)
            .map(|m| m.is_dir())
            .unwrap_or(true);

        let (
            src_host,
            mut src_flags,
            src_fstype,
            src_size_limit,
            src_is_dir,
            src_detached,
            move_from_vp,
            src_locked_ro,
        ) = match src {
            MoveSource::Tree(mt) => {
                let mut tg = mt.lock().unwrap();
                if tg.attached && tg.detached {
                    return Err(EINVAL);
                }
                let res = (
                    tg.host_path.clone(),
                    tg.flags,
                    tg.fstype.clone(),
                    tg.size_limit,
                    tg.is_dir,
                    tg.detached,
                    if !tg.detached {
                        Some(tg.source_vpath.clone())
                    } else {
                        None
                    },
                    tg.locked_ro,
                );
                tg.attached = true;
                res
            }
            MoveSource::ExistingMount(vp, hp, fl, ft, is_dir, locked) => {
                (hp, fl, ft, None, is_dir, false, Some(vp), locked)
            }
        };
        if src_locked_ro {
            src_flags |= MS_RDONLY;
        }

        if src_is_dir != dst_is_dir {
            return Err(if dst_is_dir { EISDIR } else { ENOTDIR });
        }

        // If moving an already-attached mount (not cloned), remove it from its old mountpoint.
        if !src_detached {
            if let Some(ref old_vp) = move_from_vp {
                if old_vp != &dst_vpath {
                    g.bind_mounts.retain(|b| &b.guest_path != old_vp);
                    g.shared_tmpfs_paths.retain(|p| p != old_vp);
                    g.mount_attrs.remove(old_vp);
                    g.nosymfollow_mounts.remove(old_vp);
                }
            }
        }

        let writable = !src_locked_ro && (src_flags & MS_RDONLY) == 0;
        let new_bind = BindMount::new(src_host, dst_vpath.clone(), writable, false);
        let inherited_prop = g.parent_propagation_for(&dst_vpath);
        let mid = g.alloc_mount_id();
        let new_meta = MountAttrMeta {
            flags: src_flags,
            propagation: inherited_prop,
            mount_id: mid,
        };

        if (flags & MOVE_MOUNT_BENEATH) != 0 {
            // Stack beneath the existing top mount on `dst_vpath`!
            let has_top = g.bind_mounts.iter().any(|b| b.guest_path == dst_vpath)
                || g.tmpfs_mounts.contains_key(&dst_vpath);
            if has_top {
                g.beneath_mounts
                    .entry(dst_vpath.clone())
                    .or_default()
                    .push((new_bind, new_meta));
                if src_fstype == "tmpfs" && !g.shared_tmpfs_paths.contains(&dst_vpath) {
                    g.shared_tmpfs_paths.push(dst_vpath);
                }
                g.mount_gen = g.mount_gen.wrapping_add(1);
                g.event_bus.notify();
                return Ok(());
            }
        }

        g.bind_mounts.retain(|b| b.guest_path != dst_vpath);
        if src_locked_ro {
            g.locked_ro_mounts.insert(dst_vpath.clone());
        } else {
            g.locked_ro_mounts.remove(&dst_vpath);
        }
        g.bind_mounts.push(new_bind);
        if (src_flags & MS_NOSYMFOLLOW) != 0 {
            g.nosymfollow_mounts.insert(dst_vpath.clone());
        } else {
            g.nosymfollow_mounts.remove(&dst_vpath);
        }
        if src_fstype == "tmpfs" || src_fstype == "ramfs" {
            if !g.shared_tmpfs_paths.contains(&dst_vpath) {
                g.shared_tmpfs_paths.push(dst_vpath.clone());
            }
            if let Some(lim) = src_size_limit {
                g.tmpfs_quota.insert(dst_vpath.clone(), (0, lim));
            }
        }
        g.mount_attrs.insert(dst_vpath, new_meta);
        g.ro_binds = g
            .bind_mounts
            .iter()
            .filter(|m| !m.writable)
            .map(|m| MountSpec {
                host_path: m.host_path.clone(),
                guest_path: m.guest_path.clone(),
            })
            .collect();
        g.mount_gen = g.mount_gen.wrapping_add(1);
        g.event_bus.notify();
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn mount_setattr(
        &mut self,
        dfd: i32,
        raw_path: &str,
        flags: u32,
        attr_set: u64,
        attr_clr: u64,
        propagation: u64,
        userns_fd: u64,
        proc_snap: &ProcSnapshot,
    ) -> Result<(), i32> {
        let valid_flags = (AT_EMPTY_PATH as u32)
            | (AT_SYMLINK_NOFOLLOW as u32)
            | (AT_NO_AUTOMOUNT as u32)
            | AT_RECURSIVE;
        if (flags & !valid_flags) != 0 {
            return Err(EINVAL);
        }
        let valid_props = [0, MS_PRIVATE, MS_SLAVE, MS_SHARED, MS_UNBINDABLE];
        if !valid_props.contains(&propagation) {
            return Err(EINVAL);
        }
        if ((attr_set | attr_clr) & MOUNT_ATTR_IDMAP) != 0 {
            if (attr_clr & MOUNT_ATTR_IDMAP) != 0 {
                return Err(EINVAL);
            }
            // Validate userns_fd if MOUNT_ATTR_IDMAP is requested.
            let g = self.inner.lock().unwrap();
            if !g.fds.contains_key(&(userns_fd as i32)) {
                return Err(EBADF);
            }
        } else if userns_fd != 0 {
            return Err(EINVAL);
        }

        let mut g = self.inner.lock().unwrap();
        // Fast path: detached or open `MountTree` fd with `AT_EMPTY_PATH`.
        if raw_path.is_empty() && (flags & (AT_EMPTY_PATH as u32)) != 0 && dfd != AT_FDCWD {
            if let Some(FdSlot {
                entry: FdEntry::MountTree(mt),
                ..
            }) = g.fds.get(&dfd)
            {
                let mt = Arc::clone(mt);
                let mut tg = mt.lock().unwrap();
                if tg.locked_ro && (attr_clr & MOUNT_ATTR_RDONLY) != 0 {
                    return Err(EPERM);
                }
                tg.flags = apply_mount_setattr_bits(tg.flags, attr_set, attr_clr)?;
                if propagation != 0 {
                    tg.propagation = match propagation {
                        MS_PRIVATE => MountPropagation::Private,
                        MS_UNBINDABLE => MountPropagation::Unbindable,
                        MS_SHARED => MountPropagation::Shared(g.alloc_peer_group_id()),
                        MS_SLAVE => MountPropagation::Private,
                        _ => tg.propagation,
                    };
                }
                return Ok(());
            }
        }

        let vpath = if raw_path.is_empty() {
            if (flags & (AT_EMPTY_PATH as u32)) == 0 {
                return Err(ENOENT);
            }
            if dfd == AT_FDCWD {
                g.cwd.clone()
            } else {
                match &g.fds.get(&dfd).ok_or(EBADF)?.entry {
                    FdEntry::Directory { virtual_path, .. }
                    | FdEntry::RegularFile { virtual_path, .. }
                    | FdEntry::PathOnly { virtual_path, .. }
                    | FdEntry::TmpfsDirectory { virtual_path, .. }
                    | FdEntry::TmpfsFile { virtual_path, .. } => virtual_path.clone(),
                    _ => return Err(EINVAL),
                }
            }
        } else {
            if !raw_path.starts_with('/') && dfd != AT_FDCWD && !g.fds.contains_key(&dfd) {
                return Err(EBADF);
            }
            let nofollow = (flags & (AT_SYMLINK_NOFOLLOW as u32)) != 0;
            g.stat_path_ex(dfd, raw_path, nofollow, proc_snap)?;
            g.normalize_at(dfd, raw_path)?
        };

        let target_mp = g.effective_mount_point(&vpath);
        let recursive = (flags & AT_RECURSIVE) != 0;
        let targets: Vec<PathBuf> = if recursive {
            let mut list: Vec<PathBuf> = g
                .mount_attrs
                .keys()
                .filter(|mp| mp.as_path() == target_mp.as_path() || mp.starts_with(&target_mp))
                .cloned()
                .collect();
            if !list.iter().any(|p| p == &target_mp) {
                list.push(target_mp.clone());
            }
            list
        } else {
            vec![target_mp.clone()]
        };

        for mp in &targets {
            let cur_flags = g.effective_mount_flags(mp);
            let next_flags = apply_mount_setattr_bits(cur_flags, attr_set, attr_clr)?;
            let new_writable = (next_flags & MS_RDONLY) == 0;
            if new_writable && g.is_locked_ro_mount(mp) {
                return Err(EPERM);
            }
            let mid = g
                .mount_attrs
                .get(mp)
                .map(|m| m.mount_id)
                .unwrap_or_else(|| g.alloc_mount_id());
            let prop = g
                .mount_attrs
                .get(mp)
                .map(|m| m.propagation)
                .unwrap_or(MountPropagation::Private);
            g.mount_attrs.insert(
                mp.clone(),
                MountAttrMeta {
                    flags: next_flags,
                    propagation: prop,
                    mount_id: mid,
                },
            );
            let new_writable = (next_flags & MS_RDONLY) == 0;
            if (next_flags & MS_NOSYMFOLLOW) != 0 {
                g.nosymfollow_mounts.insert(mp.clone());
            } else {
                g.nosymfollow_mounts.remove(mp);
            }
            if let Some(m) = g.tmpfs_mounts.get(mp) {
                m.lock().unwrap().writable = new_writable;
            }
            if let Some(b) = g.bind_mounts.iter_mut().find(|b| &b.guest_path == mp) {
                b.writable = new_writable;
            }
        }
        if propagation != 0 {
            g.set_mount_propagation(&target_mp, propagation, recursive);
        }
        g.ro_binds = g
            .bind_mounts
            .iter()
            .filter(|m| !m.writable)
            .map(|m| MountSpec {
                host_path: m.host_path.clone(),
                guest_path: m.guest_path.clone(),
            })
            .collect();
        g.mount_gen = g.mount_gen.wrapping_add(1);
        g.event_bus.notify();
        Ok(())
    }

    pub fn bump_mount_gen(&self) {
        let mut g = self.inner.lock().unwrap();
        g.mount_gen = g.mount_gen.wrapping_add(1);
        g.event_bus.notify();
    }

    pub fn write_append_at_eof(
        &mut self,
        fd: i32,
        data: &[u8],
        update_offset: bool,
    ) -> Result<usize, i32> {
        self.inner
            .lock()
            .unwrap()
            .write_append_at_eof(fd, data, update_offset)
    }

    pub fn fd_copy_info(
        &self,
        fd: i32,
    ) -> Result<(bool, bool, bool, Option<(u64, u64)>, u64), i32> {
        self.inner.lock().unwrap().fd_copy_info(fd)
    }

    pub fn getdents64(&mut self, fd: i32, max_bytes: usize) -> Result<Vec<u8>, i32> {
        self.inner.lock().unwrap().getdents64(fd, max_bytes)
    }

    pub fn mkdirat_as(
        &mut self,
        dirfd: i32,
        raw_path: &str,
        mode: u32,
        umask: u32,
        can_bypass_dac: bool,
    ) -> Result<(), i32> {
        self.inner
            .lock()
            .unwrap()
            .mkdirat_as(dirfd, raw_path, mode, umask, can_bypass_dac)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn chown_path(
        &self,
        dirfd: i32,
        raw_path: &str,
        uid: u32,
        gid: u32,
        nofollow: bool,
        euid: u32,
        egid: u32,
        cap_effective: u64,
        in_uns: bool,
        proc_snap: &ProcSnapshot,
    ) -> Result<(), i32> {
        self.inner.lock().unwrap().chown_path(
            dirfd,
            raw_path,
            uid,
            gid,
            nofollow,
            euid,
            egid,
            cap_effective,
            in_uns,
            proc_snap,
        )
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
        rdev: u64,
        umask: u32,
    ) -> Result<Option<(PathBuf, u32)>, i32> {
        self.inner
            .lock()
            .unwrap()
            .prepare_mknodat(dirfd, raw_path, mode, rdev, umask)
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

    #[allow(clippy::too_many_arguments)]
    pub fn linkat_with_creds(
        &mut self,
        olddirfd: i32,
        old_raw: &str,
        newdirfd: i32,
        new_raw: &str,
        flags: i32,
        euid: u32,
        egid: u32,
        cap_effective: u64,
        groups: &[u32],
    ) -> Result<(), i32> {
        self.inner.lock().unwrap().linkat_with_creds(
            olddirfd,
            old_raw,
            newdirfd,
            new_raw,
            flags,
            euid,
            egid,
            cap_effective,
            groups,
        )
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

    pub fn fd_exists(&self, fd: i32) -> bool {
        self.inner.lock().unwrap().fds.contains_key(&fd)
    }

    pub fn is_socket_fd(&self, fd: i32) -> bool {
        let g = self.inner.lock().unwrap();
        matches!(
            g.fds.get(&fd).map(|s| &s.entry),
            Some(FdEntry::VirtSocket { .. })
                | Some(FdEntry::UnixSocket(_))
                | Some(FdEntry::NetlinkSocket { .. })
        )
    }

    pub fn fcntl_getown_ex(&self, fd: i32) -> Result<(i32, i32), i32> {
        let g = self.inner.lock().unwrap();
        let slot = g.fds.get(&fd).ok_or(EBADF)?;
        Ok((slot.owner_type, slot.owner_pid))
    }

    pub fn fcntl_setown_ex(&self, fd: i32, owner_type: i32, pid: i32) -> Result<(), i32> {
        if !matches!(owner_type, 0..=2) {
            return Err(EINVAL);
        }
        if pid < 0 {
            return Err(EINVAL);
        }
        let mut g = self.inner.lock().unwrap();
        let slot = g.fds.get_mut(&fd).ok_or(EBADF)?;
        slot.owner_type = owner_type;
        slot.owner_pid = pid;
        Ok(())
    }

    /// Execute `splice(2)` between `fd_in` and `fd_out` (at least one must be a pipe).
    #[allow(clippy::too_many_arguments)]
    pub fn set_virtual_domainname(&self, name: &str) {
        self.inner.lock().unwrap().virt.domainname = name.to_string();
    }

    pub fn splice_fds(
        &self,
        fd_in: i32,
        off_in: Option<u64>,
        fd_out: i32,
        off_out: Option<u64>,
        len: usize,
        flags: u32,
        cap_effective: u64,
    ) -> Result<(usize, Option<u64>, Option<u64>), i32> {
        self.splice_fds_interruptible(
            fd_in,
            off_in,
            fd_out,
            off_out,
            len,
            flags,
            cap_effective,
            || false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn splice_fds_interruptible<F: Fn() -> bool>(
        &self,
        fd_in: i32,
        off_in: Option<u64>,
        fd_out: i32,
        off_out: Option<u64>,
        len: usize,
        flags: u32,
        cap_effective: u64,
        should_interrupt: F,
    ) -> Result<(usize, Option<u64>, Option<u64>), i32> {
        const SPLICE_F_NONBLOCK: u32 = 0x02;
        let force_nb = (flags & SPLICE_F_NONBLOCK) != 0;

        let (in_pipe, out_pipe, in_unix, out_unix, in_ino, out_ino, in_nb, out_nb, in_readable, out_writable, out_append, host_backend) = {
            let g = self.inner.lock().unwrap();
            let s_in = g.fds.get(&fd_in).ok_or(EBADF)?;
            let s_out = g.fds.get(&fd_out).ok_or(EBADF)?;
            let in_acc = s_in.status_flags & O_ACCMODE;
            let in_readable = match &s_in.entry {
                FdEntry::PipeWrite(_) | FdEntry::Stdout | FdEntry::Stderr | FdEntry::PathOnly { .. } => false,
                FdEntry::RegularFile { .. } | FdEntry::TmpfsFile { .. } | FdEntry::FuseFile { .. } => {
                    in_acc != O_WRONLY
                }
                _ => true,
            };
            let out_writable = g.fd_is_writable(fd_out);
            let out_append = (s_out.status_flags & O_APPEND) != 0;
            let (in_pipe, in_ino) = match &s_in.entry {
                FdEntry::PipeRead(r) => (Some(r.try_clone()), Some(r.ino())),
                _ => (None, None),
            };
            let (out_pipe, out_ino) = match &s_out.entry {
                FdEntry::PipeWrite(w) => (Some(w.try_clone()), Some(w.ino())),
                _ => (None, None),
            };
            let in_unix = match &s_in.entry {
                FdEntry::UnixSocket(u) if u.is_connected_stream() => Some(u.try_clone()),
                FdEntry::UnixSocket(_) => return Err(EINVAL),
                _ => None,
            };
            let out_unix = match &s_out.entry {
                FdEntry::UnixSocket(u) if u.is_connected_stream() => Some(u.try_clone()),
                FdEntry::UnixSocket(_) => return Err(EINVAL),
                _ => None,
            };
            (
                in_pipe,
                out_pipe,
                in_unix,
                out_unix,
                in_ino,
                out_ino,
                force_nb || (s_in.status_flags & O_NONBLOCK) != 0,
                force_nb || (s_out.status_flags & O_NONBLOCK) != 0,
                in_readable,
                out_writable,
                out_append,
                g.host_lock_backend.clone(),
            )
        };

        if !in_readable || !out_writable {
            return Err(EBADF);
        }
        if in_pipe.is_none() && out_pipe.is_none() {
            return Err(EINVAL);
        }
        if in_ino.is_some() && in_ino == out_ino {
            return Err(EINVAL);
        }
        if out_append && out_pipe.is_none() {
            return Err(EINVAL);
        }
        if (in_pipe.is_some() && off_in.is_some()) || (out_pipe.is_some() && off_out.is_some()) {
            return Err(ESPIPE);
        }
        if len == 0 {
            return Ok((0, off_in, off_out));
        }

        let chunk_len = len.min(64 * 1024);
        let mut buf = vec![0u8; chunk_len];
        let n_read = if let Some(ref r) = in_pipe {
            r.read_interruptible(&mut buf, in_nb, &should_interrupt)?
        } else if let Some(ref u) = in_unix {
            if off_in.is_some() {
                return Err(ESPIPE);
            }
            u.read_interruptible(&mut buf, in_nb, &should_interrupt)?
        } else {
            let mut g = self.inner.lock().unwrap();
            match off_in {
                Some(off) => {
                    let data = g.read_file_at(fd_in, off, chunk_len)?;
                    let n = data.len().min(chunk_len);
                    buf[..n].copy_from_slice(&data[..n]);
                    n
                }
                None => g.read(fd_in, &mut buf).map_err(|e| if e == EISDIR { EINVAL } else { e })?,
            }
        };
        if n_read == 0 {
            return Ok((0, off_in, off_out));
        }

        let n_written = if let Some(ref w) = out_pipe {
            w.write_interruptible_with_backend(
                &buf[..n_read],
                out_nb,
                host_backend.as_ref(),
                &should_interrupt,
            )?
        } else if let Some(ref u) = out_unix {
            if off_out.is_some() {
                return Err(ESPIPE);
            }
            u.write_interruptible(&buf[..n_read], out_nb, &should_interrupt)?
        } else {
            let mut g = self.inner.lock().unwrap();
            match off_out {
                Some(off) => g.write_file_at(fd_out, off, &buf[..n_read])?,
                None => g.write(fd_out, &buf[..n_read], cap_effective)?,
            }
        };

        let new_off_in = off_in.map(|o| o.saturating_add(n_written as u64));
        let new_off_out = off_out.map(|o| o.saturating_add(n_written as u64));
        Ok((n_written, new_off_in, new_off_out))
    }

    /// Execute `tee(2)` duplicating data between two pipes without consuming input.
    pub fn tee_fds(&self, fd_in: i32, fd_out: i32, len: usize, flags: u32) -> Result<usize, i32> {
        const SPLICE_F_NONBLOCK: u32 = 0x02;
        let force_nb = (flags & SPLICE_F_NONBLOCK) != 0;
        let (reader, writer, in_nb, out_nb) = {
            let g = self.inner.lock().unwrap();
            let s_in = g.fds.get(&fd_in).ok_or(EBADF)?;
            let s_out = g.fds.get(&fd_out).ok_or(EBADF)?;
            let r = match &s_in.entry {
                FdEntry::PipeRead(r) => r.try_clone(),
                FdEntry::PipeWrite(_) => return Err(EBADF),
                _ => return Err(EINVAL),
            };
            let w = match &s_out.entry {
                FdEntry::PipeWrite(w) => w.try_clone(),
                FdEntry::PipeRead(_) => return Err(EBADF),
                _ => return Err(EINVAL),
            };
            if r.ino() == w.ino() {
                return Err(EINVAL);
            }
            (
                r,
                w,
                force_nb || (s_in.status_flags & O_NONBLOCK) != 0,
                force_nb || (s_out.status_flags & O_NONBLOCK) != 0,
            )
        };
        if len == 0 {
            return Ok(0);
        }
        let data = reader.peek_bytes(len.min(64 * 1024), in_nb)?;
        if data.is_empty() {
            return Ok(0);
        }
        writer.write(&data, out_nb)
    }

    fn resolve_xattr_key(
        g: &JailedFsCore,
        target: Result<(&str, bool), i32>,
    ) -> Result<(PathBuf, bool), i32> {
        match target {
            Ok((raw_path, nofollow)) => {
                let vpath = g.normalize_at(AT_FDCWD, raw_path)?;
                if let Some((_mp, m, rel)) = g.resolve_tmpfs_mount(&vpath) {
                    let mg = m.lock().unwrap();
                    match mg.nodes.get(&rel) {
                        Some(TmpfsNode::Symlink { .. }) if nofollow => return Ok((vpath, true)),
                        Some(TmpfsNode::Dev { .. }) => return Ok((vpath, true)),
                        Some(_) => return Ok((vpath, false)),
                        None => return Err(ENOENT),
                    }
                }
                if g.virt_devs.contains_key(&vpath) {
                    return Ok((vpath, true));
                }
                let (vp, hp, _) = g.resolve_vpath(&vpath, nofollow)?;
                let meta = if nofollow {
                    std::fs::symlink_metadata(&hp)
                } else {
                    std::fs::metadata(&hp)
                }
                .map_err(|e| errno::from_io_error(&e))?;
                let ft = meta.file_type();
                let is_special = ft.is_symlink()
                    || ft.is_fifo()
                    || ft.is_socket()
                    || ft.is_char_device()
                    || ft.is_block_device();
                Ok((vp, is_special))
            }
            Err(fd) => {
                let slot = g.fds.get(&fd).ok_or(EBADF)?;
                match &slot.entry {
                    FdEntry::RegularFile {
                        virtual_path, file, ..
                    } => {
                        let is_special = file
                            .metadata()
                            .map(|m| {
                                let ft = m.file_type();
                                ft.is_fifo()
                                    || ft.is_socket()
                                    || ft.is_char_device()
                                    || ft.is_block_device()
                            })
                            .unwrap_or(false);
                        Ok((virtual_path.clone(), is_special))
                    }
                    FdEntry::Directory { virtual_path, .. }
                    | FdEntry::TmpfsFile { virtual_path, .. }
                    | FdEntry::TmpfsDirectory { virtual_path, .. }
                    | FdEntry::FuseFile { virtual_path, .. }
                    | FdEntry::FuseDirectory { virtual_path, .. } => {
                        Ok((virtual_path.clone(), false))
                    }
                    FdEntry::VirtualDevNull
                    | FdEntry::VirtualDevZero
                    | FdEntry::VirtualDevFull
                    | FdEntry::VirtualDevUrandom
                    | FdEntry::PipeRead(_)
                    | FdEntry::PipeWrite(_) => Ok((PathBuf::from("/dev/null"), true)),
                    FdEntry::PathOnly { .. } => Err(EBADF),
                    _ => Err(EOPNOTSUPP),
                }
            }
        }
    }

    fn validate_xattr_name(
        name: &str,
        is_special: bool,
        cap_sys_admin: bool,
        is_write: bool,
    ) -> Result<(), i32> {
        if name.is_empty() || name.len() > 255 {
            return Err(ERANGE);
        }
        if let Err(err) = hypercage_safety::XattrName::validate_guest(name) {
            return Err(match err {
                hypercage_safety::SafetyError::ReservedXattr => EPERM,
                _ => EINVAL,
            });
        }
        let Some((ns, suffix)) = name.split_once('.') else {
            return Err(EOPNOTSUPP);
        };
        if suffix.is_empty() {
            return Err(EINVAL);
        }
        match ns {
            "user" => {
                if is_special {
                    return Err(if is_write { EPERM } else { ENODATA });
                }
                Ok(())
            }
            "trusted" => {
                if !cap_sys_admin {
                    return Err(EPERM);
                }
                Ok(())
            }
            "security" | "system" => Ok(()),
            _ => Err(EOPNOTSUPP),
        }
    }

    pub fn xattr_set(
        &self,
        target: Result<(&str, bool), i32>,
        name: &str,
        value: &[u8],
        flags: i32,
        cap_sys_admin: bool,
    ) -> Result<(), i32> {
        if (flags & !(XATTR_CREATE | XATTR_REPLACE)) != 0
            || (flags & (XATTR_CREATE | XATTR_REPLACE)) == (XATTR_CREATE | XATTR_REPLACE)
        {
            return Err(EINVAL);
        }
        if value.len() > 65536 {
            return Err(hypercage_abi::errno::E2BIG);
        }
        let mut g = self.inner.lock().unwrap();
        let (key, is_special) = Self::resolve_xattr_key(&g, target)?;
        Self::validate_xattr_name(name, is_special, cap_sys_admin, true)?;
        let map = g.xattrs.entry(key).or_default();
        let exists = map.contains_key(name);
        if (flags & XATTR_CREATE) != 0 && exists {
            return Err(EEXIST);
        }
        if (flags & XATTR_REPLACE) != 0 && !exists {
            return Err(ENODATA);
        }
        map.insert(name.to_string(), value.to_vec());
        Ok(())
    }

    pub fn xattr_get(
        &self,
        target: Result<(&str, bool), i32>,
        name: &str,
        cap_sys_admin: bool,
    ) -> Result<Vec<u8>, i32> {
        let g = self.inner.lock().unwrap();
        let (key, is_special) = Self::resolve_xattr_key(&g, target)?;
        Self::validate_xattr_name(name, is_special, cap_sys_admin, false)?;
        g.xattrs
            .get(&key)
            .and_then(|m| m.get(name))
            .cloned()
            .ok_or(ENODATA)
    }

    pub fn xattr_list(&self, target: Result<(&str, bool), i32>) -> Result<Vec<u8>, i32> {
        let g = self.inner.lock().unwrap();
        let (key, _) = Self::resolve_xattr_key(&g, target)?;
        let mut out = Vec::new();
        if let Some(map) = g.xattrs.get(&key) {
            for k in map.keys() {
                out.extend_from_slice(k.as_bytes());
                out.push(0);
            }
        }
        Ok(out)
    }

    pub fn xattr_remove(
        &self,
        target: Result<(&str, bool), i32>,
        name: &str,
        cap_sys_admin: bool,
    ) -> Result<(), i32> {
        let mut g = self.inner.lock().unwrap();
        let (key, is_special) = Self::resolve_xattr_key(&g, target)?;
        Self::validate_xattr_name(name, is_special, cap_sys_admin, true)?;
        let removed = g
            .xattrs
            .get_mut(&key)
            .and_then(|m| m.remove(name))
            .is_some();
        if removed {
            Ok(())
        } else {
            Err(ENODATA)
        }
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

    pub fn create_landlock_ruleset_v6(
        &mut self,
        handled_access_fs: u64,
        handled_access_net: u64,
        scoped: u64,
    ) -> Result<i32, i32> {
        self.inner
            .lock()
            .unwrap()
            .create_landlock_ruleset_v6(handled_access_fs, handled_access_net, scoped)
    }

    pub fn check_landlock_ruleset_fd(&self, ruleset_fd: i32) -> Result<(), i32> {
        self.inner
            .lock()
            .unwrap()
            .check_landlock_ruleset_fd(ruleset_fd)
    }

    pub fn set_landlock_scope_registry(
        &mut self,
        registry: Arc<dyn LandlockScopeRegistry>,
        guest_pid: i32,
    ) {
        let mut g = self.inner.lock().unwrap();
        g.landlock_scope_registry = registry;
        g.owner_guest_pid = guest_pid;
        let layers = g.landlock_scope_layers();
        g.landlock_scope_registry
            .register_process_domains(guest_pid, &layers);
    }

    pub fn set_landlock_owner_pid(&mut self, guest_pid: i32) {
        let mut g = self.inner.lock().unwrap();
        g.owner_guest_pid = guest_pid;
        let layers = g.landlock_scope_layers();
        g.landlock_scope_registry
            .register_process_domains(guest_pid, &layers);
    }

    pub fn register_landlock_child_domains(&self, child_guest_pid: i32) {
        let g = self.inner.lock().unwrap();
        let layers = g.landlock_scope_layers();
        g.landlock_scope_registry
            .register_process_domains(child_guest_pid, &layers);
    }

    pub fn unregister_landlock_process(&self, guest_pid: i32) {
        let g = self.inner.lock().unwrap();
        g.landlock_scope_registry.unregister_process(guest_pid);
    }

    pub fn check_landlock_signal(&self, target_pid: i32) -> Result<(), i32> {
        self.inner.lock().unwrap().check_landlock_signal(target_pid)
    }

    pub fn landlock_scope_layers(&self) -> Vec<(u64, u64)> {
        self.inner.lock().unwrap().landlock_scope_layers()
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

    pub fn add_landlock_net_port_rule(
        &mut self,
        ruleset_fd: i32,
        port: u64,
        allowed_access: u64,
    ) -> Result<(), i32> {
        self.inner
            .lock()
            .unwrap()
            .add_landlock_net_port_rule(ruleset_fd, port, allowed_access)
    }

    pub fn check_landlock_exec(&self, vpath: &Path) -> Result<(), i32> {
        self.inner
            .lock()
            .unwrap()
            .check_landlock_resolved(vpath, false, LANDLOCK_ACCESS_FS_EXECUTE)
    }

    pub fn check_landlock_net(&self, port: u16, required_access: u64) -> Result<(), i32> {
        self.inner
            .lock()
            .unwrap()
            .check_landlock_net(port, required_access)
    }

    pub fn check_landlock_ioctl_dev(&self, fd: i32, req: u64) -> Result<(), i32> {
        self.inner
            .lock()
            .unwrap()
            .check_landlock_ioctl_dev(fd, req)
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

    pub fn enforce_landlock_ruleset_v2(
        &mut self,
        ruleset_fd: i32,
    ) -> Result<(u64, u64, bool, Vec<FsPathRule>), i32> {
        self.inner
            .lock()
            .unwrap()
            .enforce_landlock_ruleset_v2(ruleset_fd)
    }

    #[allow(clippy::type_complexity)]
    pub fn enforce_landlock_ruleset_v6(
        &mut self,
        ruleset_fd: i32,
    ) -> Result<(u64, u64, u64, bool, Vec<FsPathRule>), i32> {
        self.inner
            .lock()
            .unwrap()
            .enforce_landlock_ruleset_v6(ruleset_fd)
    }

    pub fn create_userfaultfd(&mut self, cloexec: bool, nonblock: bool) -> Result<i32, i32> {
        let mut core = self.inner.lock().unwrap();
        let uffd = crate::uffd::UserfaultFd::new(Arc::clone(&core.event_bus));
        let mut fd_flags = O_RDWR;
        if cloexec {
            fd_flags |= O_CLOEXEC;
        }
        if nonblock {
            fd_flags |= O_NONBLOCK;
        }
        core.alloc_fd(FdEntry::UserfaultFd(uffd), fd_flags)
    }

    pub fn userfaultfd_get(&self, fd: i32) -> Option<Arc<crate::uffd::UserfaultFd>> {
        let core = self.inner.lock().unwrap();
        match core.fds.get(&fd).map(|s| &s.entry) {
            Some(FdEntry::UserfaultFd(u)) => Some(Arc::clone(u)),
            _ => None,
        }
    }
}

fn seek_cursor(cur: i64, len: i64, offset: i64, whence: i32) -> Result<u64, i32> {
    let target = match whence {
        SEEK_SET => offset,
        SEEK_CUR => cur.checked_add(offset).ok_or(EINVAL)?,
        SEEK_END => len.checked_add(offset).ok_or(EINVAL)?,
        SEEK_DATA => {
            if offset < 0 || offset >= len {
                return Err(ENXIO);
            }
            offset
        }
        SEEK_HOLE => {
            if offset < 0 || offset >= len {
                return Err(ENXIO);
            }
            len
        }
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

/// Kind tag for a guest FD transferred across `posix_spawn("--fork-child")`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ForkFdKind {
    Stdin = 0,
    Stdout = 1,
    Stderr = 2,
    DevNull = 3,
    PipeRead = 4,
    PipeWrite = 5,
    RegularFile = 6,
    UnixStream = 7,
    UnixSeqpacket = 8,
    UnixDgram = 9,
    UnixHostStream = 10,
    UnixHostListener = 11,
    UnixHostDgram = 12,
    MemFd = 13,
    EventFd = 14,
    Epoll = 15,
    Inotify = 16,
    VirtSocket = 17,
    PidFd = 18,
    Directory = 19,
    PathOnly = 20,
    PosixMq = 21,
    PtyMaster = 22,
    PtySlave = 23,
    UnixHostSeqpacket = 24,
    TmpfsFile = 25,
    PtyPendingSlave = 26,
}

impl ForkFdKind {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Stdin),
            1 => Some(Self::Stdout),
            2 => Some(Self::Stderr),
            3 => Some(Self::DevNull),
            4 => Some(Self::PipeRead),
            5 => Some(Self::PipeWrite),
            6 => Some(Self::RegularFile),
            7 => Some(Self::UnixStream),
            8 => Some(Self::UnixSeqpacket),
            9 => Some(Self::UnixDgram),
            10 => Some(Self::UnixHostStream),
            11 => Some(Self::UnixHostListener),
            12 => Some(Self::UnixHostDgram),
            13 => Some(Self::MemFd),
            14 => Some(Self::EventFd),
            15 => Some(Self::Epoll),
            16 => Some(Self::Inotify),
            17 => Some(Self::VirtSocket),
            18 => Some(Self::PidFd),
            19 => Some(Self::Directory),
            20 => Some(Self::PathOnly),
            21 => Some(Self::PosixMq),
            22 => Some(Self::PtyMaster),
            23 => Some(Self::PtySlave),
            24 => Some(Self::UnixHostSeqpacket),
            25 => Some(Self::TmpfsFile),
            26 => Some(Self::PtyPendingSlave),
            _ => None,
        }
    }
}

/// Compute a stable 64-bit FNV-1a hash of a canonicalized host path for cross-process `ETXTBSY`.
pub fn fnv1a_path_hash(path: &Path) -> u64 {
    let canon = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in canon.to_string_lossy().as_bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    if h == 0 { 1 } else { h }
}

/// Serializable bind mount record transferred across Darwin `posix_spawn("--fork-child")`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForkBindMount {
    pub host_path: String,
    pub guest_path: String,
    pub writable: bool,
    pub is_old_root: bool,
}

/// Serializable entry inside an in-memory `tmpfs` mount transferred across Darwin `fork()`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForkTmpfsEntry {
    pub path: String,
    /// `0` = dir, `1` = file, `2` = symlink.
    pub kind: u8,
    pub mode: u32,
    pub data: Vec<u8>,
    pub symlink_target: String,
}

/// Serializable in-memory `tmpfs` mount transferred across Darwin `posix_spawn("--fork-child")`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForkTmpfsMount {
    pub mount_point: String,
    pub writable: bool,
    pub entries: Vec<ForkTmpfsEntry>,
}

/// Serializable descriptor for one open guest FD sent across `posix_spawn("--fork-child")`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForkFdSpec {
    pub guest_fd: i32,
    pub kind: ForkFdKind,
    pub cloexec: bool,
    pub status_flags: i32,
    pub writable: bool,
    pub vpath: String,
    pub hpath: String,
    pub scm_index: Option<u32>,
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

fn host_stat_to_linux_stat(s: &sysfs::HostStat) -> LinuxStat {
    LinuxStat {
        st_dev: s.dev,
        st_ino: s.ino,
        st_nlink: s.nlink,
        st_mode: s.mode,
        st_uid: s.uid,
        st_gid: s.gid,
        pad0: 0,
        st_rdev: s.rdev,
        st_size: s.size as i64,
        st_blksize: s.blksize,
        st_blocks: s.blocks,
        st_atime: s.atime_sec,
        st_atime_nsec: s.atime_nsec,
        st_mtime: s.mtime_sec,
        st_mtime_nsec: s.mtime_nsec,
        st_ctime: s.ctime_sec,
        st_ctime_nsec: s.ctime_nsec,
    }
}

fn system_time_to_host_ts(t: Option<SystemTime>) -> sysfs::HostTimeSpec {
    match t {
        None => sysfs::HostTimeSpec::Omit,
        Some(st) => match st.duration_since(UNIX_EPOCH) {
            Ok(d) => sysfs::HostTimeSpec::Exact {
                sec: d.as_secs() as i64,
                nsec: i64::from(d.subsec_nanos()),
            },
            Err(e) => {
                let d = e.duration();
                let secs = d.as_secs() as i64;
                let nanos = i64::from(d.subsec_nanos());
                if nanos == 0 {
                    sysfs::HostTimeSpec::Exact {
                        sec: -secs,
                        nsec: 0,
                    }
                } else {
                    sysfs::HostTimeSpec::Exact {
                        sec: -secs - 1,
                        nsec: 1_000_000_000 - nanos,
                    }
                }
            }
        },
    }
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

/// Map inherited host `S_IFSOCK` stdio (e.g. Node.js/libuv `socketpair` stdio)
/// to `S_IFIFO` because `FdEntry::{Stdin,Stdout,Stderr}` exposes stream
/// read/write/poll semantics rather than guest socket-table syscalls.
fn normalize_host_stdio_mode(mode: u32) -> u32 {
    if (mode & 0o170000) == 0o140000 {
        0o010000 | (mode & 0o777)
    } else {
        mode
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

    #[test]
    fn host_stdio_socketpair_mode_maps_to_fifo() {
        assert_eq!(normalize_host_stdio_mode(0o140777), 0o010777);
        assert_eq!(normalize_host_stdio_mode(0o140600), 0o010600);
        assert_eq!(normalize_host_stdio_mode(0o010600), 0o010600);
        assert_eq!(normalize_host_stdio_mode(0o020620), 0o020620);
        assert_eq!(normalize_host_stdio_mode(0o100644), 0o100644);
    }
}
