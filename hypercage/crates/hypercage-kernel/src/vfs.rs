//! Safe canonical jailed/transparent VFS (`JailedFs`), virtual FD table,
//! Rust-synthesized `/proc`/`/sys`/`/dev` overlay, and stacked virtual Landlock enforcement.

use std::any::Any;
use std::collections::{BTreeMap, VecDeque};
use std::fs::{DirBuilder, File, FileTimes, Metadata, OpenOptions, Permissions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{
    DirBuilderExt, FileExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt,
};
use std::os::unix::io::{AsRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use hypercage_abi::errno::{
    self, EACCES, EAGAIN, EBADF, EBUSY, EEXIST, EFBIG, EINVAL, EISDIR, ELOOP, EMFILE, ENODATA,
    ENOENT, ENOSPC, ENOSYS, ENOTDIR, ENOTEMPTY, ENOTSOCK, ENOTTY, ENXIO, EOPNOTSUPP, EPERM, ERANGE,
    EROFS, ESPIPE, EXDEV,
};
use hypercage_abi::ratchet::FsPathRule;
use hypercage_abi::structs::{LinuxFlock, LinuxItimerspec, LinuxStat, LinuxStatfs};
use hypercage_abi::HostFileLockBackend;
use hypercage_abi::syscall::{
    AT_EMPTY_PATH, AT_FDCWD, AT_REMOVEDIR, AT_SYMLINK_FOLLOW, AT_SYMLINK_NOFOLLOW,
    CLOSE_RANGE_CLOEXEC, CLOSE_RANGE_UNSHARE, DN_ACCESS, DN_ATTRIB, DN_CREATE, DN_DELETE,
    DN_MODIFY, DN_MULTISHOT, DN_RENAME, EFD_CLOEXEC, EFD_NONBLOCK, EFD_SEMAPHORE,
    EPOLL_CLOEXEC, EPOLL_CTL_ADD, EPOLL_CTL_DEL, EPOLL_CTL_MOD, EXT4_SUPER_MAGIC, FALLOC_FL_KEEP_SIZE,
    FALLOC_FL_PUNCH_HOLE, FALLOC_FL_ZERO_RANGE, FD_CLOEXEC, F_ADD_SEALS, F_CREATED_QUERY,
    F_DUPFD, F_DUPFD_CLOEXEC, F_GETFD, F_GETFL, F_GETLEASE, F_GETLK, F_GETOWN, F_GETSIG,
    F_GET_SEALS, F_NOTIFY, F_OFD_GETLK, F_OFD_SETLK, F_OFD_SETLKW, F_RDLCK, F_SEAL_FUTURE_WRITE,
    F_SEAL_GROW, F_SEAL_SEAL, F_SEAL_SHRINK, F_SEAL_WRITE, F_SETFD, F_SETFL, F_SETLEASE, F_SETLK,
    F_SETLKW, F_SETOWN, F_SETSIG, F_UNLCK,
    F_WRLCK, IN_ACCESS, IN_ATTRIB, IN_CLOEXEC, IN_CLOSE_NOWRITE, IN_CLOSE_WRITE, IN_CREATE,
    IN_DELETE, IN_DELETE_SELF, IN_DONT_FOLLOW, IN_ISDIR, IN_MODIFY, IN_MOVED_FROM, IN_MOVED_TO,
    IN_MOVE_SELF, IN_NONBLOCK, IN_ONLYDIR, IN_OPEN, LANDLOCK_ACCESS_FS_ALL_READ,
    LANDLOCK_ACCESS_FS_ALL_WRITE, LANDLOCK_ACCESS_FS_EXECUTE, LANDLOCK_ACCESS_FS_MAKE_DIR,
    LANDLOCK_ACCESS_FS_MAKE_FIFO, LANDLOCK_ACCESS_FS_MAKE_REG, LANDLOCK_ACCESS_FS_MAKE_SYM,
    LANDLOCK_ACCESS_FS_READ_DIR, LANDLOCK_ACCESS_FS_READ_FILE, LANDLOCK_ACCESS_FS_REMOVE_DIR,
    LANDLOCK_ACCESS_FS_REMOVE_FILE, LANDLOCK_ACCESS_FS_TRUNCATE, LANDLOCK_ACCESS_FS_WRITE_FILE,
    LOCK_EX, LOCK_NB, LOCK_SH, LOCK_UN, MFD_ALLOW_SEALING, MFD_CLOEXEC, MFD_EXEC, MFD_NOEXEC_SEAL,
    MS_BIND, MS_MOVE, MS_PRIVATE, MS_RDONLY, MS_REMOUNT, MS_SHARED, MS_SLAVE, MS_UNBINDABLE,
    O_ACCMODE, O_APPEND, O_CLOEXEC, O_CREAT, O_DIRECTORY,
    O_EXCL, O_NOFOLLOW, O_NONBLOCK, O_PATH, O_RDONLY, O_RDWR, O_TRUNC, O_WRONLY, PIDFD_NONBLOCK,
    POLLIN, POLLOUT, PROC_SUPER_MAGIC, RENAME_EXCHANGE, RENAME_NOREPLACE, RENAME_WHITEOUT,
    RESOLVE_BENEATH, RESOLVE_CACHED, RESOLVE_IN_ROOT, RESOLVE_NO_MAGICLINKS, RESOLVE_NO_SYMLINKS,
    RESOLVE_NO_XDEV, R_OK, ST_RDONLY, SYSFS_MAGIC, S_IFBLK, S_IFCHR, S_IFIFO, S_IFMT, S_IFREG,
    SEEK_CUR, SEEK_DATA, SEEK_END, SEEK_HOLE, SEEK_SET, SFD_CLOEXEC, SFD_NONBLOCK, TFD_CLOEXEC,
    TFD_NONBLOCK,
    TMPFS_MAGIC, W_OK, XATTR_CREATE, XATTR_REPLACE, X_OK,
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
    create_pipe_pair, create_unix_socketpair_typed, EpollInstance, EventFd, InotifyInstance, PidFd,
    PipeReader, PipeWriter, SignalFd, TimerFd, UnixSocketEnd,
};
use crate::net::VirtNetContext;
use crate::sync::{EventBus, SignalState};
use crate::virtfs::{
    lookup_virtual_path, stat_for_virtual_target, ProcSnapshot, ProcWritableKind, UserNsState,
    VirtualCharDevice, VirtualDeviceFactory, VirtualFsState, VirtualTarget,
};

const FUSE_INIT_WAIT_TIMEOUT: Duration = Duration::from_secs(5);

const MAX_FDS: i32 = 4096;

/// Additional read-only bind mount visible inside the sandbox.
#[derive(Debug, Clone)]
pub struct MountSpec {
    pub host_path: PathBuf,
    pub guest_path: PathBuf,
}

#[derive(Debug, Clone)]
struct BindMount {
    host_path: PathBuf,
    guest_path: PathBuf,
    writable: bool,
    is_old_root: bool,
}

/// Ephemeral in-memory tmpfs directory created under `/dev/shm` for `--tmpfs <path>`
/// mounts so forked container children share one writable in-memory tmpfs even under
/// `--ro-root --sandbox --drop-caps --seccomp-vmm`. Cleaned up only by the creator PID.
#[derive(Debug)]
struct EphemeralTmpfsDir {
    path: PathBuf,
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
    next_ino: u64,
    dev_id: u64,
    nodes: BTreeMap<PathBuf, TmpfsNode>,
}

impl TmpfsMount {
    fn new(writable: bool) -> Self {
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
            next_ino: 2,
            dev_id,
            nodes,
        }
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
    pending_slave: Option<UnixSocketEnd>,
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
    },
    VirtualDevNull,
    VirtualDevZero,
    VirtualDevUrandom,
    VirtualDevFull,
    VirtualDevLoopControl,
    VirtualDevLoop(u8),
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
}

struct FdSlot {
    entry: FdEntry,
    cloexec: bool,
    status_flags: i32,
    created: bool,
    lease: i16,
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
            } => FdEntry::VirtualDirectory {
                virtual_path: virtual_path.clone(),
                entries: entries.clone(),
                cursor: *cursor,
            },
            FdEntry::VirtualDevNull => FdEntry::VirtualDevNull,
            FdEntry::VirtualDevZero => FdEntry::VirtualDevZero,
            FdEntry::VirtualDevUrandom => FdEntry::VirtualDevUrandom,
            FdEntry::VirtualDevFull => FdEntry::VirtualDevFull,
            FdEntry::VirtualDevLoopControl => FdEntry::VirtualDevLoopControl,
            FdEntry::VirtualDevLoop(idx) => FdEntry::VirtualDevLoop(*idx),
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
                has_other = list.iter().any(|l| l.owner_id != owner_id);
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

pub(crate) struct JailedFsCore {
    root_dir: PathBuf,
    root_owner_uid: Option<u32>,
    root_owner_gid: Option<u32>,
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
    xattrs: BTreeMap<PathBuf, BTreeMap<String, Vec<u8>>>,
    host_lock_backend: Option<Arc<dyn HostFileLockBackend>>,
    vm_lock_owner_id: u64,
    has_posix_locks: bool,
    virt_owners: BTreeMap<PathBuf, (u32, u32)>,
    virt_modes: BTreeMap<PathBuf, u32>,
    virt_devs: BTreeMap<PathBuf, (u32, u64)>,
    punched_holes: BTreeMap<PathBuf, Vec<(u64, u64)>>,
    mount_gen: u64,
    inotify_forward: Option<Arc<dyn Fn(&str, u32, u32) + Send + Sync>>,
    /// When the current binary was executed from a sealed `memfd` (`crun`/`runc` self-clone),
    /// remember its seal mask and bytes so `open("/proc/self/exe")` returns a sealed `MemFd`.
    exec_memfd: Option<(u32, Arc<Mutex<Vec<u8>>>)>,
    /// Canonical host paths of currently executing binaries (for Linux `ETXTBSY` enforcement).
    active_exec_paths: std::collections::BTreeSet<PathBuf>,
    /// Synthetic file handle table for `name_to_handle_at` / `open_by_handle_at`.
    file_handles: BTreeMap<u64, PathBuf>,
    next_file_handle_id: u64,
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
        let mut bind_mounts = Vec::with_capacity(ro_binds.len());
        for b in ro_binds {
            let hp = std::fs::canonicalize(&b.host_path)?;
            let gp = normalize_virtual_path(Path::new("/"), &b.guest_path);
            canonical_binds.push(MountSpec {
                host_path: hp.clone(),
                guest_path: gp.clone(),
            });
            bind_mounts.push(BindMount {
                host_path: hp,
                guest_path: gp,
                writable: false,
                is_old_root: false,
            });
        }

        // On macOS hosts `/dev/shm` does not exist natively. In transparent mode, auto-back
        // `/dev/shm` with a shared host directory under `/tmp/.hypercage-shm` so POSIX
        // `sem_open` / `shm_open` (e.g. Python `multiprocessing.Queue`) work across forks.
        #[cfg(target_os = "macos")]
        if canonical_root == Path::new("/")
            && !Path::new("/dev/shm").is_dir()
            && !bind_mounts.iter().any(|b| b.guest_path == Path::new("/dev/shm"))
        {
            let host_shm = PathBuf::from("/tmp/.hypercage-shm");
            let _ = DirBuilder::new().mode(0o700).recursive(true).create(&host_shm);
            if let Ok(canon_shm) = std::fs::canonicalize(&host_shm) {
                bind_mounts.push(BindMount {
                    host_path: canon_shm,
                    guest_path: PathBuf::from("/dev/shm"),
                    writable: true,
                    is_old_root: false,
                });
            }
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
        Ok(Self {
            root_dir: canonical_root,
            root_owner_uid,
            root_owner_gid,
            root_writable,
            ro_binds: canonical_binds,
            bind_mounts,
            tmpfs_mounts: BTreeMap::new(),
            overlay_mounts: BTreeMap::new(),
            shared_tmpfs_paths: Vec::new(),
            ephemeral_dirs: Vec::new(),
            virtual_mounts: BTreeMap::new(),
            virtual_overlay_disabled: false,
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
            xattrs: BTreeMap::new(),
            host_lock_backend: None,
            vm_lock_owner_id: InProcessPosixLockTable::next_owner_id(),
            has_posix_locks: false,
            virt_owners: BTreeMap::new(),
            virt_modes: BTreeMap::new(),
            virt_devs: BTreeMap::new(),
            punched_holes: BTreeMap::new(),
            mount_gen: 0,
            inotify_forward: None,
            exec_memfd: None,
            active_exec_paths: std::collections::BTreeSet::new(),
            file_handles: BTreeMap::new(),
            next_file_handle_id: 1,
            epoll_exclusive_claimed: BTreeMap::new(),
            shared_fs_peer: None,
            parent_fork_ofd_ids: BTreeMap::new(),
            pending_dnotify: Vec::new(),
            host_stdio_modes,
            ptys: BTreeMap::new(),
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
        let target_exists = self
            .resolve_vpath(vpath, true)
            .map(|(_, hp, _)| hp.symlink_metadata().is_ok())
            .unwrap_or(true);
        self.inotify_instances.retain(|w| {
            if let Some(inst) = w.upgrade() {
                inst.emit_with_exists(vpath, mask, cookie, target_exists);
                true
            } else {
                false
            }
        });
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
                } else {
                    let (_base, cand, _w) = self.map_vpath_to_host_mount(&cur);
                    if let Ok(meta) = std::fs::symlink_metadata(&cand) {
                        if meta.file_type().is_symlink() {
                            if is_last && nofollow_leaf {
                                if no_symlinks {
                                    return Err(ELOOP);
                                }
                                continue;
                            }
                            if let Ok(link) = std::fs::read_link(&cand) {
                                sym_target = Some((link.to_string_lossy().into_owned(), false));
                            }
                        }
                    }
                }
            }

            if let Some((target_str, _)) = sym_target {
                if no_symlinks {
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
            | Some(FdEntry::FuseDirectory { virtual_path, .. })
            | Some(FdEntry::TmpfsDirectory { virtual_path, .. }) => Ok(virtual_path.clone()),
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
        // When jailed or when custom mounts are active, perform component-by-component
        // virtual symlink resolution so absolute symlinks inside a container rootfs
        // resolve relative to guest `/` (and can cross into `--ro-bind` mounts), and
        // `..` escape symlinks clamp cleanly at guest `/` instead of hitting host `/`.
        let effective_vpath = if self.root_dir != Path::new("/")
            || !self.bind_mounts.is_empty()
            || !self.tmpfs_mounts.is_empty()
        {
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

        let (jail_host_base, candidate, writable) = self.map_vpath_to_host_mount(&effective_vpath);

        // If a portal path was explicitly granted by CapabilityPolicy in jailed mode
        // and does not exist inside the jail root, forward to the matching host portal path.
        if !candidate.exists()
            && self.capability_policy.enforce_portals
            && self.capability_policy.classify_portal_path(&effective_vpath).is_some()
            && self.root_dir != Path::new("/")
            && effective_vpath.exists()
        {
            return Ok((effective_vpath.clone(), effective_vpath, true));
        }

        if nofollow_leaf {
            if candidate == jail_host_base {
                return Ok((effective_vpath, candidate, writable));
            }
            if let Some(parent) = candidate.parent() {
                if parent.exists() {
                    let canon_parent =
                        std::fs::canonicalize(parent).map_err(|e| errno::from_io_error(&e))?;
                    if !canon_parent.starts_with(jail_host_base) {
                        return Err(EACCES);
                    }
                    if let Some(name) = candidate.file_name() {
                        return Ok((effective_vpath, canon_parent.join(name), writable));
                    }
                }
            }
            return Ok((effective_vpath, candidate, writable));
        }

        // Defense-in-depth: verify final host canonical path never escapes `jail_host_base`.
        if candidate.exists() {
            let canon = std::fs::canonicalize(&candidate).map_err(|e| errno::from_io_error(&e))?;
            if !canon.starts_with(jail_host_base) {
                return Err(EACCES);
            }
            return Ok((effective_vpath, canon, writable));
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
                    return Ok((effective_vpath, canon_parent.join(name), writable));
                }
            }
        }
        Ok((effective_vpath, candidate, writable))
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
        let nofollow = (flags & O_NOFOLLOW) != 0;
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
        let allow_virt =
            !self.virtual_overlay_disabled || self.is_open_virtual_dirfd(dirfd, raw_path);
        self.open_resolved_vpath(vpath, flags, mode, umask, proc_snap, allow_virt)
    }

    fn open_resolved_vpath(
        &mut self,
        vpath: PathBuf,
        flags: i32,
        mode: u32,
        umask: u32,
        proc_snap: &ProcSnapshot,
        allow_virt: bool,
    ) -> Result<i32, i32> {
        let acc = flags & O_ACCMODE;
        let wants_write = acc == O_WRONLY || acc == O_RDWR;

        // Check Rust-synthesized `/proc`, `/sys`, `/dev` overlay first!
        if allow_virt {
            if let Some(vtarget) = lookup_virtual_path(&vpath, proc_snap, &self.virt) {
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
        let overlay_resolved = if let Some((_mp, ovl_arc, rel)) = self.resolve_overlay_mount(&vpath)
        {
            let mut ovl = ovl_arc.lock().unwrap();
            let wants_mut = wants_write || (flags & O_CREAT) != 0 || (flags & O_TRUNC) != 0;
            let resolved_path = if rel.is_empty() {
                ovl.upperdir.clone()
            } else if wants_mut {
                match ovl.copy_up(&rel) {
                    Ok(p) => p,
                    Err(ENOENT) if (flags & O_CREAT) != 0 => {
                        let p = ovl.upperdir.join(&rel);
                        if let Some(parent) = p.parent() {
                            let _ = std::fs::create_dir_all(parent);
                        }
                        p
                    }
                    Err(e) => return Err(e),
                }
            } else {
                ovl.resolve_read(&rel)?.0
            };
            Some((vpath.clone(), resolved_path, true))
        } else {
            None
        };

        let nofollow = (flags & O_NOFOLLOW) != 0;
        let (vpath, host_path, mount_writable) = match overlay_resolved {
            Some(triple) => triple,
            None => self.resolve_vpath(&vpath, nofollow)?,
        };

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
        const O_TMPFILE_MASK: i32 = 0o2020_0000;
        let is_tmpfile = (flags & O_TMPFILE_MASK) == O_TMPFILE_MASK;

        let is_dir_existing = std::fs::metadata(&host_path)
            .map(|m| m.is_dir())
            .unwrap_or(false);

        if is_tmpfile {
            if !wants_write || wants_create {
                return Err(EINVAL);
            }
            if !is_dir_existing {
                return Err(if host_path.exists() { ENOTDIR } else { ENOENT });
            }
            if !mount_writable {
                return Err(EROFS);
            }
            self.check_landlock(&vpath, LANDLOCK_ACCESS_FS_MAKE_REG | LANDLOCK_ACCESS_FS_WRITE_FILE)?;
            static NEXT_O_TMPFILE: AtomicU64 = AtomicU64::new(1);
            let seq = NEXT_O_TMPFILE.fetch_add(1, Ordering::Relaxed);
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

        if is_dir_existing || (flags & O_DIRECTORY) != 0 {
            if !is_dir_existing {
                return Err(if host_path.exists() { ENOTDIR } else { ENOENT });
            }
            if wants_write {
                return Err(EISDIR);
            }
            let can_bypass_dac =
                proc_snap.euid == 0 || (proc_snap.cap_effective & (1u64 << 1)) != 0;
            if !can_bypass_dac {
                if let Ok(meta) = std::fs::metadata(&host_path) {
                    let (owner_uid, owner_gid) = self
                        .virt_owners
                        .get(&vpath)
                        .copied()
                        .unwrap_or_else(|| {
                            let u = if self.root_owner_uid == Some(meta.uid()) {
                                proc_snap.uid
                            } else {
                                meta.uid()
                            };
                            let g = if self.root_owner_gid == Some(meta.gid()) {
                                proc_snap.gid
                            } else {
                                meta.gid()
                            };
                            (u, g)
                        });
                    let mode = self
                        .virt_modes
                        .get(&vpath)
                        .copied()
                        .unwrap_or_else(|| meta.mode());
                    let allowed = if proc_snap.euid == owner_uid {
                        (mode & 0o400) != 0
                    } else if proc_snap.egid == owner_gid || proc_snap.groups.contains(&owner_gid) {
                        (mode & 0o040) != 0
                    } else {
                        (mode & 0o004) != 0
                    };
                    if !allowed {
                        return Err(EACCES);
                    }
                }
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
        if wants_write {
            let canon = std::fs::canonicalize(&host_path).unwrap_or_else(|_| host_path.clone());
            if self.active_exec_paths.contains(&canon) {
                return Err(hypercage_abi::errno::ETXTBSY);
            }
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
            #[cfg(target_os = "macos")]
            const HOST_O_NONBLOCK: i32 = 0x0004;
            #[cfg(not(target_os = "macos"))]
            const HOST_O_NONBLOCK: i32 = O_NONBLOCK;
            let mut ro_opts = OpenOptions::new();
            ro_opts.read(true);
            if (flags & O_NONBLOCK) != 0 {
                ro_opts.custom_flags(HOST_O_NONBLOCK);
            }
            ro_opts.open(&host_path).map_err(|e| errno::from_io_error(&e))?
        } else {
            #[cfg(target_os = "macos")]
            const HOST_O_NONBLOCK: i32 = 0x0004;
            #[cfg(not(target_os = "macos"))]
            const HOST_O_NONBLOCK: i32 = O_NONBLOCK;
            #[cfg(target_os = "macos")]
            const HOST_O_TRUNC: i32 = 0x0400;
            #[cfg(not(target_os = "macos"))]
            const HOST_O_TRUNC: i32 = O_TRUNC;
            let mut opts = OpenOptions::new();
            opts.read(acc == O_RDONLY || acc == O_RDWR);
            opts.write(wants_write);
            let wants_append = (flags & O_APPEND) != 0;
            let mut custom = 0i32;
            if (flags & O_NONBLOCK) != 0 {
                custom |= HOST_O_NONBLOCK;
            }
            if wants_append {
                opts.append(true);
                if wants_trunc {
                    // Rust stdlib `OpenOptions` rejects `.append(true).truncate(true)` with
                    // `InvalidInput`; pass host `O_TRUNC` via `custom_flags` instead.
                    custom |= HOST_O_TRUNC;
                }
            } else {
                opts.truncate(wants_trunc);
            }
            if custom != 0 {
                opts.custom_flags(custom);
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
            let (euid, egid) = {
                let u = self.virt.user_ns.lock().unwrap();
                (u.euid, u.egid)
            };
            self.virt_owners.insert(vpath.clone(), (euid, egid));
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
        let nofollow = (flags & O_NOFOLLOW) != 0;

        let mut created_now = false;
        const O_TMPFILE_MASK: i32 = 0o2020_0000;
        let is_tmpfile = (flags & O_TMPFILE_MASK) == O_TMPFILE_MASK;
        let entry = {
            let mut m = mount.lock().unwrap();
            let exists_kind = match m.nodes.get(&rel) {
                Some(TmpfsNode::Dir { .. }) => Some(0u8),
                Some(TmpfsNode::File { .. }) => Some(1u8),
                Some(TmpfsNode::Symlink { .. }) => Some(2u8),
                Some(TmpfsNode::Dev { .. }) => Some(3u8),
                None => None,
            };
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
                return Err(ENXIO);
            }
            if exists_kind == Some(0) || (flags & O_DIRECTORY) != 0 {
                if exists_kind != Some(0) {
                    return Err(if exists_kind.is_some() { ENOTDIR } else { ENOENT });
                }
                if wants_write {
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
                let (file_ino, data_arc) = match m.nodes.get(&rel) {
                    Some(TmpfsNode::File { ino, data, .. }) => {
                        if wants_create && (flags & O_EXCL) != 0 {
                            return Err(EEXIST);
                        }
                        if wants_trunc && wants_write {
                            data.lock().unwrap().clear();
                        }
                        (*ino, Arc::clone(data))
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
                        m.nodes.insert(
                            rel.clone(),
                            TmpfsNode::File {
                                ino,
                                data: Arc::clone(&data),
                                mode: (mode & 0o7777) & !umask,
                                atime: now,
                                mtime: now,
                            },
                        );
                        created_now = true;
                        (ino, data)
                    }
                };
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
        let nofollow = (flags & O_NOFOLLOW) != 0 || no_symlinks;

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
                if let (Ok((_, base_hp, _)), Ok((_, tgt_hp, _))) = (
                    self.resolve_vpath(&base_dir, false),
                    self.resolve_vpath(&vpath, nofollow),
                ) {
                    if let (Ok(bm), Ok(tm)) =
                        (std::fs::metadata(&base_hp), std::fs::metadata(&tgt_hp))
                    {
                        if bm.dev() != tm.dev() {
                            return Err(EXDEV);
                        }
                    }
                }
            }
        }

        let eff_flags = if no_symlinks { flags | O_NOFOLLOW } else { flags };
        let allow_virt =
            !self.virtual_overlay_disabled || self.is_open_virtual_dirfd(dirfd, raw_path);
        self.open_resolved_vpath(vpath, eff_flags, mode, umask, proc_snap, allow_virt)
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
                    if (flags & O_APPEND) != 0 {
                        opts.append(true);
                        if wants_trunc {
                            opts.custom_flags(O_TRUNC);
                        }
                    } else if wants_trunc {
                        opts.truncate(true);
                    }
                    let file = opts.open(&host_path).map_err(|e| errno::from_io_error(&e))?;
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
            VirtualTarget::WritableProc(kind) => {
                if (flags & O_DIRECTORY) != 0 {
                    return Err(ENOTDIR);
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
                        pending_slave: Some(slave_end),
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
                    let end = if let Some(s) = entry.pending_slave.take() {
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
                            pending_slave: None,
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
        let mut accessed_path: Option<PathBuf> = None;
        let res = {
            let slot = self.fds.get_mut(&fd).ok_or(EBADF)?;
            let is_noatime = (slot.status_flags & 0o100_0000) != 0;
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
                if !mount.lock().unwrap().writable {
                    return Err(EROFS);
                }
                let mut g = mem_buf.lock().unwrap();
                if *append {
                    *offset = g.len() as u64;
                }
                let start = *offset as usize;
                let end = start.saturating_add(data.len());
                if end > g.len() {
                    g.resize(end, 0);
                }
                g[start..end].copy_from_slice(data);
                *offset = end as u64;
                drop(g);
                if let Some(TmpfsNode::File { mtime, .. }) =
                    mount.lock().unwrap().nodes.get_mut(rel_path)
                {
                    *mtime = SystemTime::now();
                }
                if !data.is_empty() {
                    modified_path = Some(virtual_path.clone());
                }
                Ok(data.len())
            }
            FdEntry::VirtualDevNull
            | FdEntry::VirtualDevZero
            | FdEntry::VirtualDevUrandom
            | FdEntry::VirtualDevLoopControl
            | FdEntry::VirtualDevLoop(_) => Ok(data.len()),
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
            _ => None,
        };
        match &mut self.fds.get_mut(&fd).ok_or(EBADF)?.entry {
            FdEntry::RegularFile { file, .. } => {
                if is_data_hole {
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
                let new_pos = seek_cursor(*cur as i64, len, offset, whence)?;
                *cur = new_pos;
                Ok(new_pos)
            }
            FdEntry::VirtualDevNull
            | FdEntry::VirtualDevZero
            | FdEntry::VirtualDevUrandom
            | FdEntry::VirtualDevFull
            | FdEntry::VirtualDevLoopControl
            | FdEntry::VirtualDevLoop(_)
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
            | FdEntry::Epoll(_)
            | FdEntry::PidFd(_) => Err(ESPIPE),
            _ => Err(EBADF),
        }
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
                data: mem_buf,
                writable,
                append,
                ..
            } => {
                if !*writable {
                    return Err(EBADF);
                }
                if !mount.lock().unwrap().writable {
                    return Err(EROFS);
                }
                let mut g = mem_buf.lock().unwrap();
                let start = if *append || force_append {
                    g.len()
                } else {
                    offset as usize
                };
                let end = start.saturating_add(data.len());
                if end > g.len() {
                    g.resize(end, 0);
                }
                g[start..end].copy_from_slice(data);
                drop(g);
                if let Some(TmpfsNode::File { mtime, .. }) =
                    mount.lock().unwrap().nodes.get_mut(rel_path)
                {
                    *mtime = SystemTime::now();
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
                if let Some(&(u, g)) = self.virt_owners.get(virtual_path) {
                    st.st_uid = u;
                    st.st_gid = g;
                }
                if let Some(holes) = self.punched_holes.get(host_path) {
                    let hole_bytes: u64 = holes.iter().map(|&(s, e)| e.saturating_sub(s)).sum();
                    let hole_blocks = (hole_bytes / 512) as i64;
                    st.st_blocks = st.st_blocks.saturating_sub(hole_blocks);
                }
                Ok(st)
            }
            FdEntry::Directory {
                host_path,
                virtual_path,
                ..
            } => {
                let meta = std::fs::metadata(host_path).map_err(|e| errno::from_io_error(&e))?;
                let mut st = meta_to_linux_stat(&meta);
                if let Some(&(u, g)) = self.virt_owners.get(virtual_path) {
                    st.st_uid = u;
                    st.st_gid = g;
                }
                Ok(st)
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
                    ProcWritableKind::UidMap => 130,
                    ProcWritableKind::GidMap => 131,
                    ProcWritableKind::Setgroups => 132,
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
            FdEntry::VirtualDirectory { entries, .. } => {
                let subdirs = entries
                    .iter()
                    .filter(|(_, d_type, name)| *d_type == 4 && name != "." && name != "..")
                    .count() as u64;
                Ok(LinuxStat {
                    st_dev: 4,
                    st_ino: 100,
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
                ino,
                data,
                ..
            } => {
                let m = mount.lock().unwrap();
                match m.stat_node(rel_path) {
                    Ok(st) => Ok(st),
                    Err(ENOENT) => {
                        let size = data.lock().unwrap().len() as u64;
                        Ok(LinuxStat {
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

        if let Some((_mp, mount, rel)) = self.resolve_tmpfs_mount(&vpath) {
            return mount.lock().unwrap().stat_node(&rel);
        }

        if let Some(&(mode, rdev)) = self.virt_devs.get(&vpath) {
            return Ok(LinuxStat {
                st_dev: 99,
                st_ino: 900_000,
                st_nlink: 1,
                st_mode: mode,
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

        let (norm_vpath, host_path, _) = self.resolve_vpath(&vpath, nofollow)?;
        let meta = if nofollow {
            std::fs::symlink_metadata(&host_path)
        } else {
            std::fs::metadata(&host_path)
        }
        .map_err(|e| errno::from_io_error(&e))?;
        let mut st = meta_to_linux_stat(&meta);
        if let Some(&(u, g)) = self.virt_owners.get(&norm_vpath).or_else(|| self.virt_owners.get(&vpath)) {
            st.st_uid = u;
            st.st_gid = g;
        } else {
            if self.root_owner_uid == Some(st.st_uid) {
                st.st_uid = proc_snap.uid;
            }
            if self.root_owner_gid == Some(st.st_gid) {
                st.st_gid = proc_snap.gid;
            }
        }
        if let Some(&vm) = self.virt_modes.get(&norm_vpath).or_else(|| self.virt_modes.get(&vpath)) {
            st.st_mode = (st.st_mode & S_IFMT) | (vm & 0o7777);
        }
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
        let has_cap_chown = euid == 0 || (cap_effective & 1) != 0 || in_uns;
        let can_bypass_dac = euid == 0 || (cap_effective & (1u64 << 1)) != 0 || in_uns;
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
        if let Some((_mp, mount, _rel)) = self.resolve_tmpfs_mount(&vpath) {
            if !mount.lock().unwrap().writable {
                return Err(EROFS);
            }
        } else if let Ok((_vp, _hp, writable)) = self.resolve_vpath(&vpath, nofollow) {
            if !writable {
                return Err(EROFS);
            }
        }
        if !can_bypass_dac {
            if let Ok((_, hp, _)) = self.resolve_vpath(&vpath, nofollow) {
                if let Some(parent) = hp.parent() {
                    if let Ok(pmeta) = std::fs::metadata(parent) {
                        let parent_vp = vpath.parent().unwrap_or(Path::new("/"));
                        let dir_uid = self
                            .virt_owners
                            .get(parent_vp)
                            .map(|&(u, _)| u)
                            .unwrap_or_else(|| {
                                if self.root_owner_uid == Some(pmeta.uid()) {
                                    proc_snap.uid
                                } else {
                                    pmeta.uid()
                                }
                            });
                        let need_bit = if euid == dir_uid { 0o100 } else { 0o001 };
                        if (pmeta.mode() & need_bit) == 0 {
                            return Err(EACCES);
                        }
                    }
                }
            }
        }
        if !has_cap_chown {
            self.check_chown_allowed(uid, gid, euid, egid)?;
        }
        let new_uid = if uid == u32::MAX { st.st_uid } else { uid };
        let new_gid = if gid == u32::MAX { st.st_gid } else { gid };
        self.virt_owners.insert(vpath, (new_uid, new_gid));
        Ok(())
    }

    pub fn statfs_path(
        &self,
        dirfd: i32,
        raw_path: &str,
        proc_snap: &ProcSnapshot,
    ) -> Result<LinuxStatfs, i32> {
        let vpath = self.normalize_at(dirfd, raw_path)?;
        if self.shared_tmpfs_paths.iter().any(|mp| vpath.starts_with(mp)) {
            let mut sfs = LinuxStatfs::hypercage_default();
            sfs.f_type = TMPFS_MAGIC;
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
        Ok(sfs)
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
                FdEntry::PathOnly { host_path, .. } => {
                    let link =
                        std::fs::read_link(host_path).map_err(|e| errno::from_io_error(&e))?;
                    Ok(link.to_string_lossy().into_owned())
                }
                _ => Err(EINVAL),
            };
        }
        let vpath = self.normalize_at(dirfd, raw_path)?;
        if let Some(vt) = self.lookup_virtual_for(dirfd, raw_path, &vpath, proc_snap) {
            return match vt {
                VirtualTarget::Symlink(target) | VirtualTarget::FdLink { target, .. } => Ok(target),
                VirtualTarget::Denied(err) => Err(err),
                _ => Err(EINVAL),
            };
        }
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
        let (_vpath, host_path, _) = self.resolve_vpath(&vpath, true)?;
        let link = std::fs::read_link(&host_path).map_err(|e| errno::from_io_error(&e))?;
        Ok(link.to_string_lossy().into_owned())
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
        let (vpath, host_path, _) = self.resolve_vpath(&vpath, false)?;
        let meta = std::fs::metadata(&host_path).map_err(|e| errno::from_io_error(&e))?;
        if !meta.is_dir() {
            return Err(ENOTDIR);
        }
        if !can_bypass_dac {
            let (owner_uid, owner_gid) = self
                .virt_owners
                .get(&vpath)
                .copied()
                .unwrap_or_else(|| {
                    let u = if self.root_owner_uid == Some(meta.uid()) {
                        proc_snap.uid
                    } else {
                        meta.uid()
                    };
                    let g = if self.root_owner_gid == Some(meta.gid()) {
                        proc_snap.gid
                    } else {
                        meta.gid()
                    };
                    (u, g)
                });
            let mode = self
                .virt_modes
                .get(&vpath)
                .copied()
                .unwrap_or_else(|| meta.mode());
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
        Ok(())
    }

    pub fn fchdir(&mut self, fd: i32, euid: u32, cap_effective: u64) -> Result<(), i32> {
        let can_bypass_dac = euid == 0 || (cap_effective & (1u64 << 1)) != 0; // CAP_DAC_OVERRIDE
        let vpath = match self.fds.get(&fd).map(|s| &s.entry) {
            Some(FdEntry::Directory {
                virtual_path,
                host_path,
                ..
            }) => {
                if !can_bypass_dac {
                    let meta =
                        std::fs::metadata(host_path).map_err(|e| errno::from_io_error(&e))?;
                    if (meta.mode() & 0o111) == 0 {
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
                host_path,
                ..
            }) => {
                let meta = std::fs::metadata(host_path).map_err(|e| errno::from_io_error(&e))?;
                if !meta.is_dir() {
                    return Err(ENOTDIR);
                }
                if !can_bypass_dac && (meta.mode() & 0o111) == 0 {
                    return Err(EACCES);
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
        // Check virtual /proc & /sys targets first (matches open() permissions).
        let virt_target = lookup_virtual_path(&vpath, proc_snap, &self.virt);
        if (mode & W_OK) != 0 {
            if matches!(virt_target, Some(VirtualTarget::ReadOnlyFile(_))) {
                return Err(EACCES);
            }
        }
        let is_writable_virtual = matches!(virt_target, Some(VirtualTarget::WritableProc(_)));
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
        // Enforce POSIX DAC bits against caller's real UID/GID unless CAP_DAC_OVERRIDE is held.
        // For host-backed files without virtual owner/mode overrides (e.g. root-owned 0644
        // `/proc/sys/*` files), inspect raw host metadata because `stat_path_ex` remaps
        // `root_owner_uid` to `proc_snap.uid`, whereas `open(O_WRONLY)` hits the host kernel.
        let caller_uid = proc_snap.uid;
        let caller_gid = proc_snap.gid;
        let can_bypass_dac =
            is_writable_virtual || caller_uid == 0 || (proc_snap.cap_effective & (1u64 << 1)) != 0; // CAP_DAC_OVERRIDE
        if !can_bypass_dac {
            let (eff_uid, eff_gid, eff_mode) = if !self.virt_owners.contains_key(&vpath)
                && !self.virt_modes.contains_key(&vpath)
                && lookup_virtual_path(&vpath, proc_snap, &self.virt).is_none()
            {
                if let Ok((_, hp, _)) = self.resolve_vpath(&vpath, false) {
                    if let Ok(meta) = std::fs::metadata(&hp) {
                        (meta.uid(), meta.gid(), meta.mode())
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
                match m.nodes.get_mut(&rel) {
                    Some(TmpfsNode::File { mode: fm, .. })
                    | Some(TmpfsNode::Dir { mode: fm, .. }) => {
                        *fm = mode & 0o7777;
                        drop(m);
                        self.emit_inotify(&vp, IN_ATTRIB, 0);
                        return Ok(());
                    }
                    Some(TmpfsNode::Dev { mode: fm, .. }) => {
                        *fm = (*fm & S_IFMT) | (mode & 0o7777);
                        drop(m);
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
        std::fs::set_permissions(&host_path, std::fs::Permissions::from_mode(mode & 0o7777))
            .map_err(|e| errno::from_io_error(&e))?;
        let is_dir = host_path.is_dir();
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
                        host_path,
                        nofollow: fd_nofollow,
                        ..
                    } = &slot.entry
                    {
                        if *fd_nofollow
                            && std::fs::symlink_metadata(host_path)
                                .is_ok_and(|m| m.file_type().is_symlink())
                        {
                            return Err(EOPNOTSUPP);
                        }
                    }
                }
            }
        }
        self.check_landlock(&vpath, LANDLOCK_ACCESS_FS_WRITE_FILE)?;
        if let Some((_mp, mount, rel)) = self.resolve_tmpfs_mount(&vpath) {
            let mut m = mount.lock().unwrap();
            if !m.writable {
                return Err(EROFS);
            }
            match m.nodes.get_mut(&rel) {
                Some(TmpfsNode::File { mode: fm, .. }) | Some(TmpfsNode::Dir { mode: fm, .. }) => {
                    *fm = mode & 0o7777;
                    return Ok(());
                }
                Some(TmpfsNode::Dev { mode: fm, .. }) => {
                    *fm = (*fm & S_IFMT) | (mode & 0o7777);
                    return Ok(());
                }
                Some(TmpfsNode::Symlink { .. }) => return Err(EOPNOTSUPP),
                None => return Err(ENOENT),
            }
        }
        let (norm_vp, host_path, writable) = self.resolve_vpath(&vpath, nofollow)?;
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
        self.virt_modes.insert(norm_vp, mode & 0o7777);
        let is_dir = host_path.is_dir();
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
        self.check_landlock(&vpath, LANDLOCK_ACCESS_FS_TRUNCATE)?;
        if let Some((_mp, mount, rel)) = self.resolve_tmpfs_mount(&vpath) {
            let mut m = mount.lock().unwrap();
            if !m.writable {
                return Err(EROFS);
            }
            match m.nodes.get_mut(&rel) {
                Some(TmpfsNode::File { data, mtime, .. }) => {
                    let target = usize::try_from(length).map_err(|_| EFBIG)?;
                    if target > 64 * 1024 * 1024 {
                        return Err(EFBIG);
                    }
                    data.lock().unwrap().resize(target, 0);
                    *mtime = SystemTime::now();
                    return Ok(());
                }
                Some(TmpfsNode::Dir { .. }) => return Err(EISDIR),
                Some(TmpfsNode::Symlink { .. }) | Some(TmpfsNode::Dev { .. }) => return Err(EINVAL),
                None => return Err(ENOENT),
            }
        }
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
            if let Some((_mp, mount, rel)) = self.resolve_tmpfs_mount(&vpath) {
                let mut m = mount.lock().unwrap();
                if !m.writable {
                    return Err(EROFS);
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
        let (new_root_vpath, host_path, writable) = self.resolve(AT_FDCWD, raw_path)?;
        let meta = std::fs::metadata(&host_path).map_err(|e| errno::from_io_error(&e))?;
        if !meta.is_dir() {
            return Err(ENOTDIR);
        }
        if !can_bypass_dac && (meta.mode() & 0o111) == 0 {
            return Err(EACCES);
        }
        if (cap_effective & (1u64 << 18)) == 0 {
            return Err(EPERM);
        }
        self.root_dir = host_path.clone();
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
        } else {
            self.cwd = PathBuf::from("/");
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
        lookup_virtual_path(vpath, proc_snap, &self.virt)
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
        let (new_vpath, new_host, new_writable) = self.resolve(AT_FDCWD, new_root_raw)?;
        let (old_vpath, old_host, _) = self.resolve(AT_FDCWD, put_old_raw)?;

        let new_meta = std::fs::metadata(&new_host).map_err(|e| errno::from_io_error(&e))?;
        let old_meta = std::fs::metadata(&old_host).map_err(|e| errno::from_io_error(&e))?;
        if !new_meta.is_dir() || !old_meta.is_dir() {
            return Err(ENOTDIR);
        }
        if new_vpath == Path::new("/") {
            return Err(EBUSY);
        }
        if !old_vpath.starts_with(&new_vpath) {
            return Err(EINVAL);
        }
        let put_old_in_new = match old_vpath.strip_prefix(&new_vpath) {
            Ok(rel) if rel.as_os_str().is_empty() => PathBuf::from("/"),
            Ok(rel) => Path::new("/").join(rel),
            Err(_) => return Err(EINVAL),
        };

        let prev_root_dir = self.root_dir.clone();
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
            next_binds.push(BindMount {
                host_path: prev_root_dir,
                guest_path: put_old_in_new.clone(),
                writable: prev_root_writable,
                is_old_root: true,
            });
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

        self.root_dir = new_host;
        self.root_writable = self.root_writable && new_writable;
        Ok(())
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
        self.check_landlock(&vpath, LANDLOCK_ACCESS_FS_MAKE_DIR)?;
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
                    mode: (mode & 0o7777) & !umask,
                    atime: now,
                    mtime: now,
                },
            );
            drop(m);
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
        let (_vpath, host_path, writable) = self.resolve_vpath(&vpath, true)?;
        if !writable {
            return Err(EROFS);
        }
        let final_mode = (mode & 0o7777) & !umask;
        match DirBuilder::new().mode(final_mode).create(&host_path) {
            Ok(()) => {}
            Err(e) if can_bypass_dac && e.kind() == io::ErrorKind::PermissionDenied => {
                if let Some(parent) = host_path.parent() {
                    if let Ok(pmeta) = std::fs::metadata(parent) {
                        let orig = pmeta.mode() & 0o7777;
                        if std::fs::set_permissions(parent, Permissions::from_mode(orig | 0o700))
                            .is_ok()
                        {
                            let res = DirBuilder::new().mode(final_mode).create(&host_path);
                            let _ = std::fs::set_permissions(parent, Permissions::from_mode(orig));
                            res.map_err(|err| errno::from_io_error(&err))?;
                        } else {
                            return Err(errno::from_io_error(&e));
                        }
                    } else {
                        return Err(errno::from_io_error(&e));
                    }
                } else {
                    return Err(errno::from_io_error(&e));
                }
            }
            Err(e) => return Err(errno::from_io_error(&e)),
        }
        let _ = std::fs::set_permissions(&host_path, Permissions::from_mode(final_mode));
        let (euid, egid) = {
            let u = self.virt.user_ns.lock().unwrap();
            (u.euid, u.egid)
        };
        self.virt_owners.insert(vpath.clone(), (euid, egid));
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
        let final_mode = (mode & 0o7777) & !umask;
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
                S_IFBLK | S_IFCHR | S_IFIFO => {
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
            self.emit_inotify(&vpath, IN_CREATE, 0);
            return Ok(None);
        }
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
            S_IFCHR | S_IFBLK => {
                if self
                    .shared_tmpfs_paths
                    .iter()
                    .any(|mp| vpath.starts_with(mp))
                {
                    if self.virt_devs.contains_key(&vpath) {
                        return Err(EEXIST);
                    }
                    self.virt_devs.insert(vpath.clone(), (ftype | final_mode, rdev));
                    self.emit_inotify(&vpath, IN_CREATE, 0);
                    Ok(None)
                } else {
                    Err(EPERM)
                }
            }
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

        if !is_rmdir && self.virt_devs.remove(&vpath).is_some() {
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
                    self.emit_inotify(&vpath, IN_DELETE | IN_ISDIR, 0);
                    return Ok(());
                }
                Some(_) if is_rmdir => return Err(ENOTDIR),
                Some(_) => {
                    m.nodes.remove(&rel);
                    drop(m);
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

        let (_vpath, host_path, writable) = self.resolve_vpath(&vpath, true)?;
        if !writable {
            return Err(EROFS);
        }
        if is_rmdir {
            std::fs::remove_dir(&host_path).map_err(|e| errno::from_io_error(&e))?;
            self.emit_inotify(&vpath, IN_DELETE | IN_ISDIR, 0);
            self.emit_inotify_self(&vpath, IN_DELETE_SELF, true);
        } else {
            let nlink_before = std::fs::symlink_metadata(&host_path)
                .map(|m| m.nlink())
                .unwrap_or(1);
            std::fs::remove_file(&host_path).map_err(|e| errno::from_io_error(&e))?;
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
        self.check_landlock(&old_vpath, LANDLOCK_ACCESS_FS_REMOVE_FILE)?;
        self.check_landlock(&new_vpath, LANDLOCK_ACCESS_FS_MAKE_REG)?;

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
                if old_vpath == new_vpath {
                    if std::fs::symlink_metadata(&old_host).is_err() {
                        return Err(ENOENT);
                    }
                    if (flags & RENAME_NOREPLACE) != 0 {
                        return Err(EEXIST);
                    }
                    return Ok(());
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
        self.check_landlock(&new_vpath, LANDLOCK_ACCESS_FS_MAKE_REG)?;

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
                    let (norm_new, new_host, new_writable) =
                        self.resolve_vpath(&new_vpath, true)?;
                    if !new_writable {
                        return Err(EROFS);
                    }
                    let mut f = OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .mode(0o600)
                        .open(&new_host)
                        .map_err(|e| {
                            if e.kind() == io::ErrorKind::AlreadyExists {
                                EEXIST
                            } else {
                                errno::from_io_error(&e)
                            }
                        })?;
                    f.write_all(&bytes).map_err(|e| errno::from_io_error(&e))?;
                    drop(f);
                    let _ = std::fs::set_permissions(
                        &new_host,
                        Permissions::from_mode(saved_mode & 0o777),
                    );
                    let mut final_mode = saved_mode;
                    let mut file_gid = egid;
                    if let Some(parent_vp) = norm_new.parent() {
                        let parent_mode = self
                            .virt_modes
                            .get(parent_vp)
                            .copied()
                            .or_else(|| {
                                new_host
                                    .parent()
                                    .and_then(|hp| std::fs::metadata(hp).ok())
                                    .map(|m| m.mode())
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

        let old_host = if old_raw.is_empty() && (flags & AT_EMPTY_PATH) != 0 {
            match self.fds.get(&olddirfd).map(|s| &s.entry) {
                Some(FdEntry::RegularFile { host_path, .. })
                | Some(FdEntry::PathOnly { host_path, .. }) => host_path.clone(),
                Some(FdEntry::Directory { .. }) => return Err(EPERM),
                Some(FdEntry::VirtualReadOnly { .. })
                | Some(FdEntry::VirtualProcWritable { .. })
                | Some(FdEntry::VirtualDirectory { .. }) => return Err(EXDEV),
                Some(_) => return Err(ENOENT),
                None => return Err(EBADF),
            }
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
            let (_old_vp, hp, _) = self.resolve_vpath(&old_vpath, !follow)?;
            hp
        };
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
        let (_vpath, host_path, writable) = self.resolve_vpath(&link_vpath, true)?;
        if !writable {
            return Err(EROFS);
        }
        std::os::unix::fs::symlink(target, &host_path).map_err(|e| errno::from_io_error(&e))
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
            FdEntry::RegularFile { file, writable, .. } => {
                if !*writable {
                    return Err(EINVAL);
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
                if !mount.lock().unwrap().writable {
                    return Err(EROFS);
                }
                data.lock().unwrap().resize(length as usize, 0);
                if let Some(TmpfsNode::File { mtime, .. }) =
                    mount.lock().unwrap().nodes.get_mut(rel_path)
                {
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
                writable,
                ..
            } => {
                if !*writable {
                    return Err(EBADF);
                }
                let host_path = host_path.clone();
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
                    if (mode & FALLOC_FL_PUNCH_HOLE) != 0 && zero_end > offset as u64 {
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
                data,
                writable,
                ..
            } => {
                if !*writable {
                    return Err(EINVAL);
                }
                if !mount.lock().unwrap().writable {
                    return Err(EROFS);
                }
                let mut g = data.lock().unwrap();
                let cur_len = g.len() as u64;
                if (mode & (FALLOC_FL_PUNCH_HOLE | FALLOC_FL_ZERO_RANGE)) != 0 {
                    let s = (offset as usize).min(g.len());
                    let e = (end as usize).min(g.len());
                    if e > s {
                        g[s..e].fill(0);
                    }
                } else if (mode & FALLOC_FL_KEEP_SIZE) == 0 && end > cur_len {
                    g.resize(end as usize, 0);
                }
                drop(g);
                if let Some(TmpfsNode::File { mtime, .. }) =
                    mount.lock().unwrap().nodes.get_mut(rel_path)
                {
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
            // validate target exists.
            self.stat_path_ex(AT_FDCWD, target_raw, false, proc_snap)?;
            return Ok(());
        }

        if (flags & MS_REMOUNT) != 0 {
            let new_writable = (flags & MS_RDONLY) == 0;
            if let Some(m) = self.tmpfs_mounts.get(&target_vpath) {
                m.lock().unwrap().writable = new_writable;
                return Ok(());
            }
            if let Some(b) = self
                .bind_mounts
                .iter_mut()
                .find(|b| b.guest_path == target_vpath)
            {
                b.writable = b.writable && new_writable;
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
            let src_raw = source_opt.ok_or(EINVAL)?;
            let (_src_vp, src_host, src_writable) = self.resolve(AT_FDCWD, src_raw)?;
            let src_meta = std::fs::metadata(&src_host).map_err(|e| errno::from_io_error(&e))?;
            let (_tgt_vp, tgt_host, _) = self.resolve(AT_FDCWD, target_raw)?;
            let tgt_meta = std::fs::metadata(&tgt_host).map_err(|e| errno::from_io_error(&e))?;
            if src_meta.is_dir() != tgt_meta.is_dir() {
                return Err(if tgt_meta.is_dir() { EISDIR } else { ENOTDIR });
            }
            let writable = src_writable && (flags & MS_RDONLY) == 0;
            self.bind_mounts.retain(|b| b.guest_path != target_vpath);
            self.bind_mounts.push(BindMount {
                host_path: src_host,
                guest_path: target_vpath,
                writable,
                is_old_root: false,
            });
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

        let fstype = fstype_opt.ok_or(EINVAL)?;
        if fstype == "fuse" || fstype.starts_with("fuse.") {
            return self.mount_fuse(target_raw, data);
        }
        if fstype == "tmpfs" {
            let st = self.stat_path_ex(AT_FDCWD, target_raw, false, proc_snap)?;
            if (st.st_mode & 0o170000) != 0o040000 {
                return Err(ENOTDIR);
            }
            let writable = (flags & MS_RDONLY) == 0;
            if writable {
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
                    self.bind_mounts.push(BindMount {
                        host_path: canonical.clone(),
                        guest_path: target_vpath.clone(),
                        writable: true,
                        is_old_root: false,
                    });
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
            self.tmpfs_mounts
                .insert(target_vpath, Arc::new(Mutex::new(TmpfsMount::new(writable))));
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
        if self.tmpfs_mounts.remove(&target_vpath).is_some() {
            self.mount_gen = self.mount_gen.wrapping_add(1);
            self.event_bus.notify();
            return Ok(None);
        }
        if self.overlay_mounts.remove(&target_vpath).is_some() {
            self.mount_gen = self.mount_gen.wrapping_add(1);
            self.event_bus.notify();
            return Ok(None);
        }
        if let Ok((rvp, _, _)) = self.resolve(AT_FDCWD, target_raw) {
            if self.overlay_mounts.remove(&rvp).is_some() {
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
            self.shared_tmpfs_paths.retain(|p| p != &target_vpath);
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
                if !mount.lock().unwrap().writable {
                    return Err(EROFS);
                }
                let mut g = mem_buf.lock().unwrap();
                g.extend_from_slice(data);
                if update_offset {
                    *offset = g.len() as u64;
                }
                drop(g);
                if let Some(TmpfsNode::File { mtime, .. }) =
                    mount.lock().unwrap().nodes.get_mut(rel_path)
                {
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

    pub fn pipe2(&mut self, flags: i32, euid: u32, cap_effective: u64) -> Result<(i32, i32), i32> {
        const O_DIRECT: i32 = 0o40000;
        if (flags & !(O_CLOEXEC | O_NONBLOCK | O_DIRECT)) != 0 {
            return Err(EINVAL);
        }
        let (r, w) = create_pipe_pair(Arc::clone(&self.event_bus));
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
            FdEntry::VirtualDevPty { end, .. } => {
                Some(BlockingReadHandle::UnixSocket(end.try_clone(), nb))
            }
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
    Inotify(Arc<InotifyInstance>, bool),
    VirtSocket(VirtNetContext, VirtSockId, bool),
}

enum BlockingWriteHandle {
    Pipe(PipeWriter, bool),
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
        g.bind_mounts.push(BindMount {
            host_path: canonical.clone(),
            guest_path: norm.clone(),
            writable: true,
            is_old_root: false,
        });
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
        g.bind_mounts.push(BindMount {
            host_path: canonical,
            guest_path: norm,
            writable: true,
            is_old_root: false,
        });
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
    /// listeners for any listening sockets, and hold `JailedFs`'s mutex + `EventBus` lock
    /// across host `fork()` so no peer guest thread can leave either lock poisoned/held.
    pub fn with_fork_quiesce<R>(&mut self, f: impl FnOnce() -> R) -> R {
        let mut core = self.inner.lock().unwrap();
        core.prepare_capture_for_fork();
        for slot in core.fds.values() {
            match &slot.entry {
                FdEntry::PipeRead(r) => r.mark_cross_process(),
                FdEntry::PipeWrite(w) => w.mark_cross_process(),
                FdEntry::EventFd(e) => e.prepare_for_fork(),
                _ => {}
            }
        }
        if let Some(ref net) = core.virt_net {
            let _ = net.ensure_fork_bridge_dir();
            for slot in core.fds.values() {
                if let FdEntry::VirtSocket { sock_id, .. } = &slot.entry {
                    let listen_addr = net.router.lock().unwrap().listening_local_addr(**sock_id);
                    if let Some(addr) = listen_addr {
                        let _ = net.attach_bridge_listener(**sock_id, addr);
                    }
                }
            }
        }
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

    /// Bind an `AF_UNIX` socket to a Linux abstract namespace name.
    /// In Linux transparent mode (`/`), uses the native Linux abstract namespace.
    /// Inside jailed roots or on macOS (which lacks abstract AF_UNIX), maps to a
    /// confined socket path inside the sandbox's `/tmp` so containers stay isolated.
    pub fn unix_socket_bind_abstract(&self, fd: i32, name: &[u8]) -> Result<(), i32> {
        let (sock, mapped_path) = {
            let g = self.inner.lock().unwrap();
            let slot = g.fds.get(&fd).ok_or(EBADF)?;
            let FdEntry::UnixSocket(ref u) = slot.entry else {
                return Err(EBADF);
            };
            let use_mapped = cfg!(not(target_os = "linux")) || g.root_dir != Path::new("/");
            let mapped = if use_mapped {
                let mut h: u64 = 0xcbf2_9ce4_8422_2325;
                for &b in name {
                    h ^= u64::from(b);
                    h = h.wrapping_mul(0x0000_0100_0000_01b3);
                }
                let sock_dir = if g.root_dir != Path::new("/") {
                    g.root_dir.join("tmp")
                } else {
                    std::env::temp_dir()
                };
                let _ = std::fs::create_dir_all(&sock_dir);
                let ty = if u.is_dgram() { 'd' } else { 's' };
                Some(sock_dir.join(format!(".hc_abs_{ty}_{h:016x}.sock")))
            } else {
                None
            };
            (u.try_clone(), mapped)
        };
        if let Some(hp) = mapped_path {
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
            return sock.bind_host(&hp, String::from_utf8_lossy(&raw).into_owned());
        }
        sock.bind_abstract(name)
    }

    /// Connect an `AF_UNIX` socket to a Linux abstract namespace name.
    pub fn unix_socket_connect_abstract(&self, fd: i32, name: &[u8]) -> Result<(), i32> {
        let (sock, mapped_path) = {
            let g = self.inner.lock().unwrap();
            let slot = g.fds.get(&fd).ok_or(EBADF)?;
            let FdEntry::UnixSocket(ref u) = slot.entry else {
                return Err(EBADF);
            };
            let use_mapped = cfg!(not(target_os = "linux")) || g.root_dir != Path::new("/");
            let mapped = if use_mapped {
                let mut h: u64 = 0xcbf2_9ce4_8422_2325;
                for &b in name {
                    h ^= u64::from(b);
                    h = h.wrapping_mul(0x0000_0100_0000_01b3);
                }
                let sock_dir = if g.root_dir != Path::new("/") {
                    g.root_dir.join("tmp")
                } else {
                    std::env::temp_dir()
                };
                let ty = if u.is_dgram() { 'd' } else { 's' };
                Some(sock_dir.join(format!(".hc_abs_{ty}_{h:016x}.sock")))
            } else {
                None
            };
            (u.try_clone(), mapped)
        };
        if let Some(hp) = mapped_path {
            return sock.connect_host(&hp);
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
            // AT_HANDLE_CONNECTABLE cannot be used on symlinks or non-connectable nodes
            if (flags & AT_HANDLE_CONNECTABLE) != 0 && meta.file_type().is_symlink() {
                return Err(EINVAL);
            }
        }
        let hid = core.next_file_handle_id;
        core.next_file_handle_id = core.next_file_handle_id.wrapping_add(1).max(1);
        core.file_handles.insert(hid, vpath);
        Ok((hid, 1))
    }

    /// Pure-safe `open_by_handle_at` lookup returning the recorded virtual path.
    pub fn lookup_file_handle(&self, handle_id: u64) -> Option<PathBuf> {
        self.inner.lock().unwrap().file_handles.get(&handle_id).cloned()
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
                BlockingReadHandle::Inotify(i, nb) => {
                    i.read_interruptible(buf, nb, should_interrupt)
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
                BlockingWriteHandle::Pipe(w, nb) => {
                    w.write_interruptible(data, nb, should_interrupt)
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
                    g.virtual_overlay_disabled,
                    g.cwd.clone(),
                )
            })
        };
        if let Some((peer, root_dir, virtual_overlay_disabled, cwd)) = sync {
            let mut pg = peer.lock().unwrap();
            pg.root_dir = root_dir;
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
                        vpath,
                        hpath,
                        scm_index,
                    });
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
                ForkFdKind::Directory => FdEntry::Directory {
                    virtual_path: PathBuf::from(&spec.vpath),
                    host_path: PathBuf::from(&spec.hpath),
                    entries: None,
                    cursor: 0,
                },
                ForkFdKind::PathOnly => FdEntry::PathOnly {
                    virtual_path: PathBuf::from(&spec.vpath),
                    host_path: PathBuf::from(&spec.hpath),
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
                                pending_slave: None,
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
            root_owner_uid: g.root_owner_uid,
            root_owner_gid: g.root_owner_gid,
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
            landlock_domains: g.landlock_domains.clone(),
            capability_policy: g.capability_policy.clone(),
            stdio_mode: g.stdio_mode,
            virt: g.virt.clone(),
            fuse_broker: g.fuse_broker.clone(),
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
            mount_gen: g.mount_gen,
            inotify_forward: g.inotify_forward.clone(),
            exec_memfd: g.exec_memfd.clone(),
            active_exec_paths: g.active_exec_paths.clone(),
            file_handles: g.file_handles.clone(),
            next_file_handle_id: g.next_file_handle_id,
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
                            pending_slave: v.pending_slave.as_ref().map(UnixSocketEnd::try_clone),
                        },
                    )
                })
                .collect(),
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
            .map(|b| BindMount {
                host_path: PathBuf::from(&b.host_path),
                guest_path: PathBuf::from(&b.guest_path),
                writable: b.writable,
                is_old_root: b.is_old_root,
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

        let (in_pipe, out_pipe, in_unix, out_unix, in_ino, out_ino, in_nb, out_nb, in_readable, out_writable, out_append) = {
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
            w.write_interruptible(&buf[..n_read], out_nb, &should_interrupt)?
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
                        Some(_) => return Ok((vpath, false)),
                        None => return Err(ENOENT),
                    }
                }
                let (vp, hp, _) = g.resolve_vpath(&vpath, nofollow)?;
                let meta = if nofollow {
                    std::fs::symlink_metadata(&hp)
                } else {
                    std::fs::metadata(&hp)
                }
                .map_err(|e| errno::from_io_error(&e))?;
                Ok((vp, meta.file_type().is_symlink()))
            }
            Err(fd) => {
                let slot = g.fds.get(&fd).ok_or(EBADF)?;
                match &slot.entry {
                    FdEntry::RegularFile { virtual_path, .. }
                    | FdEntry::Directory { virtual_path, .. }
                    | FdEntry::TmpfsFile { virtual_path, .. }
                    | FdEntry::TmpfsDirectory { virtual_path, .. }
                    | FdEntry::FuseFile { virtual_path, .. }
                    | FdEntry::FuseDirectory { virtual_path, .. } => Ok((virtual_path.clone(), false)),
                    FdEntry::PathOnly { .. } => Err(EBADF),
                    _ => Err(EOPNOTSUPP),
                }
            }
        }
    }

    fn validate_xattr_name(name: &str, is_symlink: bool, cap_sys_admin: bool) -> Result<(), i32> {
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
                if is_symlink {
                    return Err(EPERM);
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
        let (key, is_symlink) = Self::resolve_xattr_key(&g, target)?;
        Self::validate_xattr_name(name, is_symlink, cap_sys_admin)?;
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
        let (key, is_symlink) = Self::resolve_xattr_key(&g, target)?;
        Self::validate_xattr_name(name, is_symlink, cap_sys_admin)?;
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
        let (key, is_symlink) = Self::resolve_xattr_key(&g, target)?;
        Self::validate_xattr_name(name, is_symlink, cap_sys_admin)?;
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
