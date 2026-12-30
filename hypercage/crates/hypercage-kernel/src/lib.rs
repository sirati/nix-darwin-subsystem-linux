#![forbid(unsafe_code)]

//! Host-side, 100% safe-Rust Linux syscall translator for HyperCage.
//!
//! Matches HyperLinux (`hl`) 1:1: ZERO guest kernel runs inside KVM. Unmodified
//! Linux user-space ELFs execute directly in hardware Ring 3, and every `syscall`
//! exits immediately into this host-side translator inside the VMM process.
//!
//! All unimplemented syscalls return `-ENOSYS` inside safe Rust and are never
//! forwarded to the host Linux kernel. Privilege-dropping syscalls (`prctl`,
//! `capset`, `landlock_*`, `seccomp`, `chroot`) are enforced virtually AND
//! mirrored irrevocably onto the outer host VMM process via `PrivilegeRatchet`.

pub mod caps;
pub mod dispatch;
pub mod fuse_dev;
pub mod ipc;
pub mod loader;
pub mod macho;
pub mod net;
pub mod seccomp;
pub mod sync;
pub mod sysvipc;
pub mod uring;
pub mod vfs;
pub mod virtfs;
pub mod vma;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hypercage_abi::hypervisor::{Aarch64Regs, Arch, VcpuRegs};
use hypercage_abi::ratchet::PrivilegeRatchet;
use hypercage_abi::structs::{GuestRegs, LinuxRlimit};
use hypercage_abi::syscall::{
    CAP_LAST_CAP, CAP_SETPCAP, FUTEX_BITSET_MATCH_ANY, LANDLOCK_ACCESS_FS_ALL_READ,
    LANDLOCK_ACCESS_FS_ALL_WRITE, LANDLOCK_ACCESS_FS_EXECUTE, LANDLOCK_ACCESS_FS_REFER,
    LANDLOCK_ACCESS_FS_WRITE_FILE, RLIMIT_AS, RLIMIT_CORE, RLIMIT_CPU, RLIMIT_DATA, RLIMIT_FSIZE,
    RLIMIT_MEMLOCK, RLIMIT_NOFILE, RLIMIT_NPROC, RLIMIT_RSS, RLIMIT_STACK, RLIM_NLIMITS,
    SYS_ACCEPT, SYS_ACCEPT4, SYS_FLOCK, SYS_FUTEX, SYS_READ, SYS_READV, SYS_RECVFROM, SYS_RECVMSG,
    SYS_SENDMSG, SYS_SENDTO, SYS_WAIT4, SYS_WAITID, SYS_WRITE, SYS_WRITEV,
};
use hypercage_abi::{GuestMemory, HostFileLockBackend};

pub use caps::{parse_dbus_unix_path, CapabilityPolicy, PortalClass};
pub use fuse_dev::{
    attach_remote_fuse_mount, create_private_fuse_socket_dir, ensure_verified_fuse_socket_dir,
    FuseCharDevice, FuseDaemonSocketListener, FuseDeviceFactory, HostUnixAncillaryConnector,
    HostUnixAncillaryTransport, IoUringInstance,
};
pub use hypercage_android;
pub use hypercage_container;
pub use hypercage_fuse::{FuseBroker, FuseVfs};
pub use hypercage_net::{
    DenyHostGateway, FirewallPolicy, FirewallRule, HostForwardDecision, NetNsId,
    RecordingHostGateway, StdHostNetGateway, VirtNetNs, VirtSocketRouter, VirtSwitch,
    INITIAL_NET_NS_ID,
};
pub use hypercage_safety;
pub use hypercage_uring;
pub use loader::{
    load_elf64, load_elf64_for_arch, load_elf64_for_arch_with_interp, load_elf64_with_interp,
    min_low_ram_for_elf, validate_elf_layout_for_ram, InitialMapping, LoadError, LoadedImage,
};
pub use macho::{detect_macho, is_macho_file, HostExecDecision, HostExecPolicy, MachOKind};
pub use net::{
    host_socket_budget_from_rlimit, parse_tcp_unix_proxy_spec, KernelHostGateway,
    TcpUnixProxySpec, UnixBridgeHostGateway, VirtNetContext,
};
pub use seccomp::{GuestSeccompProgram, SeccompData, SharedSeccompState};
pub use sync::{
    signal_dumps_core, AlarmTimer, EventBus, FutexTable, PendingSignal, SignalDelivery, SignalState,
};
pub use ipc::uffd::{self, UffdFaultResolution, UserfaultFd};
pub use uring::{KernelUringBackend, SharedGuestRingMemory};
pub use vfs::{
    dynamic_max_fds_from_host, landlock_domain_is_scoped, ForkBindMount, ForkFdKind, ForkFdSpec,
    ForkTmpfsEntry, ForkTmpfsMount, JailedFs, LandlockScopeRegistry, MountSpec, StdioMode,
    WeakJailedFs, HARD_MAX_FDS, MAX_EPHEMERAL_TMPFS_DIRS, MAX_GUEST_MOUNTS, MIN_HOST_FD_BUDGET,
    VMM_FD_RESERVE,
};
pub use virtfs::{
    ContainerProcBridge, IdMapExtent, ProcSnapshot, ProcWritableKind, SetgroupsState, UserNsState,
    VirtualCharDevice, VirtualDeviceFactory, VirtualFsState, VirtualTimeState,
};
pub use vma::{MemoryManager, SharedMemoryManager};

/// Configuration for the host-side `GuestKernel` syscall translator.
#[derive(Clone)]
pub struct KernelConfig {
    /// Canonical host directory exposed as `/` inside the sandbox.
    pub root_dir: PathBuf,
    /// True when running in transparent-by-default host-root mode (`--root` omitted).
    pub transparent_root: bool,
    /// Initial virtual working directory inside the sandbox.
    pub initial_cwd: PathBuf,
    /// Whether the sandbox root is writable (default: true; can be locked RO).
    pub root_writable: bool,
    /// Additional read-only bind mounts (`(host_path, guest_path)`).
    pub ro_binds: Vec<MountSpec>,
    /// Additional writable bind mounts (`(host_path, guest_path)`).
    pub rw_binds: Vec<MountSpec>,
    /// Static guest-TCP to host-Unix-socket proxy routes (`--tcp-unix-proxy`).
    pub tcp_unix_proxies: Vec<TcpUnixProxySpec>,
    /// Pre-mounted in-memory `tmpfs` directories (e.g. `"/tmp"` inside `--ro-root`).
    pub tmpfs_mounts: Vec<PathBuf>,
    /// Deny all networking syscalls with `-EPERM` (default: true).
    pub no_net: bool,
    /// Opt-in non-security-boundary Vulkan forwarding capability (`--allow-vulkan-unsafe`).
    pub allow_vulkan_unsafe: bool,
    /// Capability-gated host portal forwarding policy (Vulkan, Audio, Wayland, D-Bus).
    pub capability_policy: CapabilityPolicy,
    /// Enable general-purpose `io_uring` syscalls (`io_uring_setup` / `enter` / `register`).
    /// Also enabled automatically whenever `fuse_broker` is configured for `FUSE_OVER_IO_URING`.
    pub allow_io_uring: bool,
    /// Virtual PID/PPID/PGID/SID/UID/GID reported to the guest.
    pub pid: u32,
    pub ppid: u32,
    pub pgid: u32,
    pub sid: u32,
    pub uid: u32,
    pub gid: u32,
    /// Initial executable path (reported by `/proc/self/exe`).
    pub exe_path: String,
    /// Initial argv (reported by `/proc/self/cmdline`).
    pub argv: Vec<String>,
    /// Pluggable character device factories (e.g. `/dev/fuse`).
    pub custom_devices: Vec<(PathBuf, Arc<dyn VirtualDeviceFactory>)>,
    /// Opt-in Hardware W^X Page-Flipping for JIT runtimes (default `false`: strict `-EACCES`).
    pub allow_jit_wx: bool,
    /// Shared FUSE 7.45-7.48 mount broker enabling `/dev/fuse`, `mount("fuse")`,
    /// `FUSE_PASSTHROUGH`, `FUSE_OVER_IO_URING`, and multi-process FUSE VFS routing.
    pub fuse_broker: Option<Arc<FuseBroker>>,
    /// Virtual network namespace + userspace socket router + monotonic firewall policy.
    pub virt_net: Option<VirtNetContext>,
    /// Optional host OS advisory file-lock backend (`fcntl`/`flock`) for cross-process locking.
    pub host_lock_backend: Option<Arc<dyn HostFileLockBackend>>,
    /// Initial guest POSIX capability sets (synchronized from host `/proc/self/status` when
    /// running live, defaulting to unprivileged `(0, 0, 0, full_bounding)`).
    pub initial_cap_effective: u64,
    pub initial_cap_permitted: u64,
    pub initial_cap_inheritable: u64,
    pub initial_cap_bounding: u64,
    /// Configured guest RAM size in bytes (reported in `/proc/meminfo`).
    pub ram_size: u64,
    /// Guest CPU architecture controlling ABI struct layouts (`stat`, `epoll_event`, `uname`).
    pub guest_arch: Arch,
    /// Policy governing host Mach-O binary execution on `execve` (Seatbelt passthrough).
    pub host_exec_policy: HostExecPolicy,
    /// Opt-in container `SYS_BPF` (`/sys/fs/bpf`) and Linux keyring (`add_key`/`request_key`/`keyctl`)
    /// emulation (default `false` so strict sandboxes return `-ENOSYS` on high-risk syscalls).
    pub allow_container_bpf_keyring: bool,
    /// Opt-in Android/DRM virtual devices (`/dev/binder`, `/dev/hwbinder`, `/dev/vndbinder`,
    /// `/dev/ashmem`, `/dev/dri/card0`, `/dev/dri/renderD128`; default `false` so strict
    /// sandboxes keep them absent/denied).
    pub allow_android_devices: bool,
    /// Opt-in virtual `/dev/dri/card0` & `/dev/dri/renderD128` KMS/PRIME device nodes
    /// implementing `WC_HL_DRM` / `WC_HL_PRIME` / `WC_HL_MEMFD` sealed token semantics.
    pub allow_drm_virtual: bool,
    /// Optional host `WC_HL_PRIME` Unix socket path for registering sealed PRIME tokens.
    pub wc_hl_prime_socket: Option<PathBuf>,
    /// Optional `wc-hl-manager` (`HL_CONTAINER_SOCKET`) `/proc/<vpid>` and PID resolution bridge.
    pub container_proc_bridge: Option<Arc<dyn ContainerProcBridge>>,
    /// True when outer host VMM seccomp-bpf (`--seccomp-vmm`) is active.
    pub seccomp_vmm: bool,
}

impl std::fmt::Debug for KernelConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KernelConfig")
            .field("root_dir", &self.root_dir)
            .field("transparent_root", &self.transparent_root)
            .field("initial_cwd", &self.initial_cwd)
            .field("root_writable", &self.root_writable)
            .field("ro_binds", &self.ro_binds)
            .field("rw_binds", &self.rw_binds)
            .field("tcp_unix_proxies", &self.tcp_unix_proxies)
            .field("no_net", &self.no_net)
            .field("allow_vulkan_unsafe", &self.allow_vulkan_unsafe)
            .field("capability_policy", &self.capability_policy)
            .field("allow_io_uring", &self.allow_io_uring)
            .field("pid", &self.pid)
            .field("ppid", &self.ppid)
            .field("pgid", &self.pgid)
            .field("sid", &self.sid)
            .field("uid", &self.uid)
            .field("gid", &self.gid)
            .field("exe_path", &self.exe_path)
            .field("custom_devices_count", &self.custom_devices.len())
            .field("has_fuse_broker", &self.fuse_broker.is_some())
            .field("virt_net", &self.virt_net)
            .finish()
    }
}

fn read_host_ppid() -> Option<u32> {
    let text = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("PPid:") {
            return rest.split_whitespace().next()?.parse().ok();
        }
    }
    None
}

fn read_host_uid_gid() -> (u32, u32) {
    let mut uid = 1000u32;
    let mut gid = 1000u32;
    if let Ok(text) = std::fs::read_to_string("/proc/self/status") {
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                if let Some(v) = rest.split_whitespace().next().and_then(|s| s.parse().ok()) {
                    uid = v;
                }
            } else if let Some(rest) = line.strip_prefix("Gid:") {
                if let Some(v) = rest.split_whitespace().next().and_then(|s| s.parse().ok()) {
                    gid = v;
                }
            }
        }
    }
    (uid, gid)
}

impl KernelConfig {
    pub fn new(root_dir: PathBuf) -> Self {
        Self {
            root_dir,
            transparent_root: false,
            initial_cwd: PathBuf::from("/"),
            root_writable: true,
            ro_binds: Vec::new(),
            rw_binds: Vec::new(),
            tcp_unix_proxies: Vec::new(),
            tmpfs_mounts: Vec::new(),
            no_net: true,
            allow_vulkan_unsafe: false,
            capability_policy: CapabilityPolicy::sandbox_default(),
            allow_io_uring: false,
            allow_jit_wx: false,
            pid: 1000,
            ppid: 1,
            pgid: 1000,
            sid: 1000,
            uid: 1000,
            gid: 1000,
            exe_path: "/bin/guest".to_string(),
            argv: vec!["guest".to_string()],
            custom_devices: Vec::new(),
            fuse_broker: None,
            virt_net: None,
            host_lock_backend: None,
            initial_cap_effective: 0,
            initial_cap_permitted: 0,
            initial_cap_inheritable: 0,
            initial_cap_bounding: (1u64 << (CAP_LAST_CAP + 1)) - 1,
            ram_size: 64 * 1024 * 1024,
            guest_arch: Arch::X86_64,
            host_exec_policy: HostExecPolicy::Denied,
            allow_container_bpf_keyring: false,
            allow_android_devices: false,
            allow_drm_virtual: false,
            wc_hl_prime_socket: None,
            container_proc_bridge: None,
            seccomp_vmm: false,
        }
    }

    /// Transparent-by-default mode matching HyperLinux: host `/` accessible through
    /// safe-Rust syscall interpretation with co-permission dropping ready on demand.
    pub fn transparent() -> Self {
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
        let (uid, gid) = read_host_uid_gid();
        Self {
            root_dir: PathBuf::from("/"),
            transparent_root: true,
            initial_cwd: cwd,
            root_writable: true,
            ro_binds: Vec::new(),
            rw_binds: Vec::new(),
            tcp_unix_proxies: Vec::new(),
            tmpfs_mounts: Vec::new(),
            no_net: true,
            allow_vulkan_unsafe: false,
            capability_policy: CapabilityPolicy::transparent_default(),
            allow_io_uring: false,
            allow_jit_wx: false,
            pid: 1000,
            ppid: 1,
            pgid: 1000,
            sid: 1000,
            uid,
            gid,
            exe_path: "/bin/guest".to_string(),
            argv: vec!["guest".to_string()],
            custom_devices: Vec::new(),
            fuse_broker: None,
            virt_net: None,
            host_lock_backend: None,
            initial_cap_effective: 0,
            initial_cap_permitted: 0,
            initial_cap_inheritable: 0,
            initial_cap_bounding: (1u64 << (CAP_LAST_CAP + 1)) - 1,
            ram_size: 64 * 1024 * 1024,
            guest_arch: Arch::X86_64,
            host_exec_policy: HostExecPolicy::Sandboxed,
            allow_container_bpf_keyring: false,
            allow_android_devices: false,
            allow_drm_virtual: false,
            wc_hl_prime_socket: None,
            container_proc_bridge: None,
            seccomp_vmm: false,
        }
    }
}

/// Request returned by `GuestKernel` when the guest invokes `fork`/`vfork`/`clone`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForkRequest {
    pub child_guest_pid: i32,
    pub child_regs: GuestRegs,
    pub child_aarch64_regs: Option<Aarch64Regs>,
    pub parent_tid_ptr: u64,
    pub child_tid_ptr: u64,
    pub set_child_tid: bool,
    pub clear_child_tid: bool,
    pub clone_parent: bool,
    pub pidfd_ptr: u64,
    pub clone_newpid: bool,
    pub clone_newuser: bool,
    pub clone_newns: bool,
    pub clone_newnet: bool,
    pub clone_newipc: bool,
    pub clone_newuts: bool,
    pub clone_vfork: bool,
    pub clone_flags: u64,
}

/// Request returned by `GuestKernel` when the guest invokes `execve`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecveRequest {
    pub virtual_path: String,
    pub host_path: PathBuf,
    /// Pre-read ELF bytes when executing an unlinked `memfd` or `/proc/self/fd/<N>`.
    pub inline_elf: Option<Vec<u8>>,
    /// Seal mask when executing from a `memfd` (so `/proc/self/exe` reports `F_GET_SEALS`).
    pub exec_memfd_seals: Option<u32>,
    pub argv: Vec<String>,
    pub envp: Vec<String>,
    /// Present when the target executable is a host Mach-O binary approved by `host_exec_policy`.
    pub macho: Option<MachOKind>,
    /// True when host Mach-O execution must be wrapped in a Seatbelt SBPL profile.
    pub host_exec_sandboxed: bool,
}

/// Request returned by `GuestKernel` when the guest invokes `wait4`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Wait4Request {
    pub pid: i32,
    pub wstatus_ptr: u64,
    pub options: i32,
    pub rusage_ptr: u64,
}

/// Request returned by `GuestKernel` when the guest invokes `waitid`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WaitIdRequest {
    pub idtype: i32,
    pub id: i32,
    pub infop: u64,
    pub options: i32,
    pub rusage_ptr: u64,
}

/// Request returned by `GuestKernel` when the guest invokes `kill`, `rt_sigqueueinfo`,
/// or `pidfd_send_signal` targeting another process (e.g. a forked HyperCage child or parent).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KillRequest {
    pub pid: i32,
    pub signum: u32,
    pub si_code: i32,
    pub si_value: Option<u64>,
}

/// Request returned by `GuestKernel` when the guest invokes `pidfd_open`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PidFdOpenRequest {
    pub pid: i32,
    pub flags: u32,
}

/// Request returned by `GuestKernel` when the guest invokes `mknod`/`mknodat`
/// for a named pipe (`S_IFIFO`), after `JailedFs` validates Landlock, writability,
/// and path confinement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateFifoRequest {
    pub host_path: std::path::PathBuf,
    pub mode: u32,
}

/// Request returned by `GuestKernel` when the guest invokes `clone(CLONE_VM | CLONE_THREAD)`
/// or `clone(CLONE_VM | ...)` with an explicit child stack.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloneThreadRequest {
    pub child_tid: u32,
    /// Non-`None` when `CLONE_VM` was requested *without* `CLONE_THREAD` (e.g. `clone02`):
    /// the spawned vCPU thread shares VM/FS/FILES/SIGHAND with the parent, has its own
    /// child PID, and reports its exit status to the parent's `wait4`/`waitid`.
    pub waitable_child_pid: Option<i32>,
    pub child_regs: GuestRegs,
    pub child_aarch64_regs: Option<Aarch64Regs>,
    pub child_tls: Option<u64>,
    pub parent_tid_ptr: u64,
    pub child_tid_ptr: u64,
    pub set_child_tid: bool,
    pub clear_child_tid: bool,
    /// True when `CLONE_VFORK` was requested: parent pauses until child exits or `execve()`s.
    pub clone_vfork: bool,
    /// True when `CLONE_FS` was requested (shared root/cwd/umask with parent).
    pub clone_fs: bool,
    /// True when `CLONE_FILES` was requested (shared FD table with parent).
    pub clone_files: bool,
    /// True when `CLONE_SIGHAND` was requested (shared signal dispositions with parent).
    pub clone_sighand: bool,
    /// True when `CLONE_NEWNET` was requested alongside `CLONE_VM` (e.g. `clone09`).
    pub clone_newnet: bool,
}

/// Optional VMM-side hooks for cross-process coordination on hosts where forked children
/// run as separate OS processes (such as macOS Darwin `posix_spawn("--fork-child")`).
pub trait ProcessControlHooks: Send + Sync {
    /// Notify the VMM that `target_pid` changed its process group to `new_pgid`.
    fn on_setpgid(&self, _target_pid: i32, _new_pgid: u32) {}

    /// Relay a cross-process shared (`!FUTEX_PRIVATE_FLAG`) `FUTEX_WAKE` to peer
    /// processes (parent/children), returning the number of remote waiters woken.
    fn on_shared_futex_wake(&self, _uaddr: u64, _count: u32, _bitset: u32) -> u32 {
        0
    }

    /// Relay a cross-process shared (`!FUTEX_PRIVATE_FLAG`) `FUTEX_REQUEUE` /
    /// `FUTEX_CMP_REQUEUE` to peer processes, returning `(woken, requeued)`.
    fn on_shared_futex_requeue(
        &self,
        _uaddr: u64,
        _uaddr2: u64,
        _nr_wake: u32,
        _nr_requeue: u32,
    ) -> (u32, u32) {
        (0, 0)
    }

    /// Returns `true` if direct child `pid` has already completed `execve(2)`.
    fn has_child_execed(&self, _pid: i32) -> bool {
        false
    }

    /// Notify parent VMM of our current `/proc/<pid>/stat` state (`'R'` or `'S'`).
    fn on_proc_state(&self, _state: char) {}

    /// Query a direct child's current `/proc/<pid>/stat` state (`'R'`, `'S'`, `'T'`).
    fn child_proc_state(&self, _pid: i32) -> Option<char> {
        None
    }

    /// Forward a guest filesystem inotify event up to parent/ancestor processes
    /// across Darwin `posix_spawn("--fork-child")` boundaries (`inotify11`).
    fn on_inotify_event(&self, _vpath: &str, _mask: u32, _cookie: u32) {}

    /// Forward a guest mount-table change (`mount`/`umount2`) up to parent processes
    /// so `epoll_wait` on `/proc/mounts` wakes across Darwin fork boundaries (`epoll_wait10`).
    fn on_mount_change(&self) {}

    /// Notify parent VMM when this process updates its effective/real/saved UIDs or GIDs.
    fn on_cred_change(
        &self,
        _ruid: u32,
        _euid: u32,
        _suid: u32,
        _rgid: u32,
        _egid: u32,
        _sgid: u32,
    ) {
    }

    /// Query another live sandbox process's `(ruid, euid, suid, rgid, egid, sgid)`.
    fn get_process_creds(&self, _pid: i32) -> Option<(u32, u32, u32, u32, u32, u32)> {
        None
    }

    /// Query whether `pid` refers to a live process in this sandbox (parent, child, or sibling).
    fn has_live_process(&self, _pid: i32) -> bool {
        false
    }

    /// Query or update scheduling `(policy, priority)` for another live sandbox process.
    fn get_process_sched_param(&self, _pid: i32) -> Option<(u32, i32)> {
        None
    }

    fn set_process_sched_param(
        &self,
        _pid: i32,
        _policy: Option<u32>,
        _priority: i32,
    ) -> Result<(), i32> {
        Err(hypercage_abi::errno::ESRCH)
    }

    /// Returns `true` if any running child currently belongs to process group `pgid`.
    fn has_child_pgid(&self, _pgid: u32) -> bool {
        false
    }

    /// Deliver `signum` to any child processes in process group `pgid` (e.g. `SIGWINCH` on `TIOCSWINSZ`).
    fn send_signal_to_pgid(&self, _pgid: u32, _signum: u32) -> i64 {
        0
    }

    /// Notify parent VMM of a SysV SHM `nattch` delta (`+1` attach, `-1` detach) across fork.
    fn on_shm_nattch_change(&self, _shmid: i32, _delta: i32) {}

    /// Synchronously drain any pending child SysV SHM `nattch` updates before `shmctl` reads them.
    fn sync_shm_nattch(&self) {}

    /// Notify parent VMM that this child executed the binary identified by `path_hash` (`ETXTBSY`).
    fn on_exec_path(&self, _path_hash: u64) {}

    /// Notify parent VMM that this child opened (`delta = 1`) or closed (`delta = -1`)
    /// a writable regular file identified by `path_hash` (`ETXTBSY`).
    fn on_writable_file_open(&self, _path_hash: u64, _delta: i32) {}

    /// Returns `true` if any running child is currently executing `path_hash` (`ETXTBSY`).
    fn is_remote_exec_path(&self, _path_hash: u64) -> bool {
        false
    }

    /// Returns `true` if any running child holds `path_hash` open for writing (`ETXTBSY`).
    fn has_remote_writable_path(&self, _path_hash: u64) -> bool {
        false
    }

    /// Optional live effective PPID override (e.g. after reparenting to a subreaper).
    fn effective_ppid(&self) -> Option<u32> {
        None
    }

    /// Optional live effective PGID override (e.g. after parent calls `setpgid(child, pgid)`).
    fn effective_pgid(&self) -> Option<u32> {
        None
    }

    /// Notify parent VMM that this child called `ptrace(PTRACE_TRACEME)`.
    fn on_ptrace_traceme(&self) {}

    /// Forward a `CLONE_FILES` child's `dup2`/`dup3` into the parent's shared FD table.
    fn on_clone_files_dup2(&self, _oldfd: i32, _newfd: i32, _cloexec: bool) {}

    /// Forward a `CLONE_FILES` child's `close` into the parent's shared FD table.
    fn on_clone_files_close(&self, _fd: i32) {}

    /// Forward a `CLONE_FILES` child's `close_range` (without `CLOSE_RANGE_UNSHARE`) into
    /// the parent's shared FD table.
    fn on_clone_files_close_range(&self, _first: u32, _last: u32, _flags: u32) {}

    /// Detach a `CLONE_FILES` child from the parent's shared FD table (`CLOSE_RANGE_UNSHARE`
    /// or `unshare(CLONE_FILES)`).
    fn on_clone_files_unshare(&self) {}

    /// Reattach a `CLONE_NEWIPC` child back to its parent's shared SysV IPC namespace
    /// when `setns(parent_ipc_fd, CLONE_NEWIPC)` is called (`setns02`).
    fn on_setns_ipc(&self, _sysvipc: &Arc<sysvipc::SysvIpcState>) -> bool {
        false
    }

    /// Notify the parent VMM of an `open()` on `host_path` so any active `F_SETLEASE`
    /// holder receives `SIGIO` and can release its lease (`fcntl33` / `fcntl33_64`).
    fn on_lease_break_open(
        &self,
        _host_path: &std::path::Path,
        _is_write: bool,
        _nonblock: bool,
    ) -> Result<(), i32> {
        Ok(())
    }

    /// Record that a non-unlocked `F_SETLEASE` lease has been acquired in the VM tree.
    fn on_lease_set(&self) {}

    /// Fast check: true if another process in the VM tree may hold a `F_SETLEASE` lease.
    fn has_any_remote_lease(&self) -> bool {
        false
    }

    /// Execute a `ptrace(2)` control operation (`ATTACH`/`SEIZE`/`DETACH`/`CONT`/`KILL`/
    /// `SYSCALL`/`SINGLESTEP`/`SETOPTIONS`) targeting child `pid`.
    fn on_ptrace_child(
        &self,
        _request: u64,
        _pid: i32,
        _addr: u64,
        _data: u64,
    ) -> Result<i64, i32> {
        Err(hypercage_abi::errno::ESRCH)
    }

    /// Read bytes from a stopped tracee (`PTRACE_PEEKDATA`/`PEEKTEXT`/`PEEKUSER`/`GETREGS`/
    /// `GETREGSET`/`GETSIGINFO`/`GETEVENTMSG`).
    fn on_ptrace_read(
        &self,
        _request: u64,
        _pid: i32,
        _addr: u64,
        _len: usize,
    ) -> Result<Vec<u8>, i32> {
        Err(hypercage_abi::errno::ESRCH)
    }

    /// Write bytes into a stopped tracee (`PTRACE_POKEDATA`/`POKETEXT`/`POKEUSER`/`SETREGS`/
    /// `SETREGSET`).
    fn on_ptrace_write(
        &self,
        _request: u64,
        _pid: i32,
        _addr: u64,
        _bytes: &[u8],
    ) -> Result<(), i32> {
        Err(hypercage_abi::errno::ESRCH)
    }

    /// Deliver an `O_ASYNC` (`F_SETOWN` / `F_SETSIG`) signal across forked processes (`fcntl31`).
    fn on_async_io_signal(&self, _owner_pid: i32, _owner_type: i32, _signum: u32) {}

    /// Notify parent/coordinator that data was written to `pipe_ino` (`EPOLLEXCLUSIVE` generation).
    fn on_pipe_write(&self, _pipe_ino: u64) {}

    /// Coordinate cross-process `EPOLLEXCLUSIVE` wakeup for `pipe_ino` (`epoll_wait16`).
    /// Returns `Some(true)` if this waiter won the exclusive wakeup, `Some(false)` if another
    /// waiter already claimed the current write generation, or `None` to use local state.
    fn try_claim_epoll_exclusive(&self, _pipe_ino: u64) -> Option<bool> {
        None
    }

    /// Forward a cross-PID `/proc/<pid>/{setgroups,uid_map,gid_map}` write to a live child.
    fn on_child_userns_write(&self, _pid: u32, _kind: ProcWritableKind, _data: &[u8]) {}

    /// Notify the VMM runtime that guest thread `tid` changed its nice value (`-20..=19`).
    fn on_nice_changed(&self, _tid: u32, _nice: i32) {}

    /// Read the calling host thread's real CPU time (`CLOCK_THREAD_CPUTIME_ID`).
    fn read_host_thread_cputime(&self) -> Option<(i64, i64)> {
        None
    }

    /// Read the host process's real CPU time (`CLOCK_PROCESS_CPUTIME_ID`).
    fn read_host_process_cputime(&self) -> Option<(i64, i64)> {
        None
    }

    /// Read a specific host thread's real CPU time (`pthread_getcpuclockid`).
    fn read_host_tid_cputime(&self, _host_tid: i32) -> Option<(i64, i64)> {
        None
    }

    /// Best-effort propagation of guest nice value (`-20..=19`) to calling host thread.
    fn set_host_thread_nice(&self, _nice: i32) {}
}

/// Result of dispatching a single Ring-3 guest syscall.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyscallOutcome {
    /// Resume Ring-3 guest execution with `RAX = ret`.
    Continue(i64),
    /// Terminate the entire thread group (`exit_group`) with exit status `code`.
    Exit(i32),
    /// Terminate only the calling guest thread (`exit`), waking `clear_child_tid`.
    ThreadExit(i32),
    /// Fork a new HyperCage child host process + fresh KVM VM.
    Fork(ForkRequest),
    /// Spawn a new 1:1 host OS thread + hardware vCPU sharing VM memory, FDs, and signals.
    CloneThread(CloneThreadRequest),
    /// Replace the current guest image in place (`execve`).
    Execve(ExecveRequest),
    /// Wait for a forked HyperCage child process (`wait4`).
    Wait4(Wait4Request),
    /// Wait for a forked HyperCage child process (`waitid`).
    WaitId(WaitIdRequest),
    /// Deliver a signal to another guest process (`kill` / `pidfd_send_signal`).
    Kill(KillRequest),
    /// Open a process file descriptor for a guest process (`pidfd_open`).
    PidFdOpen(PidFdOpenRequest),
    /// Create a host FIFO (`mknod`/`mknodat` with `S_IFIFO`).
    CreateFifo(CreateFifoRequest),
    /// Restore full Ring-3 x86_64 register state after `rt_sigreturn`.
    SigReturn(GuestRegs),
    /// Restore full EL0 AArch64 register state after `rt_sigreturn` (`X8 = 139`).
    SigReturnAarch64(Aarch64Regs),
}

/// Security and performance telemetry collected by the host-side translator.
#[derive(Debug, Default, Clone)]
pub struct AuditStats {
    pub total_syscalls: u64,
    pub syscall_counts: BTreeMap<u64, u64>,
    pub denied_syscalls: BTreeMap<u64, u64>,
    /// True when collected for an AArch64 guest (so `denied_syscalls` keys are raw AArch64 numbers).
    pub guest_arch_aarch64: bool,
    /// Active raw guest syscall number for the in-flight syscall (used by `record_denied` so
    /// AArch64 guests record raw AArch64 syscall numbers instead of canonicalized x86_64 constants).
    active_raw_nr: Option<u64>,
}

impl AuditStats {
    pub fn set_active_raw_nr(&mut self, raw: Option<u64>) -> Option<u64> {
        std::mem::replace(&mut self.active_raw_nr, raw)
    }

    pub fn record_syscall(&mut self, nr: u64) {
        self.total_syscalls += 1;
        *self.syscall_counts.entry(nr).or_insert(0) += 1;
    }

    pub fn record_denied(&mut self, nr: u64) {
        let key = self.active_raw_nr.unwrap_or(nr);
        *self.denied_syscalls.entry(key).or_insert(0) += 1;
    }

    pub fn total_denied(&self) -> u64 {
        self.denied_syscalls.values().sum()
    }
}

/// Per-process POSIX interval timer created by `timer_create(2)`.
#[derive(Debug, Clone)]
pub struct PosixTimer {
    pub clockid: i32,
    pub signum: u32,
    pub sigev_notify: i32,
    pub sigev_value: u64,
    pub value_ns: u64,
    pub interval_ns: u64,
    pub armed_at: Option<Instant>,
    pub abs_realtime_ns: Option<i128>,
    pub overrun: Arc<AtomicI32>,
}

#[derive(Debug, Clone, Copy)]
pub struct AioCompletionEvent {
    pub data: u64,
    pub obj: u64,
    pub res: i64,
    pub res2: i64,
}

#[derive(Debug, Clone)]
pub struct AioContext {
    pub max_events: u32,
    pub events: std::collections::VecDeque<AioCompletionEvent>,
}

/// Host-side userspace syscall translator for a Ring-3 guest thread (sharing
/// `JailedFs`, `SharedMemoryManager`, `FutexTable`, and `SignalState` across peer threads).
pub struct GuestKernel<R: PrivilegeRatchet> {
    pub config: KernelConfig,
    pub tid: u32,
    pub fs: JailedFs,
    pub vma: SharedMemoryManager,
    pub futex: Arc<FutexTable>,
    pub signals: Arc<SignalState>,
    pub alarm: Arc<AlarmTimer>,
    pub next_tid: Arc<AtomicU32>,
    pub exit_group_code: Arc<AtomicI32>,
    /// Non-zero when the process was terminated by a fatal signal (`WIFSIGNALED`).
    pub exit_group_signal: Arc<AtomicI32>,
    pub vdso_rt_sigreturn_addr: u64,
    pub vvar_addr: u64,
    pub ratchet: R,
    pub stats: AuditStats,
    pub guest_no_new_privs: bool,
    pub guest_seccomp_mode: u32,
    pub guest_seccomp_filters: usize,
    pub seccomp: Arc<SharedSeccompState>,
    pub cap_effective: u64,
    pub cap_permitted: u64,
    pub cap_inheritable: u64,
    pub cap_bounding: u64,
    pub cap_ambient: u64,
    pub securebits: u32,
    pub clear_child_tid: u64,
    pub robust_list_head: u64,
    pub umask: Arc<AtomicU32>,
    /// Thread/process name (`PR_SET_NAME` / `PR_GET_NAME` / `/proc/self/comm`, max 15 bytes).
    pub comm: String,
    /// Process dumpable flag (`PR_SET_DUMPABLE` / `PR_GET_DUMPABLE`, default 1).
    pub dumpable: u8,
    /// Parent-death signal (`PR_SET_PDEATHSIG` / `PR_GET_PDEATHSIG`).
    pub pdeathsig: u32,
    /// Child subreaper flag (`PR_SET_CHILD_SUBREAPER` / `PR_GET_CHILD_SUBREAPER`).
    pub child_subreaper: Arc<AtomicBool>,
    /// Inherited nearest ancestor subreaper PID (0 if none).
    pub ancestor_subreaper_pid: u32,
    /// UTS namespace hostname (`sethostname` / `uname` / `/proc/sys/kernel/hostname`).
    pub uts_nodename: Arc<Mutex<String>>,
    /// UTS namespace domainname (`setdomainname` / `uname` / `/proc/sys/kernel/domainname`).
    pub uts_domainname: Arc<Mutex<String>>,
    /// True once guest invoked `unshare(CLONE_NEWUSER)` (grants virtual namespace ops
    /// inside the sandbox without ever escalating host privileges).
    pub in_user_ns: Arc<AtomicBool>,
    /// Virtual user-namespace credentials & `/proc/self/{uid_map,gid_map,setgroups}` state.
    pub user_ns: Arc<Mutex<UserNsState>>,
    /// True once guest invoked `unshare(CLONE_NEWPID)` so the next forked child becomes PID 1.
    pub pid_ns_for_children: Arc<AtomicBool>,
    /// Supplementary group IDs (`getgroups` / `setgroups`).
    pub supplementary_groups: Arc<Mutex<Vec<u32>>>,
    /// PID of this process as seen by its parent's PID namespace (differs from
    /// `config.pid == 1` when forked after `unshare(CLONE_NEWPID)`).
    pub parent_ns_pid: i32,
    pub sigmask: u64,
    /// Temporary delivery sigmask active for one return-to-userspace signal check
    /// (used by `pselect6`/`ppoll`/`epoll_pwait` when interrupted by a signal that
    /// was temporarily unblocked by the syscall's `sigmask` argument).
    pub(crate) temp_sigmask_override: Option<u64>,
    /// Per-thread alternate signal stack `(ss_sp, ss_size, ss_flags)`.
    pub sigaltstack: (u64, u64, u32),
    /// Process-wide resource limits (`RLIMIT_*`, shared across `CLONE_THREAD` siblings).
    pub rlimits: Arc<Mutex<[LinuxRlimit; RLIM_NLIMITS]>>,
    /// Process nice value (`-20..=19`, default `0`; `getpriority` returns `20 - nice`).
    pub nice: Arc<AtomicI32>,
    /// Per-thread nice values (`guest_tid -> nice`), overriding process-default `nice`.
    pub thread_nice: Arc<Mutex<BTreeMap<u32, i32>>>,
    /// Mapping from live `guest_tid` to host kernel TID (`gettid`) for real per-thread CPU clocks.
    pub thread_host_tids: Arc<Mutex<BTreeMap<u32, i32>>>,
    /// Last sampled `(tv_sec, tv_nsec)` CPU time for recently exited threads (bounded).
    pub exited_thread_cputime: Arc<Mutex<BTreeMap<u32, (i64, i64)>>>,
    /// Virtual scheduling policy (`SCHED_OTHER = 0`, etc.), static priority (`0..=99`),
    /// `SCHED_RESET_ON_FORK` flag, and `SCHED_DEADLINE` `(runtime, deadline, period)` tuple.
    pub sched_policy: Arc<AtomicU32>,
    pub sched_priority: Arc<AtomicI32>,
    pub sched_reset_on_fork: Arc<AtomicBool>,
    pub sched_deadline: Arc<Mutex<(u64, u64, u64)>>,
    /// Per-child scheduling `(policy, priority)` map for cross-PID `sched_setparam`/`sched_getparam`.
    pub child_sched_params: Arc<Mutex<BTreeMap<i32, (u32, i32)>>>,
    /// Per-process CPU affinity bitmask (`sched_setaffinity`/`sched_getaffinity`/`getcpu`).
    pub sched_affinity_mask: Arc<AtomicU64>,
    /// In-VMM System V IPC subsystem (`msg*`, `sem*`, `shm*`).
    pub sysvipc: Arc<sysvipc::SysvIpcState>,
    /// Parent's SysV IPC namespace saved across `clone(CLONE_NEWIPC)` so `setns(parent_ipc_fd, CLONE_NEWIPC)`
    /// can restore full SHM/sem/msg visibility (`setns02`).
    pub parent_sysvipc: Option<Arc<sysvipc::SysvIpcState>>,
    /// In-VMM POSIX message queue registry (`mq_*`).
    pub posix_mq: Arc<sysvipc::PosixMqTable>,
    /// Per-process `prctl(PR_SET_TIMERSLACK)` slack in nanoseconds (default 50,000 ns).
    pub timer_slack_ns: Arc<AtomicU64>,
    /// Inherited default timer slack (`prctl(PR_SET_TIMERSLACK, 0)` resets to this value).
    pub default_timer_slack_ns: Arc<AtomicU64>,
    /// Per-process `prctl(PR_SET_TSC)` mode (`1` = `PR_TSC_ENABLE`, `2` = `PR_TSC_SIGSEGV`).
    pub tsc_mode: Arc<AtomicU32>,
    /// Per-process `personality(2)` execution domain bitmask.
    pub personality: Arc<AtomicU32>,
    /// Per-process virtualized x86 I/O privilege level (`iopl(2)`, 0..=3; never grants host port I/O).
    pub guest_iopl: u8,
    /// Per-process `ioprio_set(2)` / `ioprio_get(2)` I/O priority word (`(class << 13) | level`).
    pub ioprio: Arc<AtomicU32>,
    /// Clone flags shared with parent process (used by `kcmp(2)`).
    pub shared_with_parent_clone_flags: u64,
    /// Per-process `membarrier(2)` registered command bitmask.
    pub membarrier_registered: Arc<AtomicU32>,
    /// Per-process Linux AIO contexts (`io_setup` / `io_submit` / `io_getevents` / `io_destroy`).
    pub aio_contexts: Arc<Mutex<BTreeMap<u64, AioContext>>>,
    pub next_aio_ctx_id: Arc<AtomicU64>,
    /// Per-process POSIX timers (`timer_create` / `timer_settime` / `timer_gettime` / `timer_delete`).
    pub posix_timers: Arc<Mutex<BTreeMap<i32, PosixTimer>>>,
    pub next_posix_timer_id: Arc<AtomicI32>,
    pub next_child_pid: Arc<AtomicI32>,
    /// Tracked forked child guest PIDs -> exited flag (used for `/proc/<pid>/stat` and `pidfd`).
    pub known_children: Arc<Mutex<BTreeMap<i32, Arc<AtomicBool>>>>,
    /// Exit wait-status (`wstatus`) recorded for exited children (used by `PIDFD_GET_INFO` `PIDFD_INFO_EXIT`).
    pub known_child_wstatus: Arc<Mutex<BTreeMap<i32, i32>>>,
    /// Tracked forked child guest PIDs -> host PID (for authentic `/proc/<child>/stat` state).
    pub known_child_host_pids: Arc<Mutex<BTreeMap<i32, i32>>>,
    pub start_instant: Instant,
    /// Accumulated reaped child user/system ticks (10ms units) for `times(2)`.
    pub child_utime_ticks: Arc<AtomicU64>,
    pub child_stime_ticks: Arc<AtomicU64>,
    /// Host `CLOCK_MONOTONIC` duration captured at `start_instant` (synchronized with vDSO `vvar`).
    pub mono_base: Duration,
    /// Guest-virtualized clock offsets (`CLOCK_REALTIME` delta, `timens` offsets, virtual `adjtimex`).
    pub vtime: Arc<Mutex<VirtualTimeState>>,
    /// Active BSD process accounting output file (`acct(2)`), storing the canonical host path.
    pub acct_path: Arc<Mutex<Option<std::path::PathBuf>>>,
    /// Fast-path flag set once this process acquires any `F_SETLEASE` lease (avoids per-`openat` lease scans).
    pub any_local_lease: Arc<AtomicBool>,
    /// Optional wall-clock execution deadline for timeout enforcement.
    pub execution_deadline: Option<Instant>,
    /// Container `bpffs` + `SYS_BPF` engine (gated by `config.allow_container_bpf_keyring`).
    pub bpf: Arc<Mutex<hypercage_container::BpfSubsystem>>,
    /// Classic-BPF (`SO_ATTACH_FILTER`) socket filter registry (IDs `>= 0x8000_0000`).
    pub cbpf_socket_filters: Arc<Mutex<BTreeMap<u32, Arc<seccomp::GuestSocketFilter>>>>,
    pub next_cbpf_filter_id: Arc<AtomicU32>,
    /// Container Linux keyring engine (`add_key` / `request_key` / `keyctl`).
    pub keyring: Arc<Mutex<hypercage_container::KeyringSubsystem>>,
    /// Per-process namespace inode set (`/proc/self/ns/*`).
    pub namespaces: Arc<Mutex<hypercage_container::NamespaceSet>>,
    /// `/run/netns/*` `NSFS_MAGIC` bind-mount registry.
    pub netns_registry: Arc<Mutex<hypercage_container::NetnsRegistry>>,
    /// Cross-PID `/proc/<numeric_pid>/{uid_map,gid_map,setgroups}` table.
    pub proc_pid_maps: Arc<Mutex<hypercage_container::ProcPidNamespaceMap>>,
    /// Android Binder / Ashmem / DRM-KMS-PRIME device registry (gated by `config.allow_android_devices`).
    pub android: Arc<Mutex<hypercage_android::AndroidDeviceRegistry>>,
    /// Per-namespace Netfilter (`IPT_SO_*` / `IP6T_SO_*`) table state.
    pub netfilter: Arc<Mutex<hypercage_net::NetfilterState>>,
    /// Optional VMM hooks for cross-process `setpgid`/`setsid` and shared `futex_wake`.
    pub process_hooks: Option<Arc<dyn ProcessControlHooks>>,
    /// Optional syscall tracing (`HYPERCAGE_TRACE_SYSCALLS=1`, checked once at init).
    pub trace_syscalls: bool,
    rng_state: u64,
}

fn ensure_startup_nofile_limit() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let _ = hypercage_container::raise_nofile_limit(65_536);
    });
}

fn default_rlimits() -> [LinuxRlimit; RLIM_NLIMITS] {
    let mut lims = [LinuxRlimit {
        rlim_cur: u64::MAX,
        rlim_max: u64::MAX,
    }; RLIM_NLIMITS];
    lims[RLIMIT_STACK as usize] = LinuxRlimit {
        rlim_cur: 8 * 1024 * 1024,
        rlim_max: u64::MAX,
    };
    let (_host_cur, host_max) = hypercage_container::host_nofile_limits();
    let max_nofile = 65_536u64
        .min(host_max.saturating_sub(crate::vfs::VMM_FD_RESERVE))
        .max(crate::vfs::MIN_HOST_FD_BUDGET);
    lims[RLIMIT_NOFILE as usize] = LinuxRlimit {
        rlim_cur: 1024,
        rlim_max: max_nofile,
    };
    lims
}

impl<R: PrivilegeRatchet> GuestKernel<R> {
    pub fn new(
        config: KernelConfig,
        loaded: &LoadedImage,
        stdio: StdioMode,
        ratchet: R,
    ) -> Result<Self, std::io::Error> {
        ensure_startup_nofile_limit();
        let mut fs = JailedFs::new_with_cwd(
            &config.root_dir,
            config.root_writable,
            &config.ro_binds,
            config.initial_cwd.clone(),
            stdio,
        )?;
        for b in &config.rw_binds {
            fs.mount_rw_bind(&b.host_path, &b.guest_path)
                .map_err(std::io::Error::from_raw_os_error)?;
        }
        let mut cap_policy = config.capability_policy.clone();
        if config.allow_vulkan_unsafe {
            cap_policy.allow_vulkan_unsafe = true;
        }
        fs.set_capability_policy(cap_policy);
        if let Some(ref broker) = config.fuse_broker {
            fs.set_fuse_broker(Arc::clone(broker));
            fs.register_char_device(
                PathBuf::from("/dev/fuse"),
                Arc::new(FuseDeviceFactory::new(Arc::clone(broker))),
            );
        }
        if let Some(ref net_ctx) = config.virt_net {
            fs.set_virt_net(net_ctx.clone());
        }
        if let Some(ref lock_backend) = config.host_lock_backend {
            lock_backend.register_pid_mapping(std::process::id() as i32, config.pid as i32);
            fs.set_host_lock_backend(Arc::clone(lock_backend));
        }
        if let Some(ref bridge) = config.container_proc_bridge {
            fs.set_container_proc_bridge(Arc::clone(bridge));
        }
        fs.set_seccomp_vmm(config.seccomp_vmm);
        if !config.exe_path.is_empty() {
            let exe_host = if config.root_dir == std::path::Path::new("/") {
                PathBuf::from(&config.exe_path)
            } else {
                config
                    .root_dir
                    .join(config.exe_path.trim_start_matches('/'))
            };
            if exe_host.exists() {
                fs.register_exec_path(&exe_host);
            }
        }
        let android = Arc::new(Mutex::new(
            hypercage_android::AndroidDeviceRegistry::new(),
        ));
        if config.allow_android_devices {
            for dev_path in [
                hypercage_android::DEV_BINDER,
                hypercage_android::DEV_HWBINDER,
                hypercage_android::DEV_VNDBINDER,
                hypercage_android::DEV_ASHMEM,
            ] {
                fs.register_char_device(
                    PathBuf::from(dev_path),
                    Arc::new(AndroidCharDeviceFactory {
                        path: dev_path.to_string(),
                        registry: Arc::clone(&android),
                        pid: config.pid,
                        euid: config.uid,
                    }),
                );
            }
        }
        if config.allow_android_devices || config.allow_drm_virtual {
            for dev_path in [
                hypercage_android::DEV_DRI_CARD0,
                hypercage_android::DEV_DRI_RENDERD128,
            ] {
                fs.register_char_device(
                    PathBuf::from(dev_path),
                    Arc::new(AndroidCharDeviceFactory {
                        path: dev_path.to_string(),
                        registry: Arc::clone(&android),
                        pid: config.pid,
                        euid: config.uid,
                    }),
                );
            }
        }
        for (path, factory) in &config.custom_devices {
            fs.register_char_device(path.clone(), Arc::clone(factory));
        }
        for tmpfs_path in &config.tmpfs_mounts {
            let _ = fs.mount_shared_tmpfs(tmpfs_path);
        }
        let user_ns = Arc::new(Mutex::new(UserNsState::new(config.uid, config.gid)));
        fs.set_user_ns(Arc::clone(&user_ns));
        let proc_pid_maps = Arc::new(Mutex::new(hypercage_container::ProcPidNamespaceMap::new()));
        fs.set_proc_pid_maps(Arc::clone(&proc_pid_maps));
        let vma = SharedMemoryManager::with_initial_mappings(
            loaded.brk_start,
            loaded.mmap_top,
            &loaded.initial_mappings,
        );
        vma.set_allow_jit_wx(config.allow_jit_wx);
        let seed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x9E37_79B9_7F4A_7C15);
        let tid = config.pid;
        let next_child_pid = Arc::new(AtomicI32::new((config.pid as i32).saturating_add(1)));
        let next_tid = Arc::new(AtomicU32::new(config.pid.saturating_add(1)));
        let event_bus = fs.event_bus();
        let signals = Arc::new(SignalState::new(tid, Arc::clone(&event_bus)));
        let futex = Arc::new(FutexTable::new());
        let alarm = AlarmTimer::new(Arc::clone(&signals), Arc::clone(&futex), event_bus);

        let initial_comm = Path::new(&config.exe_path)
            .file_name()
            .map(|s| s.to_string_lossy().chars().take(15).collect::<String>())
            .unwrap_or_else(|| "guest".to_string());

        let initial_cap_effective = config.initial_cap_effective;
        let initial_cap_permitted = config.initial_cap_permitted;
        let initial_cap_inheritable = config.initial_cap_inheritable;
        let initial_cap_bounding = config.initial_cap_bounding;

        let initial_pid = config.pid as i32;
        let initial_uid = config.uid;
        let initial_gid = config.gid;
        let supplementary_groups = Arc::new(Mutex::new(vec![initial_gid]));
        let sysvipc = Arc::new(sysvipc::SysvIpcState::new());
        let vtime = Arc::new(Mutex::new(VirtualTimeState::default()));
        let known_children = Arc::new(Mutex::new(BTreeMap::new()));
        fs.set_sysvipc(Arc::clone(&sysvipc));
        fs.set_vtime(Arc::clone(&vtime));
        vma.set_max_map_count_shared(fs.vm_max_map_count_shared());
        fs.set_next_child_pid(Arc::clone(&next_child_pid));
        fs.set_known_children(Arc::clone(&known_children));
        fs.set_guest_cred_sources(
            initial_uid,
            initial_gid,
            Arc::clone(&supplementary_groups),
            initial_cap_effective,
        );
        Ok(Self {
            config,
            tid,
            fs,
            vma,
            futex,
            signals,
            alarm,
            next_tid,
            exit_group_code: Arc::new(AtomicI32::new(-1)),
            exit_group_signal: Arc::new(AtomicI32::new(0)),
            vdso_rt_sigreturn_addr: loaded.vdso_rt_sigreturn_addr,
            vvar_addr: loaded.vvar_addr,
            ratchet,
            stats: AuditStats::default(),
            guest_no_new_privs: false,
            guest_seccomp_mode: 0,
            guest_seccomp_filters: 0,
            seccomp: SharedSeccompState::new(tid),
            cap_effective: initial_cap_effective,
            cap_permitted: initial_cap_permitted,
            cap_inheritable: initial_cap_inheritable,
            cap_bounding: initial_cap_bounding,
            cap_ambient: 0,
            securebits: 0,
            clear_child_tid: 0,
            robust_list_head: 0,
            umask: Arc::new(AtomicU32::new(0o022)),
            comm: initial_comm,
            dumpable: 1,
            pdeathsig: 0,
            child_subreaper: Arc::new(AtomicBool::new(false)),
            ancestor_subreaper_pid: 0,
            uts_nodename: Arc::new(Mutex::new("hypercage".to_string())),
            uts_domainname: Arc::new(Mutex::new("(none)".to_string())),
            in_user_ns: Arc::new(AtomicBool::new(false)),
            user_ns,
            pid_ns_for_children: Arc::new(AtomicBool::new(false)),
            supplementary_groups,
            parent_ns_pid: initial_pid,
            sigmask: 0,
            temp_sigmask_override: None,
            sigaltstack: (0, 0, hypercage_abi::syscall::SS_DISABLE),
            rlimits: {
                let mut lims = default_rlimits();
                let mapped_stack = loaded.stack_top.saturating_sub(loaded.stack_bottom);
                if mapped_stack > lims[RLIMIT_STACK as usize].rlim_cur {
                    lims[RLIMIT_STACK as usize].rlim_cur = mapped_stack;
                }
                Arc::new(Mutex::new(lims))
            },
            nice: Arc::new(AtomicI32::new(0)),
            thread_nice: Arc::new(Mutex::new(BTreeMap::new())),
            thread_host_tids: Arc::new(Mutex::new(BTreeMap::new())),
            exited_thread_cputime: Arc::new(Mutex::new(BTreeMap::new())),
            sched_policy: Arc::new(AtomicU32::new(0)),
            sched_priority: Arc::new(AtomicI32::new(0)),
            sched_reset_on_fork: Arc::new(AtomicBool::new(false)),
            sched_deadline: Arc::new(Mutex::new((0, 0, 0))),
            child_sched_params: Arc::new(Mutex::new(BTreeMap::new())),
            sched_affinity_mask: Arc::new(AtomicU64::new(0x3)),
            sysvipc,
            parent_sysvipc: None,
            posix_mq: Arc::new(sysvipc::PosixMqTable::new()),
            timer_slack_ns: Arc::new(AtomicU64::new(50_000)),
            default_timer_slack_ns: Arc::new(AtomicU64::new(50_000)),
            tsc_mode: Arc::new(AtomicU32::new(1)),
            personality: Arc::new(AtomicU32::new(0)),
            guest_iopl: 0,
            ioprio: Arc::new(AtomicU32::new((2 << 13) | 4)), // IOPRIO_CLASS_BE, prio 4
            shared_with_parent_clone_flags: 0,
            membarrier_registered: Arc::new(AtomicU32::new(0)),
            aio_contexts: Arc::new(Mutex::new(BTreeMap::new())),
            next_aio_ctx_id: Arc::new(AtomicU64::new(0x1000)),
            posix_timers: Arc::new(Mutex::new(BTreeMap::new())),
            next_posix_timer_id: Arc::new(AtomicI32::new(0)),
            next_child_pid,
            known_children,
            known_child_wstatus: Arc::new(Mutex::new(BTreeMap::new())),
            known_child_host_pids: Arc::new(Mutex::new(BTreeMap::new())),
            start_instant: Instant::now(),
            child_utime_ticks: Arc::new(AtomicU64::new(0)),
            child_stime_ticks: Arc::new(AtomicU64::new(0)),
            mono_base: Duration::ZERO,
            vtime,
            acct_path: Arc::new(Mutex::new(None)),
            any_local_lease: Arc::new(AtomicBool::new(false)),
            execution_deadline: None,
            bpf: Arc::new(Mutex::new(hypercage_container::BpfSubsystem::new())),
            cbpf_socket_filters: Arc::new(Mutex::new(BTreeMap::new())),
            next_cbpf_filter_id: Arc::new(AtomicU32::new(1)),
            keyring: Arc::new(Mutex::new(hypercage_container::KeyringSubsystem::new())),
            namespaces: Arc::new(Mutex::new(hypercage_container::NamespaceSet::initial())),
            netns_registry: Arc::new(Mutex::new(hypercage_container::NetnsRegistry::new())),
            proc_pid_maps,
            android,
            netfilter: Arc::new(Mutex::new(hypercage_net::NetfilterState::new())),
            process_hooks: None,
            trace_syscalls: std::env::var_os("HYPERCAGE_TRACE_SYSCALLS").is_some(),
            rng_state: seed ^ 0xA076_1D64_78BD_642F,
        })
    }

    /// Create a peer thread `GuestKernel` for `clone(CLONE_VM | CLONE_THREAD)` sharing
    /// the same FD table (`JailedFs`), VMA table (`SharedMemoryManager`), `FutexTable`,
    /// `SignalState`, and TID allocator, with its own `tid`, `sigmask`, and `clear_child_tid`.
    pub fn clone_for_thread<R2: PrivilegeRatchet>(
        &self,
        child_tid: u32,
        clear_child_tid: u64,
        ratchet: R2,
    ) -> GuestKernel<R2> {
        self.signals.register_thread(child_tid);
        self.seccomp.register_child_thread(self.tid, child_tid);
        GuestKernel {
            config: self.config.clone(),
            tid: child_tid,
            fs: self.fs.clone(),
            vma: self.vma.clone(),
            futex: Arc::clone(&self.futex),
            signals: Arc::clone(&self.signals),
            alarm: Arc::clone(&self.alarm),
            next_tid: Arc::clone(&self.next_tid),
            exit_group_code: Arc::clone(&self.exit_group_code),
            exit_group_signal: Arc::clone(&self.exit_group_signal),
            vdso_rt_sigreturn_addr: self.vdso_rt_sigreturn_addr,
            vvar_addr: self.vvar_addr,
            ratchet,
            stats: AuditStats::default(),
            guest_no_new_privs: self.guest_no_new_privs,
            guest_seccomp_mode: self.seccomp.mode_for(child_tid).max(self.guest_seccomp_mode),
            guest_seccomp_filters: self
                .seccomp
                .filter_count_for(child_tid)
                .max(self.guest_seccomp_filters),
            seccomp: Arc::clone(&self.seccomp),
            cap_effective: self.cap_effective,
            cap_permitted: self.cap_permitted,
            cap_inheritable: self.cap_inheritable,
            cap_bounding: self.cap_bounding,
            cap_ambient: self.cap_ambient,
            securebits: self.securebits,
            clear_child_tid,
            robust_list_head: 0,
            umask: Arc::clone(&self.umask),
            comm: self.comm.clone(),
            dumpable: self.dumpable,
            pdeathsig: self.pdeathsig,
            child_subreaper: Arc::clone(&self.child_subreaper),
            ancestor_subreaper_pid: self.ancestor_subreaper_pid,
            uts_nodename: Arc::clone(&self.uts_nodename),
            uts_domainname: Arc::clone(&self.uts_domainname),
            in_user_ns: Arc::clone(&self.in_user_ns),
            user_ns: Arc::clone(&self.user_ns),
            pid_ns_for_children: Arc::clone(&self.pid_ns_for_children),
            supplementary_groups: Arc::clone(&self.supplementary_groups),
            parent_ns_pid: self.parent_ns_pid,
            sigmask: self.sigmask,
            temp_sigmask_override: None,
            sigaltstack: (0, 0, hypercage_abi::syscall::SS_DISABLE),
            rlimits: Arc::clone(&self.rlimits),
            nice: Arc::clone(&self.nice),
            thread_nice: {
                let parent_nice = self.thread_nice_for(self.tid);
                self.thread_nice.lock().unwrap().insert(child_tid, parent_nice);
                Arc::clone(&self.thread_nice)
            },
            thread_host_tids: Arc::clone(&self.thread_host_tids),
            exited_thread_cputime: Arc::clone(&self.exited_thread_cputime),
            sched_policy: Arc::clone(&self.sched_policy),
            sched_priority: Arc::clone(&self.sched_priority),
            sched_reset_on_fork: Arc::clone(&self.sched_reset_on_fork),
            sched_deadline: Arc::clone(&self.sched_deadline),
            child_sched_params: Arc::clone(&self.child_sched_params),
            sched_affinity_mask: Arc::clone(&self.sched_affinity_mask),
            sysvipc: Arc::clone(&self.sysvipc),
            parent_sysvipc: self.parent_sysvipc.clone(),
            posix_mq: Arc::clone(&self.posix_mq),
            timer_slack_ns: Arc::clone(&self.timer_slack_ns),
            default_timer_slack_ns: Arc::clone(&self.default_timer_slack_ns),
            tsc_mode: Arc::clone(&self.tsc_mode),
            personality: Arc::clone(&self.personality),
            guest_iopl: self.guest_iopl,
            ioprio: Arc::clone(&self.ioprio),
            shared_with_parent_clone_flags: self.shared_with_parent_clone_flags,
            membarrier_registered: Arc::clone(&self.membarrier_registered),
            aio_contexts: Arc::clone(&self.aio_contexts),
            next_aio_ctx_id: Arc::clone(&self.next_aio_ctx_id),
            posix_timers: Arc::clone(&self.posix_timers),
            next_posix_timer_id: Arc::clone(&self.next_posix_timer_id),
            next_child_pid: Arc::clone(&self.next_child_pid),
            known_children: Arc::clone(&self.known_children),
            known_child_wstatus: Arc::clone(&self.known_child_wstatus),
            known_child_host_pids: Arc::clone(&self.known_child_host_pids),
            start_instant: self.start_instant,
            child_utime_ticks: Arc::clone(&self.child_utime_ticks),
            child_stime_ticks: Arc::clone(&self.child_stime_ticks),
            mono_base: self.mono_base,
            vtime: Arc::clone(&self.vtime),
            acct_path: Arc::clone(&self.acct_path),
            any_local_lease: Arc::clone(&self.any_local_lease),
            execution_deadline: self.execution_deadline,
            bpf: Arc::clone(&self.bpf),
            cbpf_socket_filters: Arc::clone(&self.cbpf_socket_filters),
            next_cbpf_filter_id: Arc::clone(&self.next_cbpf_filter_id),
            keyring: Arc::clone(&self.keyring),
            namespaces: Arc::clone(&self.namespaces),
            netns_registry: Arc::clone(&self.netns_registry),
            proc_pid_maps: Arc::clone(&self.proc_pid_maps),
            android: Arc::clone(&self.android),
            netfilter: Arc::clone(&self.netfilter),
            process_hooks: self.process_hooks.clone(),
            trace_syscalls: self.trace_syscalls,
            rng_state: self.rng_state ^ u64::from(child_tid).wrapping_mul(0x9E37_79B9_7F4A_7C15),
        }
    }

    /// Create an in-VM waitable child for `clone(CLONE_VM | ...)` without `CLONE_THREAD`.
    /// Shares VM memory, FD table, cwd, futex table, and signal handlers with the parent,
    /// while owning a distinct child PID (`ppid = parent.pid`) and isolated `exit_group` state
    /// so the child calling `exit_group(status)` terminates only the child vCPU thread.
    pub fn clone_for_waitable_vm_child<R2: PrivilegeRatchet>(
        &self,
        child_pid: i32,
        clear_child_tid: u64,
        clone_fs: bool,
        clone_files: bool,
        clone_sighand: bool,
        clone_newnet: bool,
        ratchet: R2,
    ) -> GuestKernel<R2> {
        let mut child = self.clone_for_thread(child_pid as u32, clear_child_tid, ratchet);
        if !clone_files || clone_newnet {
            child.fs = self.fs.clone_for_vfork(clone_fs);
        }
        if clone_newnet {
            child.fs.reset_netns_sysctls();
        }
        if !clone_fs {
            child.umask = Arc::new(AtomicU32::new(self.umask.load(Ordering::Acquire)));
        }
        if !clone_sighand {
            // `clone_for_thread` registered `child_pid` on the parent's `SignalState`; remove
            // it before detaching `child.signals` so parent `/proc/self/task` (`st_nlink`) never
            // leaks the waitable child's TID after exit (Chromium `IsSingleThreaded`).
            self.signals.unregister_thread(child_pid as u32);
            child.signals = Arc::new(
                self.signals
                    .fork_child(child_pid as u32, child.fs.event_bus()),
            );
        }
        child.config.ppid = self.config.pid;
        child.config.pid = child_pid as u32;
        let mut shared_flags = hypercage_abi::syscall::CLONE_VM;
        if clone_fs {
            shared_flags |= hypercage_abi::syscall::CLONE_FS;
        }
        if clone_files {
            shared_flags |= hypercage_abi::syscall::CLONE_FILES;
        }
        if clone_sighand {
            shared_flags |= hypercage_abi::syscall::CLONE_SIGHAND;
        }
        child.shared_with_parent_clone_flags = shared_flags;
        child.tsc_mode = Arc::new(AtomicU32::new(self.tsc_mode.load(Ordering::Acquire)));
        child.process_hooks = None;
        child.exit_group_code = Arc::new(AtomicI32::new(-1));
        child.exit_group_signal = Arc::new(AtomicI32::new(0));
        child
    }

    pub fn is_timed_out(&self) -> bool {
        self.execution_deadline
            .is_some_and(|dl| Instant::now() >= dl)
    }

    /// Return the effective nice value (`-20..=19`) for `tid` (falling back to process nice).
    pub fn thread_nice_for(&self, tid: u32) -> i32 {
        self.thread_nice
            .lock()
            .unwrap()
            .get(&tid)
            .copied()
            .unwrap_or_else(|| self.nice.load(Ordering::Acquire))
    }

    /// Record the host kernel TID (`gettid`) backing `guest_tid` so `pthread_getcpuclockid`
    /// reads real per-thread CPU time from the host Linux scheduler.
    pub fn register_thread_host_tid(&self, guest_tid: u32, host_tid: i32) {
        if host_tid > 0 {
            self.thread_host_tids
                .lock()
                .unwrap()
                .insert(guest_tid, host_tid);
        }
        self.exited_thread_cputime
            .lock()
            .unwrap()
            .remove(&guest_tid);
    }

    /// Perform Linux thread-exit cleanup: zero `*clear_child_tid`, wake 1 futex waiter on
    /// `clear_child_tid` (`pthread_join`), and unregister `self.tid` from `SignalState`.
    pub fn handle_thread_exit<M: GuestMemory>(&mut self, mem: &mut M) {
        if let Some(ts) = self
            .process_hooks
            .as_ref()
            .and_then(|h| h.read_host_thread_cputime())
        {
            let mut exited = self.exited_thread_cputime.lock().unwrap();
            if exited.len() >= 256 {
                if let Some(&first_key) = exited.keys().next() {
                    exited.remove(&first_key);
                }
            }
            exited.insert(self.tid, ts);
        }
        self.thread_host_tids.lock().unwrap().remove(&self.tid);
        self.thread_nice.lock().unwrap().remove(&self.tid);
        if self.clear_child_tid != 0 {
            let addr = self.clear_child_tid;
            if let Some(shared) = mem.shared_memory() {
                let _ = shared.atomic_store_u32(addr, 0, Ordering::Release);
                let _ = shared.host_shared_futex_wake(addr, 1, FUTEX_BITSET_MATCH_ANY);
            } else {
                let _ = mem.write_u32(addr, 0);
            }
            let _ = self.futex.wake(addr, 1, FUTEX_BITSET_MATCH_ANY);
            self.clear_child_tid = 0;
        }
        self.signals.unregister_thread(self.tid);
        self.seccomp.unregister_thread(self.tid);
    }

    /// Signal all threads in this process group that `exit_group(code)` was called.
    pub fn signal_process_exit(&self, code: i32) {
        let _ = self.exit_group_code.compare_exchange(
            -1,
            code & 0xFF,
            Ordering::SeqCst,
            Ordering::SeqCst,
        );
        self.futex.wake_all_for_exit();
        self.fs.event_bus().notify();
    }

    /// Return `0x80` (`WCOREDUMP`) when `sig` is a core-dumping signal and `RLIMIT_CORE > 0`.
    pub fn core_dump_wstatus_bit(&self, sig: i32) -> i32 {
        let sig_num = (sig & 0x7F) as u32;
        if !signal_dumps_core(sig_num) || self.dumpable == 0 {
            return 0;
        }
        let rlim_core = self.rlimits.lock().unwrap()[RLIMIT_CORE as usize].rlim_cur;
        if rlim_core > 0 { 0x80 } else { 0 }
    }

    /// Write a minimal ELF64 `ET_CORE` dump honoring `MADV_DONTDUMP`/`MADV_DODUMP`,
    /// `PR_SET_DUMPABLE`, `RLIMIT_CORE`, and `/proc/sys/kernel/core_pattern` when a
    /// guest terminates via a core-dumping signal and a file-backed `core_pattern` is configured.
    pub fn maybe_write_core_dump<M: GuestMemory>(&mut self, mem: &M, sig: i32) {
        if self.core_dump_wstatus_bit(sig) == 0 {
            return;
        }
        let pattern = self.fs.core_pattern();
        let trimmed = pattern.trim();
        if trimmed.is_empty() || trimmed.starts_with('|') {
            return;
        }
        let rlim_core = self.rlimits.lock().unwrap()[RLIMIT_CORE as usize].rlim_cur;
        let max_bytes = (rlim_core.min(32 * 1024 * 1024)) as usize;
        if max_bytes < 64 {
            return;
        }
        let (uid, gid) = {
            let u = self.user_ns.lock().unwrap();
            (u.ruid, u.rgid)
        };
        let mut expanded = String::with_capacity(trimmed.len() + 32);
        let mut chars = trimmed.chars();
        while let Some(c) = chars.next() {
            if c == '%' {
                match chars.next() {
                    Some('%') => expanded.push('%'),
                    Some('p') | Some('P') => expanded.push_str(&self.config.pid.to_string()),
                    Some('e') | Some('E') => expanded.push_str(&self.comm),
                    Some('u') => expanded.push_str(&uid.to_string()),
                    Some('g') => expanded.push_str(&gid.to_string()),
                    Some('s') => expanded.push_str(&(sig & 0x7F).to_string()),
                    Some(other) => {
                        expanded.push('%');
                        expanded.push(other);
                    }
                    None => expanded.push('%'),
                }
            } else {
                expanded.push(c);
            }
        }
        if expanded.is_empty() {
            return;
        }

        const PAGE: u64 = 4096;
        let ranges = self.vma.collect_dumpable_ranges();
        let mut segments: Vec<(u64, Vec<u8>)> = Vec::new();
        let mut total_data = 0usize;
        let budget = max_bytes.saturating_sub(4096);
        let mut page_buf = [0u8; 4096];
        for (start, len) in ranges {
            if total_data >= budget {
                break;
            }
            let end = start.saturating_add(len);
            let mut cur = start;
            let mut seg_start = 0u64;
            let mut seg_bytes: Vec<u8> = Vec::new();
            while cur < end && total_data < budget {
                let take = (end - cur).min(PAGE) as usize;
                let take = take.min(budget - total_data);
                if mem.read_bytes(cur, &mut page_buf[..take]).is_ok() {
                    if seg_bytes.is_empty() {
                        seg_start = cur;
                    }
                    seg_bytes.extend_from_slice(&page_buf[..take]);
                    total_data += take;
                } else if !seg_bytes.is_empty() {
                    segments.push((seg_start, std::mem::take(&mut seg_bytes)));
                }
                cur = cur.saturating_add(take as u64);
                if take == 0 {
                    break;
                }
            }
            if !seg_bytes.is_empty() {
                segments.push((seg_start, seg_bytes));
            }
        }

        // Build valid minimal ELF64 ET_CORE image with PT_LOAD segments.
        let phnum = segments.len().min(u16::MAX as usize);
        let ehdr_size: usize = 64;
        let phdr_size: usize = 56;
        let data_start = ehdr_size + phnum * phdr_size;
        let mut out = Vec::with_capacity((data_start + total_data).min(max_bytes));
        // ELF64 header
        let mut ehdr = [0u8; 64];
        ehdr[0..4].copy_from_slice(b"\x7fELF");
        ehdr[4] = 2; // ELFCLASS64
        ehdr[5] = 1; // ELFDATA2LSB
        ehdr[6] = 1; // EV_CURRENT
        ehdr[16..18].copy_from_slice(&4u16.to_le_bytes()); // ET_CORE
        ehdr[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        ehdr[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
        ehdr[32..40].copy_from_slice(&(ehdr_size as u64).to_le_bytes()); // e_phoff
        ehdr[52..54].copy_from_slice(&(ehdr_size as u16).to_le_bytes()); // e_ehsize
        ehdr[54..56].copy_from_slice(&(phdr_size as u16).to_le_bytes()); // e_phentsize
        ehdr[56..58].copy_from_slice(&(phnum as u16).to_le_bytes()); // e_phnum
        out.extend_from_slice(&ehdr);
        let mut file_off = data_start as u64;
        for (vaddr, bytes) in segments.iter().take(phnum) {
            let mut phdr = [0u8; 56];
            phdr[0..4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
            phdr[4..8].copy_from_slice(&6u32.to_le_bytes()); // PF_R | PF_W
            phdr[8..16].copy_from_slice(&file_off.to_le_bytes());
            phdr[16..24].copy_from_slice(&vaddr.to_le_bytes());
            phdr[24..32].copy_from_slice(&vaddr.to_le_bytes());
            phdr[32..40].copy_from_slice(&(bytes.len() as u64).to_le_bytes());
            phdr[40..48].copy_from_slice(&(bytes.len() as u64).to_le_bytes());
            phdr[48..56].copy_from_slice(&PAGE.to_le_bytes());
            out.extend_from_slice(&phdr);
            file_off = file_off.saturating_add(bytes.len() as u64);
        }
        for (_, bytes) in segments.iter().take(phnum) {
            if out.len() >= max_bytes {
                break;
            }
            let take = bytes.len().min(max_bytes - out.len());
            out.extend_from_slice(&bytes[..take]);
        }

        const O_WRONLY: i32 = 1;
        const O_CREAT: i32 = 0o100;
        const O_TRUNC: i32 = 0o1000;
        let snap = self.proc_snapshot();
        if let Ok(fd) = self.fs.openat_with_mode(
            hypercage_abi::syscall::AT_FDCWD,
            &expanded,
            O_WRONLY | O_CREAT | O_TRUNC,
            0o600,
            0,
            &snap,
        ) {
            let mut off = 0usize;
            while off < out.len() {
                match self.fs.write_file_at(fd, off as u64, &out[off..]) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => off += n,
                }
            }
            let _ = self.fs.close(fd);
        }
    }

    /// Signal all threads in this process group that a fatal signal `sig` terminated the process.
    pub fn signal_process_exit_signal(&self, sig: i32) {
        let sig_num = sig & 0x7F;
        let _ = self.exit_group_signal.compare_exchange(
            0,
            sig_num,
            Ordering::SeqCst,
            Ordering::SeqCst,
        );
        self.signal_process_exit(128 + sig_num);
    }

    /// Check if any unblocked signal is pending for this thread and prepare a Ring-3
    /// `rt_sigframe` delivery or default termination.
    pub fn try_deliver_pending_signal<M: GuestMemory>(
        &mut self,
        mem: &mut M,
        syscall_regs: &GuestRegs,
        syscall_ret: i64,
    ) -> Result<Option<SignalDelivery>, i32> {
        if !self.signals.has_any_pending_fast() {
            self.temp_sigmask_override = None;
            return Ok(None);
        }
        let orig_nr = syscall_regs.rax;
        let restartable = match orig_nr {
            SYS_READ | SYS_WRITE | SYS_READV | SYS_WRITEV | SYS_WAIT4 | SYS_WAITID
            | SYS_ACCEPT | SYS_ACCEPT4 | SYS_RECVFROM | SYS_RECVMSG | SYS_SENDTO | SYS_SENDMSG
            | SYS_FLOCK => Some(orig_nr),
            // `futex` without a timeout is restartable under `SA_RESTART`.
            SYS_FUTEX if syscall_regs.r10 == 0 => Some(orig_nr),
            _ => None,
        };
        let mut interrupted = *syscall_regs;
        // Preserve original syscall number in `rax` when delivering `SECCOMP_RET_TRAP` `SIGSYS`
        // (Linux delivers SIGSYS before any syscall return value overwrites `rax`; the handler
        // writes the brokered return value into `ucontext->uc_mcontext.gregs[REG_RAX]`).
        if !self.signals.has_pending_seccomp_sigsys(self.tid) {
            interrupted.rax = syscall_ret as u64;
        }
        let saved_sigmask = self.sigmask;
        let delivery_sigmask = self.temp_sigmask_override.take().unwrap_or(saved_sigmask);
        let delivery = self.signals.try_deliver(
            mem,
            self.tid,
            delivery_sigmask,
            saved_sigmask,
            &interrupted,
            self.vdso_rt_sigreturn_addr,
            restartable,
            self.sigaltstack,
        )?;
        if let Some(SignalDelivery::InvokeHandler { new_sigmask, .. }) = delivery {
            self.sigmask = new_sigmask;
        }
        Ok(delivery)
    }

    /// Check if any unblocked signal is pending for this thread after an async Ring-3
    /// vCPU interrupt (preserving `interrupted_regs.rip` and `rflags` verbatim).
    pub fn try_deliver_async_interrupt_signal<M: GuestMemory>(
        &mut self,
        mem: &mut M,
        interrupted_regs: &GuestRegs,
    ) -> Result<Option<SignalDelivery>, i32> {
        if !self.signals.has_any_pending_fast() {
            self.temp_sigmask_override = None;
            return Ok(None);
        }
        let saved_sigmask = self.sigmask;
        let delivery_sigmask = self.temp_sigmask_override.take().unwrap_or(saved_sigmask);
        let delivery = self.signals.try_deliver_async_interrupt(
            mem,
            self.tid,
            delivery_sigmask,
            saved_sigmask,
            interrupted_regs,
            self.vdso_rt_sigreturn_addr,
            self.sigaltstack,
        )?;
        if let Some(SignalDelivery::InvokeHandler { new_sigmask, .. }) = delivery {
            self.sigmask = new_sigmask;
        }
        Ok(delivery)
    }

    /// Check if any unblocked signal is pending for this AArch64 EL0 thread and
    /// prepare an arm64 `rt_sigframe` delivery or default termination.
    pub fn try_deliver_pending_signal_aarch64<M: GuestMemory>(
        &mut self,
        mem: &mut M,
        syscall_regs: &Aarch64Regs,
        syscall_ret: i64,
    ) -> Result<Option<SignalDelivery>, i32> {
        if !self.signals.has_any_pending_fast() {
            self.temp_sigmask_override = None;
            return Ok(None);
        }
        let raw_nr = syscall_regs.x[8];
        let canon = hypercage_abi::syscall::aarch64_to_x86_64(raw_nr);
        let orig_x0 = syscall_regs.x[0];
        let restartable = match canon {
            Some(
                SYS_READ | SYS_WRITE | SYS_READV | SYS_WRITEV | SYS_WAIT4 | SYS_WAITID
                | SYS_ACCEPT | SYS_ACCEPT4 | SYS_RECVFROM | SYS_RECVMSG | SYS_SENDTO
                | SYS_SENDMSG | SYS_FLOCK,
            ) => Some((raw_nr, orig_x0)),
            Some(SYS_FUTEX) if syscall_regs.x[3] == 0 => Some((raw_nr, orig_x0)),
            _ => None,
        };
        let mut interrupted = *syscall_regs;
        if !self.signals.has_pending_seccomp_sigsys(self.tid) {
            interrupted.x[0] = syscall_ret as u64;
        }
        let saved_sigmask = self.sigmask;
        let delivery_sigmask = self.temp_sigmask_override.take().unwrap_or(saved_sigmask);
        let delivery = self.signals.try_deliver_aarch64(
            mem,
            self.tid,
            delivery_sigmask,
            saved_sigmask,
            &interrupted,
            self.vdso_rt_sigreturn_addr,
            restartable,
            self.sigaltstack,
        )?;
        if let Some(SignalDelivery::InvokeAarch64Handler { new_sigmask, .. }) = delivery {
            self.sigmask = new_sigmask;
        }
        Ok(delivery)
    }

    /// Handle a Ring-3 `#PF` on a `userfaultfd`-registered page by enqueueing
    /// `UFFD_EVENT_PAGEFAULT` and suspending this vCPU thread until the handler
    /// resolves the page (`UFFDIO_COPY`/`ZEROPAGE`/`MOVE`/`CONTINUE`/`WRITEPROTECT`/
    /// `WAKE`/`POISON`/`UNREGISTER`) or closes the uffd.
    pub fn handle_uffd_page_fault(&self, cr2: u64, error_code: u64) -> Option<UffdFaultResolution> {
        let (uffd, page_va, flags) = self.vma.lookup_uffd_fault(cr2, error_code)?;
        let res = uffd.wait_for_page_fault(cr2, page_va, flags, self.tid, || {
            self.is_timed_out()
                || self.futex.is_exiting()
                || self.signals.has_unblocked_pending(self.tid, self.sigmask)
        });
        Some(res)
    }

    /// Attempt to deliver a synchronous hardware CPU fault (`#PF`/`#GP`/`#UD`/`#DE`/`#BP`)
    /// to a registered guest signal handler with full `ucontext_t` (`cr2`/`err`/`trapno`).
    pub fn try_deliver_fault_signal<M: GuestMemory>(
        &mut self,
        mem: &mut M,
        vector: u8,
        cr2: u64,
        error_code: u64,
        fault_regs: &GuestRegs,
    ) -> Result<Option<SignalDelivery>, i32> {
        let eff_vector = if vector == 14
            && (self.vma.is_shared_file_past_eof(cr2, 1) || self.vma.is_poisoned_page(cr2))
        {
            18 // SIGBUS (BUS_ADRERR)
        } else {
            vector
        };
        let delivery = self.signals.try_deliver_fault(
            mem,
            eff_vector,
            cr2,
            error_code,
            self.sigmask,
            fault_regs,
            self.vdso_rt_sigreturn_addr,
            self.sigaltstack,
        )?;
        if let Some(SignalDelivery::InvokeHandler { new_sigmask, .. }) = delivery {
            self.sigmask = new_sigmask;
        }
        Ok(delivery)
    }

    /// Attempt to deliver a synchronous AArch64 hardware fault (Data/Instruction Abort,
    /// alignment fault, illegal instruction, BRK) to a registered EL0 signal handler.
    pub fn try_deliver_fault_signal_aarch64<M: GuestMemory>(
        &mut self,
        mem: &mut M,
        vector: u8,
        fault_addr: u64,
        error_code: u64,
        fault_regs: &hypercage_abi::hypervisor::Aarch64Regs,
    ) -> Result<Option<SignalDelivery>, i32> {
        let delivery = self.signals.try_deliver_fault_aarch64(
            mem,
            vector,
            fault_addr,
            error_code,
            self.sigmask,
            fault_regs,
            self.vdso_rt_sigreturn_addr,
            self.sigaltstack,
        )?;
        if let Some(SignalDelivery::InvokeAarch64Handler { new_sigmask, .. }) = delivery {
            self.sigmask = new_sigmask;
        }
        Ok(delivery)
    }

    /// Update kernel identity and VMA state in place after `execve` loads a new ELF.
    pub fn apply_execve_image(&mut self, loaded: &LoadedImage, exe_path: String, argv: Vec<String>) {
        self.vma.reset_with_initial_mappings(
            loaded.brk_start,
            loaded.mmap_top,
            &loaded.initial_mappings,
        );
        self.vma.set_allow_jit_wx(self.config.allow_jit_wx);
        self.sigaltstack = (0, 0, hypercage_abi::syscall::SS_DISABLE);
        let (rlim_as, rlim_data) = {
            let rl = self.rlimits.lock().unwrap();
            (rl[RLIMIT_AS as usize].rlim_cur, rl[RLIMIT_DATA as usize].rlim_cur)
        };
        self.vma.set_rlimit_as(rlim_as);
        self.vma.set_rlimit_data(rlim_data);
        self.vdso_rt_sigreturn_addr = loaded.vdso_rt_sigreturn_addr;
        self.vvar_addr = loaded.vvar_addr;
        let closed_writable = self.fs.close_cloexec_fds();
        if let Some(ref hooks) = self.process_hooks {
            for hp in closed_writable {
                hooks.on_writable_file_open(crate::vfs::fnv1a_path_hash(&hp), -1);
            }
        }
        self.comm = Path::new(&exe_path)
            .file_name()
            .map(|s| s.to_string_lossy().chars().take(15).collect::<String>())
            .unwrap_or_else(|| "guest".to_string());
        self.config.exe_path = exe_path;
        self.config.argv = argv;
        self.clear_child_tid = 0;
        self.robust_list_head = 0;
        self.temp_sigmask_override = None;
        self.tsc_mode.store(1, Ordering::Release);
        self.signals.reset_for_exec();
    }

    /// Quiesce all shared kernel mutexes in canonical lock order across host `fork()`,
    /// invoking `vm_quiesce` at the exact rank between `vma` and `signals` so no peer
    /// guest thread can hold any Rust mutex when `fork()` snapshots the process.
    pub fn with_fork_quiesce<T>(
        &mut self,
        vm_quiesce: impl FnOnce(&mut dyn FnMut()),
        f: impl FnOnce() -> T,
    ) -> T {
        let _g_bpf = self.bpf.lock().unwrap();
        let _g_keyring = self.keyring.lock().unwrap();
        let _g_android = self.android.lock().unwrap();
        let _g_netfilter = self.netfilter.lock().unwrap();
        let _g_cbpf = self.cbpf_socket_filters.lock().unwrap();
        let _g_netns = self.netns_registry.lock().unwrap();
        let _g_proc_pid = self.proc_pid_maps.lock().unwrap();
        let _g_ns = self.namespaces.lock().unwrap();
        let _g_aio = self.aio_contexts.lock().unwrap();
        let _g_ptimers = self.posix_timers.lock().unwrap();
        let mut out: Option<T> = None;
        let mut f_opt = Some(f);
        self.posix_mq.with_fork_quiesce(|| {
            self.sysvipc.with_fork_quiesce(|| {
                self.fs.with_fork_quiesce(|| {
                    self.vma.with_locked(|| {
                        vm_quiesce(&mut || {
                            self.signals.with_actions_locked(|| {
                                self.seccomp.with_locked(|| {
                                    let _g_uts_n = self.uts_nodename.lock().unwrap();
                                    let _g_uts_d = self.uts_domainname.lock().unwrap();
                                    let _g_user_ns = self.user_ns.lock().unwrap();
                                    let _g_groups = self.supplementary_groups.lock().unwrap();
                                    let _g_rlimits = self.rlimits.lock().unwrap();
                                    let _g_tnice = self.thread_nice.lock().unwrap();
                                    let _g_thtids = self.thread_host_tids.lock().unwrap();
                                    let _g_exited_cpu = self.exited_thread_cputime.lock().unwrap();
                                    let _g_sdead = self.sched_deadline.lock().unwrap();
                                    let _g_csched = self.child_sched_params.lock().unwrap();
                                    let _g_kch = self.known_children.lock().unwrap();
                                    let _g_kws = self.known_child_wstatus.lock().unwrap();
                                    let _g_khp = self.known_child_host_pids.lock().unwrap();
                                    let _g_vtime = self.vtime.lock().unwrap();
                                    let _g_acct = self.acct_path.lock().unwrap();
                                    if let Some(ref lock_backend) = self.config.host_lock_backend {
                                        lock_backend.with_fork_quiesce(&mut || {
                                            if let Some(func) = f_opt.take() {
                                                out = Some(func());
                                            }
                                        });
                                    } else if let Some(func) = f_opt.take() {
                                        out = Some(func());
                                    }
                                });
                            });
                        });
                    });
                });
            });
        });
        out.expect("vm_quiesce closure must invoke its callback")
    }

    /// Update kernel PID/PPID/TID and clone namespace state inside a newly forked child process.
    pub fn become_fork_child(&mut self, req: &ForkRequest) {
        let parent_tid = self.tid;
        let cur_slack = self.timer_slack_ns.load(Ordering::Acquire);
        self.timer_slack_ns = Arc::new(AtomicU64::new(cur_slack));
        self.default_timer_slack_ns = Arc::new(AtomicU64::new(cur_slack));
        let parent_was_subreaper = self.child_subreaper.load(Ordering::Acquire);
        let parent_pid_before_fork = self.config.pid;
        self.parent_ns_pid = req.child_guest_pid;
        self.shared_with_parent_clone_flags = req.clone_flags;
        self.ioprio = Arc::new(AtomicU32::new(self.ioprio.load(Ordering::Acquire)));
        let reset_sched = self.sched_reset_on_fork.load(Ordering::Acquire);
        if reset_sched {
            self.sched_policy = Arc::new(AtomicU32::new(0)); // SCHED_NORMAL
            self.sched_priority = Arc::new(AtomicI32::new(0));
            self.sched_reset_on_fork = Arc::new(AtomicBool::new(false));
            self.sched_deadline = Arc::new(Mutex::new((0, 0, 0)));
            let cur_nice = self.nice.load(Ordering::Acquire);
            self.nice = Arc::new(AtomicI32::new(cur_nice.max(0)));
        } else {
            self.sched_policy = Arc::new(AtomicU32::new(self.sched_policy.load(Ordering::Acquire)));
            self.sched_priority = Arc::new(AtomicI32::new(self.sched_priority.load(Ordering::Acquire)));
            self.sched_reset_on_fork = Arc::new(AtomicBool::new(false));
            let dl = *self.sched_deadline.lock().unwrap();
            self.sched_deadline = Arc::new(Mutex::new(dl));
            self.nice = Arc::new(AtomicI32::new(self.nice.load(Ordering::Acquire)));
        }
        self.membarrier_registered =
            Arc::new(AtomicU32::new(self.membarrier_registered.load(Ordering::Acquire)));
        self.aio_contexts = Arc::new(Mutex::new(BTreeMap::new()));
        self.next_aio_ctx_id = Arc::new(AtomicU64::new(0x1000));
        self.posix_timers = Arc::new(Mutex::new(BTreeMap::new()));
        self.child_sched_params = Arc::new(Mutex::new(BTreeMap::new()));
        self.child_utime_ticks = Arc::new(AtomicU64::new(0));
        self.child_stime_ticks = Arc::new(AtomicU64::new(0));
        if parent_was_subreaper {
            self.ancestor_subreaper_pid = parent_pid_before_fork;
        }
        let new_pid_ns = req.clone_newpid || self.pid_ns_for_children.load(Ordering::Acquire);
        if new_pid_ns {
            self.config.ppid = 0;
            self.config.pid = 1;
            self.config.pgid = 1;
            self.config.sid = 1;
            self.pid_ns_for_children = Arc::new(AtomicBool::new(false));
            self.fs.mark_pidfds_unmapped_in_ns();
        } else {
            self.config.ppid = if req.clone_parent {
                self.config.ppid
            } else {
                self.config.pid
            };
            self.config.pid = req.child_guest_pid as u32;
        }
        self.tid = self.config.pid;
        self.umask = Arc::new(AtomicU32::new(self.umask.load(Ordering::Acquire)));
        self.child_subreaper = Arc::new(AtomicBool::new(false));
        let nodename_copy = self.uts_nodename.lock().unwrap().clone();
        let domainname_copy = self.uts_domainname.lock().unwrap().clone();
        let groups_copy = self.supplementary_groups.lock().unwrap().clone();
        self.uts_nodename = Arc::new(Mutex::new(nodename_copy));
        self.uts_domainname = Arc::new(Mutex::new(domainname_copy));
        let mut user_ns_copy = self.user_ns.lock().unwrap().clone();
        let child_in_user_ns = req.clone_newuser || self.in_user_ns.load(Ordering::Acquire);
        if req.clone_newuser {
            user_ns_copy.enter_user_ns_with_parent_caps(self.cap_effective);
            // Linux `create_user_ns` grants a full virtual capability set inside the new
            // user namespace while outer host VMM capabilities remain strictly dropped.
            let full_caps = (1u64 << (CAP_LAST_CAP + 1)) - 1;
            self.cap_effective = full_caps;
            self.cap_permitted = full_caps;
            self.cap_bounding = full_caps;
            self.cap_inheritable = 0;
            self.cap_ambient = 0;
        }
        self.in_user_ns = Arc::new(AtomicBool::new(child_in_user_ns));
        self.user_ns = Arc::new(Mutex::new(user_ns_copy));
        self.fs.set_user_ns(Arc::clone(&self.user_ns));
        self.fs.set_landlock_owner_pid(self.parent_ns_pid);
        if req.clone_newnet {
            self.fs.reset_netns_sysctls();
            if self.fs.virt_net().is_some() {
                self.fs.set_virt_net(crate::VirtNetContext::default_isolated());
            }
        }
        let mut ns_flags = 0u64;
        if req.clone_newuser {
            ns_flags |= hypercage_abi::syscall::CLONE_NEWUSER;
        }
        if req.clone_newpid {
            ns_flags |= hypercage_abi::syscall::CLONE_NEWPID;
        }
        self.any_local_lease = Arc::new(AtomicBool::new(false));
        if req.clone_newns {
            ns_flags |= hypercage_abi::syscall::CLONE_NEWNS;
        }
        if req.clone_newnet {
            ns_flags |= hypercage_abi::syscall::CLONE_NEWNET;
        }
        if req.clone_newipc {
            ns_flags |= hypercage_abi::syscall::CLONE_NEWIPC;
            self.parent_sysvipc = Some(Arc::clone(&self.sysvipc));
            self.sysvipc = Arc::new(sysvipc::SysvIpcState::new());
            self.fs.set_sysvipc(Arc::clone(&self.sysvipc));
        }
        if req.clone_newuts {
            ns_flags |= hypercage_abi::syscall::CLONE_NEWUTS;
        }
        if ns_flags != 0 {
            let mut ns_copy = self.namespaces.lock().unwrap().clone();
            ns_copy.unshare(ns_flags);
            self.namespaces = Arc::new(Mutex::new(ns_copy));
        }
        self.supplementary_groups = Arc::new(Mutex::new(groups_copy));
        self.fs.set_guest_cred_sources(
            self.config.uid,
            self.config.gid,
            Arc::clone(&self.supplementary_groups),
            self.cap_effective,
        );
        self.seccomp = self.seccomp.fork_for_child(parent_tid, self.tid);
        self.guest_seccomp_mode = self.seccomp.mode_for(self.tid).max(self.guest_seccomp_mode);
        self.guest_seccomp_filters = self
            .seccomp
            .filter_count_for(self.tid)
            .max(self.guest_seccomp_filters);
        self.next_child_pid = Arc::new(AtomicI32::new(req.child_guest_pid.saturating_add(100)));
        self.fs.set_next_child_pid(Arc::clone(&self.next_child_pid));
        let child_vtime = Arc::new(Mutex::new(self.vtime.lock().unwrap().child_fork_copy()));
        self.vtime = Arc::clone(&child_vtime);
        self.fs.set_vtime(child_vtime);
        self.next_tid = Arc::new(AtomicU32::new(self.config.pid.saturating_add(1)));
        self.futex = Arc::new(FutexTable::new());
        self.exit_group_code = Arc::new(AtomicI32::new(-1));
        self.exit_group_signal = Arc::new(AtomicI32::new(0));
        let cur_nice = self.thread_nice_for(self.tid);
        self.nice = Arc::new(AtomicI32::new(cur_nice));
        self.thread_nice = Arc::new(Mutex::new(BTreeMap::new()));
        self.thread_host_tids = Arc::new(Mutex::new(BTreeMap::new()));
        self.exited_thread_cputime = Arc::new(Mutex::new(BTreeMap::new()));
        let copied_rlimits = *self.rlimits.lock().unwrap();
        self.rlimits = Arc::new(Mutex::new(copied_rlimits));
        self.known_children = Arc::new(Mutex::new(BTreeMap::new()));
        self.fs.set_known_children(Arc::clone(&self.known_children));
        self.known_child_wstatus = Arc::new(Mutex::new(BTreeMap::new()));
        self.known_child_host_pids = Arc::new(Mutex::new(BTreeMap::new()));
        let new_bus = self.fs.reset_after_fork();
        if let Some(ref lock_backend) = self.config.host_lock_backend {
            let mapped_pid = if self.parent_ns_pid > 0 {
                self.parent_ns_pid
            } else {
                self.config.pid as i32
            };
            lock_backend.register_pid_mapping(std::process::id() as i32, mapped_pid);
        }
        self.temp_sigmask_override = None;
        self.signals = Arc::new(self.signals.fork_child(self.tid, Arc::clone(&new_bus)));
        self.fs.rebind_signalfds_after_fork(Arc::clone(&self.signals));
        self.alarm = AlarmTimer::new(Arc::clone(&self.signals), Arc::clone(&self.futex), new_bus);
        if req.clear_child_tid {
            self.clear_child_tid = req.child_tid_ptr;
        }
    }

    /// Flush all writable `MAP_SHARED` file-backed mappings back to their host files.
    pub fn flush_shared_mappings<M: GuestMemory>(&self, mem: &M) {
        self.vma.flush_all_shared(mem);
    }

    /// Synchronize syscall `CLOCK_MONOTONIC` epoch with the Ring-3 vDSO `vvar` page.
    pub fn set_monotonic_base(&mut self, host_mono_now: Duration) {
        self.start_instant = Instant::now();
        self.mono_base = host_mono_now;
    }

    /// Synchronize syscall `CLOCK_MONOTONIC` epoch using an `Instant` sampled immediately
    /// before `populate_vvar` so syscall `CLOCK_MONOTONIC`/`CLOCK_BOOTTIME` never lags
    /// behind vDSO `clock_gettime`.
    pub fn set_monotonic_base_at(&mut self, host_mono_now: Duration, anchor: Instant) {
        self.start_instant = anchor;
        self.mono_base = host_mono_now;
    }

    /// Current guest `CLOCK_MONOTONIC` duration, synchronized with vDSO `vvar`.
    pub fn monotonic_now(&self) -> Duration {
        self.mono_base.saturating_add(self.start_instant.elapsed())
    }

    /// Build a lightweight, path-targeted `ProcSnapshot` for VFS syscalls (`openat`,
    /// `newfstatat`, `statx`, `readlinkat`, `faccessat`, etc.).
    ///
    /// For paths outside `/proc`, `/dev/fd`, `/dev/std*`, and `/etc/mtab`, returns
    /// [`ProcSnapshot::empty_fast()`] with zero mutex locks, zero heap allocations, and
    /// zero host syscalls. For `/proc/*` paths, populates only the specific fields required
    /// by that leaf (avoiding expensive `/proc/self/maps`, `/proc/self/smaps`,
    /// `/proc/self/limits`, FD table walks, and host `/proc/self/stat` reads unless needed).
    pub fn proc_snapshot_for_path(&self, dirfd: i32, raw_path: &str) -> ProcSnapshot {
        let needs_proc = if raw_path.starts_with('/') {
            raw_path.starts_with("/proc")
                || raw_path.starts_with("/dev/fd")
                || raw_path.starts_with("/dev/std")
                || raw_path == "/etc/mtab"
                || raw_path == "/etc/hostid"
                || raw_path == "/etc/localtime"
        } else {
            dirfd != hypercage_abi::syscall::AT_FDCWD
                || raw_path.contains("proc")
                || self.fs.cwd_is_proc_or_dev()
        };
        if !needs_proc {
            return ProcSnapshot::empty_fast_for(self.config.uid, self.config.gid);
        }

        // Ultra-fast path for `/proc/self/stat` (one of the hottest `/proc` reads).
        if raw_path == "/proc/self/stat" || raw_path == "/proc/thread-self/stat" {
            let mut snap = ProcSnapshot::empty_fast_for(self.config.uid, self.config.gid);
            snap.pid = self.config.pid;
            snap.tid = self.tid;
            snap.ppid = self.config.ppid;
            snap.pgid = self.config.pgid;
            snap.sid = self.config.sid;
            snap.comm = self.comm.clone();
            snap.vm_size_kb = self.vma.total_mapped_kb();
            snap.utime_ticks = ((self.start_instant.elapsed().as_millis() / 10) as u64).max(1);
            return snap;
        }

        // Targeted `/proc/*` snapshot: skip the heaviest formatters unless specifically queried.
        let is_rel = !raw_path.starts_with('/');
        let is_rel_digits =
            is_rel && !raw_path.is_empty() && raw_path.bytes().all(|b| b.is_ascii_digit());
        let need_maps = raw_path == "maps" || raw_path.ends_with("/maps");
        let need_smaps = raw_path == "smaps" || raw_path.ends_with("/smaps");
        let need_limits = raw_path == "limits" || raw_path.ends_with("/limits");
        let need_fds = raw_path.contains("/fd")
            || raw_path.starts_with("/dev/fd")
            || raw_path.starts_with("/dev/std")
            || is_rel_digits
            || (is_rel
                && (raw_path == "fd"
                    || raw_path.starts_with("fd/")
                    || raw_path == "fdinfo"
                    || raw_path.starts_with("fdinfo/")));
        let need_other_pids = raw_path == "/proc"
            || raw_path == "/proc/"
            || raw_path
                .strip_prefix("/proc/")
                .and_then(|s| s.as_bytes().first())
                .is_some_and(|b| b.is_ascii_digit())
            || (is_rel && raw_path.as_bytes().first().is_some_and(|b| b.is_ascii_digit()));

        let (open_fds, fd_count, fdinfo_extra) = if need_fds {
            let fds = self.fs.list_open_fds();
            let count = fds.len();
            let extra = if raw_path.contains("/fdinfo")
                || (is_rel && (raw_path.starts_with("fdinfo") || is_rel_digits))
            {
                self.fs.list_fdinfo_extras()
            } else {
                Vec::new()
            };
            (fds, count, extra)
        } else {
            (Vec::new(), self.fs.fd_count(), Vec::new())
        };

        let (known_child_pids, known_child_host_pids, host_ppid) = if need_other_pids {
            let kp: Vec<i32> = self
                .known_children
                .lock()
                .unwrap()
                .keys()
                .copied()
                .collect();
            let khp: Vec<(i32, i32)> = self
                .known_child_host_pids
                .lock()
                .unwrap()
                .iter()
                .map(|(&gp, &hp)| (gp, hp))
                .collect();
            let hppid = if raw_path.ends_with("/stat") {
                read_host_ppid()
            } else {
                None
            };
            (kp, khp, hppid)
        } else {
            (Vec::new(), Vec::new(), None)
        };

        let seccomp_mode = self
            .seccomp
            .mode_for(self.tid)
            .max(self.guest_seccomp_mode);
        let seccomp_filters = self
            .seccomp
            .filter_count_for(self.tid)
            .max(self.guest_seccomp_filters);
        let limits_text = if need_limits {
            let rlims = *self.rlimits.lock().unwrap();
            render_proc_limits(&rlims)
        } else {
            String::new()
        };
        let (ruid, euid, suid, fsuid, rgid, egid, sgid, fsgid) = {
            let u = self.user_ns.lock().unwrap();
            (
                u.ruid, u.euid, u.suid, u.fsuid, u.rgid, u.egid, u.sgid, u.fsgid,
            )
        };
        let need_status_fields = raw_path.ends_with("/status") || !raw_path.starts_with('/');
        let groups = if need_status_fields {
            self.supplementary_groups.lock().unwrap().clone()
        } else {
            Vec::new()
        };
        let live_tids = if need_status_fields || need_other_pids || raw_path.contains("/task") {
            self.signals.live_tids()
        } else {
            Vec::new()
        };
        let sleeping_tids = if need_status_fields
            || need_other_pids
            || raw_path.contains("/task")
            || raw_path.ends_with("/stat")
        {
            self.futex.sleeping_tids()
        } else {
            Vec::new()
        };
        let (uts_nodename, uts_domainname) = if raw_path.contains("/sys/kernel/")
            || raw_path.ends_with("/ns/uts")
            || !raw_path.starts_with('/')
        {
            (
                self.uts_nodename.lock().unwrap().clone(),
                self.uts_domainname.lock().unwrap().clone(),
            )
        } else {
            (String::new(), String::new())
        };
        let need_cwd = raw_path.contains("/cwd") || !raw_path.starts_with('/');
        let need_cmdline = raw_path.ends_with("/cmdline") || !raw_path.starts_with('/');
        let need_exe = raw_path.ends_with("/exe") || !raw_path.starts_with('/');

        ProcSnapshot {
            pid: self.config.pid,
            tid: self.tid,
            ppid: self.config.ppid,
            uid: ruid,
            euid,
            suid,
            fsuid,
            gid: rgid,
            egid,
            sgid,
            fsgid,
            groups,
            umask: self.umask.load(Ordering::Acquire),
            exe_path: if need_exe {
                self.config.exe_path.clone()
            } else {
                String::new()
            },
            cwd: if need_cwd {
                self.fs.cwd_string()
            } else {
                String::new()
            },
            comm: self.comm.clone(),
            cmdline: if need_cmdline {
                self.config.argv.clone()
            } else {
                Vec::new()
            },
            cap_effective: self.cap_effective,
            cap_permitted: self.cap_permitted,
            cap_inheritable: self.cap_inheritable,
            cap_bounding: self.cap_bounding,
            cap_ambient: self.cap_ambient,
            no_new_privs: self.guest_no_new_privs || seccomp_mode != 0,
            seccomp_mode,
            seccomp_filters,
            fd_count,
            open_fds,
            fdinfo_extra,
            maps_text: if need_maps {
                self.vma.render_proc_maps()
            } else {
                String::new()
            },
            smaps_text: if need_smaps {
                self.vma.render_proc_smaps()
            } else {
                String::new()
            },
            vm_size_kb: self.vma.total_mapped_kb(),
            vm_lck_kb: self.vma.locked_kb(),
            timer_slack_ns: self.timer_slack_ns.load(Ordering::Acquire),
            total_ram_kb: (self.config.ram_size / 1024).max(65536),
            uptime_secs: self
                .vtime
                .lock()
                .unwrap()
                .apply_boottime(self.monotonic_now())
                .0
                .max(0) as u64,
            utime_ticks: ((self.start_instant.elapsed().as_millis() / 10) as u64).max(1),
            pgid: self.config.pgid,
            sid: self.config.sid,
            known_child_pids,
            known_child_host_pids,
            child_proc_states: {
                let mut states = Vec::new();
                if let Some(ref hooks) = self.process_hooks {
                    let kc = self.known_children.lock().unwrap();
                    for &gp in kc.keys() {
                        if let Some(ch) = hooks.child_proc_state(gp) {
                            states.push((gp, ch));
                        }
                    }
                }
                states
            },
            live_tids,
            sleeping_tids,
            host_ppid,
            limits_text,
            uts_nodename,
            uts_domainname,
        }
    }

    /// Build a live `ProcSnapshot` for synthesizing `/proc/self/*`.
    pub fn proc_snapshot(&self) -> ProcSnapshot {
        let open_fds = self.fs.list_open_fds();
        let known_child_pids: Vec<i32> = self
            .known_children
            .lock()
            .unwrap()
            .keys()
            .copied()
            .collect();
        let known_child_host_pids: Vec<(i32, i32)> = self
            .known_child_host_pids
            .lock()
            .unwrap()
            .iter()
            .map(|(&gp, &hp)| (gp, hp))
            .collect();
        let seccomp_mode = self.seccomp.mode_for(self.tid).max(self.guest_seccomp_mode);
        let seccomp_filters = self
            .seccomp
            .filter_count_for(self.tid)
            .max(self.guest_seccomp_filters);
        let rlims = *self.rlimits.lock().unwrap();
        let limits_text = render_proc_limits(&rlims);
        let uns = self.user_ns.lock().unwrap().clone();
        let groups = self.supplementary_groups.lock().unwrap().clone();
        ProcSnapshot {
            pid: self.config.pid,
            tid: self.tid,
            ppid: self.config.ppid,
            uid: uns.ruid,
            euid: uns.euid,
            suid: uns.suid,
            fsuid: uns.fsuid,
            gid: uns.rgid,
            egid: uns.egid,
            sgid: uns.sgid,
            fsgid: uns.fsgid,
            groups,
            umask: self.umask.load(Ordering::Acquire),
            exe_path: self.config.exe_path.clone(),
            cwd: self.fs.cwd_string(),
            comm: self.comm.clone(),
            cmdline: self.config.argv.clone(),
            cap_effective: self.cap_effective,
            cap_permitted: self.cap_permitted,
            cap_inheritable: self.cap_inheritable,
            cap_bounding: self.cap_bounding,
            cap_ambient: self.cap_ambient,
            no_new_privs: self.guest_no_new_privs || seccomp_mode != 0,
            seccomp_mode,
            seccomp_filters,
            fd_count: open_fds.len(),
            open_fds,
            fdinfo_extra: self.fs.list_fdinfo_extras(),
            maps_text: self.vma.render_proc_maps(),
            smaps_text: self.vma.render_proc_smaps(),
            vm_size_kb: self.vma.total_mapped_kb(),
            vm_lck_kb: self.vma.locked_kb(),
            timer_slack_ns: self.timer_slack_ns.load(Ordering::Acquire),
            total_ram_kb: (self.config.ram_size / 1024).max(65536),
            uptime_secs: self
                .vtime
                .lock()
                .unwrap()
                .apply_boottime(self.monotonic_now())
                .0
                .max(0) as u64,
            utime_ticks: ((self.start_instant.elapsed().as_millis() / 10) as u64).max(1),
            pgid: self.config.pgid,
            sid: self.config.sid,
            known_child_pids: {
                let cpids = known_child_pids;
                cpids
            },
            known_child_host_pids,
            child_proc_states: {
                let mut states = Vec::new();
                if let Some(ref hooks) = self.process_hooks {
                    let kc = self.known_children.lock().unwrap();
                    for &gp in kc.keys() {
                        if let Some(ch) = hooks.child_proc_state(gp) {
                            states.push((gp, ch));
                        }
                    }
                }
                states
            },
            live_tids: self.signals.live_tids(),
            sleeping_tids: self.futex.sleeping_tids(),
            host_ppid: read_host_ppid(),
            limits_text,
            uts_nodename: self.uts_nodename.lock().unwrap().clone(),
            uts_domainname: self.uts_domainname.lock().unwrap().clone(),
        }
    }

    /// Apply initial irrevocable `PR_SET_NO_NEW_PRIVS` + capability drop on BOTH
    /// guest state and outer host VMM (`--drop-caps` / `--sandbox`).
    pub fn apply_initial_cap_drop(&mut self) -> Result<(), i32> {
        self.ratchet.set_no_new_privs()?;
        self.guest_no_new_privs = true;
        let can_drop_bnd = (self.cap_effective & (1u64 << CAP_SETPCAP)) != 0;
        let bnd_list: Vec<u32> = if can_drop_bnd {
            (0..=CAP_LAST_CAP).collect()
        } else {
            Vec::new()
        };
        self.ratchet.drop_capabilities(0, 0, 0, &bnd_list)?;
        self.cap_effective = 0;
        self.cap_permitted = 0;
        self.cap_inheritable = 0;
        self.cap_ambient = 0;
        if can_drop_bnd {
            self.cap_bounding = 0;
        }
        Ok(())
    }

    /// Apply initial host-side Landlock confinement matching the configured jail
    /// root, read-only binds, and any explicitly granted host portal paths before
    /// starting the guest.
    pub fn apply_initial_host_jail(&mut self) -> Result<(), i32> {
        // Pre-allocate anonymous stdio capture files before Landlock blocks `/tmp`
        // so `StdioMode::Capture` continues working across `fork()` even under `--ro-root`.
        self.fs.prepare_capture_for_fork();
        let mut rules = Vec::new();
        let root_access = if self.config.root_writable {
            LANDLOCK_ACCESS_FS_ALL_READ
                | LANDLOCK_ACCESS_FS_ALL_WRITE
                | LANDLOCK_ACCESS_FS_EXECUTE
                | LANDLOCK_ACCESS_FS_REFER
        } else {
            LANDLOCK_ACCESS_FS_ALL_READ | LANDLOCK_ACCESS_FS_EXECUTE
        };
        rules.push(hypercage_abi::FsPathRule {
            host_path: self.fs.root_dir(),
            allowed_access: root_access,
        });
        for m in self.fs.ro_binds() {
            rules.push(hypercage_abi::FsPathRule {
                host_path: m.host_path.clone(),
                allowed_access: LANDLOCK_ACCESS_FS_ALL_READ | LANDLOCK_ACCESS_FS_EXECUTE,
            });
        }
        for rw_path in self.fs.rw_bind_host_paths() {
            rules.push(hypercage_abi::FsPathRule {
                host_path: rw_path,
                allowed_access: LANDLOCK_ACCESS_FS_ALL_READ
                    | LANDLOCK_ACCESS_FS_ALL_WRITE
                    | LANDLOCK_ACCESS_FS_EXECUTE
                    | LANDLOCK_ACCESS_FS_REFER,
            });
        }
        for portal_path in self.fs.capability_policy().granted_host_portal_paths() {
            rules.push(hypercage_abi::FsPathRule {
                host_path: portal_path,
                allowed_access: LANDLOCK_ACCESS_FS_ALL_READ | LANDLOCK_ACCESS_FS_ALL_WRITE,
            });
        }
        // Allow the parent directory of every `--tcp-unix-proxy` host socket (not just the
        // single socket inode) so host-side socket unlink + rebind reloads inside a dedicated
        // `0700` directory continue working while the HyperCage VM remains live.
        let mut allowed_proxy_dirs: Vec<PathBuf> = Vec::new();
        for proxy in &self.config.tcp_unix_proxies {
            let parent = proxy
                .host_parent_dir()
                .ok_or(hypercage_abi::errno::EINVAL)?;
            let canonical_parent = std::fs::canonicalize(parent)
                .map_err(|e| hypercage_abi::errno::from_io_error(&e))?;
            if !allowed_proxy_dirs.contains(&canonical_parent) {
                allowed_proxy_dirs.push(canonical_parent.clone());
                rules.push(hypercage_abi::FsPathRule {
                    host_path: canonical_parent,
                    allowed_access: LANDLOCK_ACCESS_FS_ALL_READ | LANDLOCK_ACCESS_FS_WRITE_FILE,
                });
            }
        }
        let handled = LANDLOCK_ACCESS_FS_ALL_READ
            | LANDLOCK_ACCESS_FS_ALL_WRITE
            | LANDLOCK_ACCESS_FS_EXECUTE
            | LANDLOCK_ACCESS_FS_REFER;
        self.ratchet.restrict_filesystem(&rules, handled)
    }

    /// Dispatch a single Ring-3 guest `syscall` inside 100% safe Rust.
    pub fn handle_syscall<M: GuestMemory>(&mut self, mem: &mut M, regs: &GuestRegs) -> SyscallOutcome {
        dispatch::dispatch_syscall(self, mem, regs)
    }

    /// Dispatch an architecture-tagged `VcpuRegs` (`X86_64` or `Aarch64`) syscall
    /// through the shared `#![forbid(unsafe_code)]` kernel translator.
    pub fn handle_vcpu_syscall<M: GuestMemory>(
        &mut self,
        mem: &mut M,
        regs: &VcpuRegs,
    ) -> SyscallOutcome {
        let raw_nr = regs.raw_syscall_nr();
        let Some(canonical) = regs.to_kernel_regs() else {
            // Even for unmapped AArch64 syscall numbers, run guest cBPF seccomp filters first
            // so `SECCOMP_RET_TRAP` / `SECCOMP_RET_ERRNO` rules on raw AArch64 numbers still fire.
            if let VcpuRegs::Aarch64(aregs) = *regs {
                let seccomp_mode = self
                    .seccomp
                    .mode_for(self.tid)
                    .max(self.guest_seccomp_mode);
                if seccomp_mode == hypercage_abi::syscall::SECCOMP_MODE_FILTER as u32 {
                    let args = [
                        aregs.x[0], aregs.x[1], aregs.x[2], aregs.x[3], aregs.x[4], aregs.x[5],
                    ];
                    let audit_arch = crate::seccomp::SeccompData::audit_arch_for(
                        hypercage_abi::hypervisor::Arch::Aarch64,
                    );
                    let data = crate::seccomp::SeccompData::new_for_arch(
                        raw_nr,
                        audit_arch,
                        aregs.pc,
                        args,
                    );
                    let action = self.seccomp.evaluate(self.tid, &data);
                    match action & hypercage_abi::syscall::SECCOMP_RET_ACTION_FULL {
                        hypercage_abi::syscall::SECCOMP_RET_ALLOW
                        | hypercage_abi::syscall::SECCOMP_RET_LOG => {}
                        hypercage_abi::syscall::SECCOMP_RET_ERRNO => {
                            self.stats.record_denied(raw_nr);
                            let code = (action & hypercage_abi::syscall::SECCOMP_RET_DATA) as i32;
                            return SyscallOutcome::Continue(if code == 0 {
                                0
                            } else {
                                hypercage_abi::errno::neg(code)
                            });
                        }
                        hypercage_abi::syscall::SECCOMP_RET_TRAP => {
                            self.stats.record_denied(raw_nr);
                            let si_errno =
                                (action & hypercage_abi::syscall::SECCOMP_RET_DATA) as i32;
                            let _ = self.signals.queue_to_thread(
                                self.tid,
                                PendingSignal {
                                    signum: hypercage_abi::syscall::SIGSYS,
                                    si_code: 1, // SYS_SECCOMP
                                    si_pid: self.config.pid as i32,
                                    si_uid: self.config.uid,
                                    si_value: None,
                                    si_sigsys: Some((
                                        si_errno,
                                        aregs.pc,
                                        raw_nr as i32,
                                        audit_arch,
                                    )),
                                },
                            );
                            return SyscallOutcome::Continue(aregs.x[0] as i64);
                        }
                        hypercage_abi::syscall::SECCOMP_RET_KILL_THREAD => {
                            self.stats.record_denied(raw_nr);
                            return SyscallOutcome::ThreadExit(
                                128 + hypercage_abi::syscall::SIGSYS as i32,
                            );
                        }
                        _ => {
                            self.stats.record_denied(raw_nr);
                            self.signal_process_exit_signal(
                                hypercage_abi::syscall::SIGSYS as i32,
                            );
                            return SyscallOutcome::Exit(
                                128 + hypercage_abi::syscall::SIGSYS as i32,
                            );
                        }
                    }
                }
            }
            self.stats.record_denied(raw_nr);
            return SyscallOutcome::Continue(hypercage_abi::errno::neg(
                hypercage_abi::errno::ENOSYS,
            ));
        };
        let raw_nr_override = match *regs {
            VcpuRegs::Aarch64(_) => Some(raw_nr),
            VcpuRegs::X86_64(_) => None,
        };
        let mut outcome =
            dispatch::dispatch_syscall_with_raw_nr(self, mem, &canonical, raw_nr_override);
        // Preserve full 31-register AArch64 EL0 state for `clone` / `fork` children!
        if let VcpuRegs::Aarch64(aregs) = *regs {
            self.stats.guest_arch_aarch64 = true;
            match &mut outcome {
                SyscallOutcome::CloneThread(req) => {
                    let mut child = aregs;
                    child.x[0] = 0;
                    if req.child_regs.rsp != aregs.sp && req.child_regs.rsp != 0 {
                        child.sp = req.child_regs.rsp;
                    }
                    if let Some(tls) = req.child_tls {
                        child.tpidr_el0 = tls;
                    }
                    req.child_aarch64_regs = Some(child);
                }
                SyscallOutcome::Fork(req) => {
                    let mut child = aregs;
                    child.x[0] = 0;
                    if req.child_regs.rsp != aregs.sp && req.child_regs.rsp != 0 {
                        child.sp = req.child_regs.rsp;
                    }
                    req.child_aarch64_regs = Some(child);
                }
                _ => {}
            }
        }
        outcome
    }

    pub(crate) fn next_random_u64(&mut self) -> u64 {
        // SplitMix64 seeded from OS entropy / clock for deterministic safe fallback.
        self.rng_state = self.rng_state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.rng_state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

fn format_rlim(v: u64) -> String {
    if v == u64::MAX {
        "unlimited".to_string()
    } else {
        v.to_string()
    }
}

fn render_proc_limits(lims: &[LinuxRlimit; RLIM_NLIMITS]) -> String {
    let rows: [(&str, usize, &str); 10] = [
        ("Max cpu time", RLIMIT_CPU as usize, "seconds"),
        ("Max file size", RLIMIT_FSIZE as usize, "bytes"),
        ("Max data size", RLIMIT_DATA as usize, "bytes"),
        ("Max stack size", RLIMIT_STACK as usize, "bytes"),
        ("Max core file size", RLIMIT_CORE as usize, "bytes"),
        ("Max resident set", RLIMIT_RSS as usize, "bytes"),
        ("Max processes", RLIMIT_NPROC as usize, "processes"),
        ("Max open files", RLIMIT_NOFILE as usize, "files"),
        ("Max locked memory", RLIMIT_MEMLOCK as usize, "bytes"),
        ("Max address space", RLIMIT_AS as usize, "bytes"),
    ];
    let mut out = format!(
        "{:<25} {:<20} {:<20} {:<10}\n",
        "Limit", "Soft Limit", "Hard Limit", "Units"
    );
    for (name, idx, units) in rows {
        let rl = lims[idx];
        out.push_str(&format!(
            "{:<25} {:<20} {:<20} {:<10}\n",
            name,
            format_rlim(rl.rlim_cur),
            format_rlim(rl.rlim_max),
            units
        ));
    }
    out
}

struct AndroidCharDeviceFactory {
    path: String,
    registry: Arc<Mutex<hypercage_android::AndroidDeviceRegistry>>,
    pid: u32,
    euid: u32,
}

enum AndroidDeviceHandle {
    Binder(hypercage_android::BinderClient),
    Ashmem(hypercage_android::AshmemRegion),
    Drm(Arc<Mutex<hypercage_android::DrmNodeSession>>),
}

pub(crate) struct AndroidCharDevice {
    name: String,
    handle: AndroidDeviceHandle,
}

impl AndroidCharDevice {
    pub(crate) fn drm_session(&self) -> Option<Arc<Mutex<hypercage_android::DrmNodeSession>>> {
        match &self.handle {
            AndroidDeviceHandle::Drm(s) => Some(Arc::clone(s)),
            _ => None,
        }
    }
}

impl VirtualCharDevice for AndroidCharDevice {
    fn name(&self) -> &str {
        &self.name
    }

    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }

    fn read(&mut self, _buf: &mut [u8]) -> Result<usize, i32> {
        Ok(0)
    }

    fn write(&mut self, data: &[u8]) -> Result<usize, i32> {
        Ok(data.len())
    }

    fn ioctl(&mut self, req: u64, arg: u64) -> Result<i64, i32> {
        match &mut self.handle {
            AndroidDeviceHandle::Binder(client) => client.ioctl_scalar(req, arg),
            AndroidDeviceHandle::Ashmem(region) => match req {
                hypercage_android::ASHMEM_SET_SIZE => {
                    region.set_size(arg as usize)?;
                    Ok(0)
                }
                hypercage_android::ASHMEM_GET_SIZE => Ok(region.size() as i64),
                hypercage_android::ASHMEM_SET_PROT_MASK => {
                    region.set_prot_mask(arg as u32)?;
                    Ok(0)
                }
                hypercage_android::ASHMEM_GET_PROT_MASK => Ok(i64::from(region.prot_mask())),
                hypercage_android::ASHMEM_PURGE_ALL_CACHES => Ok(region.purge_unpinned() as i64),
                _ => Err(hypercage_abi::errno::ENOTTY),
            },
            AndroidDeviceHandle::Drm(session) => session.lock().unwrap().ioctl_scalar(req),
        }
    }
}

impl VirtualDeviceFactory for AndroidCharDeviceFactory {
    fn open(&self, _flags: i32) -> Result<Box<dyn VirtualCharDevice>, i32> {
        let reg = self.registry.lock().unwrap();
        let handle = match self.path.as_str() {
            hypercage_android::DEV_BINDER
            | hypercage_android::DEV_HWBINDER
            | hypercage_android::DEV_VNDBINDER => AndroidDeviceHandle::Binder(
                reg.open_binder(&self.path, self.pid, self.euid)?,
            ),
            hypercage_android::DEV_ASHMEM => AndroidDeviceHandle::Ashmem(reg.open_ashmem()?),
            hypercage_android::DEV_DRI_CARD0 | hypercage_android::DEV_DRI_RENDERD128 => {
                AndroidDeviceHandle::Drm(Arc::new(Mutex::new(
                    reg.open_drm(&self.path, u64::from(self.pid))?,
                )))
            }
            _ => return Err(hypercage_abi::errno::ENOENT),
        };
        Ok(Box::new(AndroidCharDevice {
            name: self.path.clone(),
            handle,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_kernel_config_minimal_surface_guardrail() {
        let jailed = KernelConfig::new(PathBuf::from("/tmp"));
        assert!(
            !jailed.allow_io_uring,
            "KernelConfig::new must keep allow_io_uring == false by default"
        );
        assert!(
            !jailed.allow_vulkan_unsafe,
            "KernelConfig::new must keep allow_vulkan_unsafe == false by default"
        );
        assert!(jailed.no_net, "KernelConfig::new must deny networking by default");
        assert!(jailed.fuse_broker.is_none());
        assert!(jailed.virt_net.is_none());
        assert_ne!(jailed.uid, 0, "default guest uid must be non-root");
        assert_ne!(jailed.gid, 0, "default guest gid must be non-root");

        let transparent = KernelConfig::transparent();
        assert!(
            !transparent.allow_io_uring,
            "KernelConfig::transparent must keep allow_io_uring == false by default"
        );
        assert!(
            !transparent.allow_vulkan_unsafe,
            "KernelConfig::transparent must keep allow_vulkan_unsafe == false by default"
        );
        assert!(
            transparent.no_net,
            "KernelConfig::transparent must deny networking by default"
        );
        assert!(transparent.fuse_broker.is_none());
        assert!(transparent.virt_net.is_none());
        assert_ne!(transparent.uid, 0);
        assert_ne!(transparent.gid, 0);

        // Explicit opt-in enables the gated capabilities.
        let mut opted_in = KernelConfig::new(PathBuf::from("/tmp"));
        opted_in.allow_io_uring = true;
        opted_in.allow_vulkan_unsafe = true;
        assert!(opted_in.allow_io_uring);
        assert!(opted_in.allow_vulkan_unsafe);
    }

    #[test]
    fn aarch64_loader_vdso_and_multiarch_syscall_dispatch() {
        use hypercage_abi::elf::build_minimal_elf64_aarch64;
        use hypercage_abi::hypervisor::Aarch64Regs;
        use hypercage_abi::memory::{MemoryError, PagePerms};
        use hypercage_abi::ratchet::NoopPrivilegeRatchet;
        use hypercage_abi::structs::LinuxEpollEvent;
        use hypercage_abi::syscall::{AT_HWCAP, AT_NULL, AT_PLATFORM, AT_SYSINFO_EHDR, EPOLLIN};
        use hypercage_abi::vdso::lookup_vdso_symbol;

        struct FlatMem {
            ram: Vec<u8>,
            fs_base: u64,
        }
        impl GuestMemory for FlatMem {
            fn ram_size(&self) -> u64 {
                self.ram.len() as u64
            }
            fn read_bytes(&self, addr: u64, buf: &mut [u8]) -> Result<(), MemoryError> {
                let s = addr as usize;
                let e = s + buf.len();
                if e > self.ram.len() {
                    return Err(MemoryError::OutOfBounds { addr, len: buf.len() });
                }
                buf.copy_from_slice(&self.ram[s..e]);
                Ok(())
            }
            fn write_bytes(&mut self, addr: u64, data: &[u8]) -> Result<(), MemoryError> {
                let s = addr as usize;
                let e = s + data.len();
                if e > self.ram.len() {
                    return Err(MemoryError::OutOfBounds { addr, len: data.len() });
                }
                self.ram[s..e].copy_from_slice(data);
                Ok(())
            }
            fn map_pages(&mut self, _a: u64, _l: u64, _p: PagePerms) -> Result<(), MemoryError> {
                Ok(())
            }
            fn unmap_pages(&mut self, _a: u64, _l: u64) -> Result<(), MemoryError> {
                Ok(())
            }
            fn set_fs_base(&mut self, base: u64) -> Result<(), MemoryError> {
                self.fs_base = base;
                Ok(())
            }
            fn fs_base(&self) -> u64 {
                self.fs_base
            }
        }

        let mut mem = FlatMem {
            ram: vec![0u8; 8 * 1024 * 1024],
            fs_base: 0,
        };
        let code: [u8; 12] = [
            0xC8, 0x0B, 0x80, 0xD2, // mov x8, #94 (exit_group)
            0x00, 0x00, 0x80, 0xD2, // mov x0, #0
            0x01, 0x00, 0x00, 0xD4, // svc #0
        ];
        let elf = build_minimal_elf64_aarch64(&code, 0x0040_0000);
        let loaded = load_elf64_for_arch(
            &mut mem,
            Arch::Aarch64,
            &elf,
            &["/bin/arm64".into()],
            &["FOO=bar".into()],
            1000,
            1000,
        )
        .expect("AArch64 ELF64 should load");
        assert_eq!(loaded.arch, Arch::Aarch64);

        // Verify AArch64 vDSO mapped at vdso_addr exports __kernel_clock_gettime.
        let mut vdso_buf = vec![0u8; 4096];
        mem.read_bytes(loaded.vdso_addr, &mut vdso_buf).unwrap();
        assert!(lookup_vdso_symbol(&vdso_buf, "__kernel_clock_gettime").is_some());

        // Walk auxv on stack and verify AT_SYSINFO_EHDR, AT_HWCAP, and AT_PLATFORM="aarch64".
        let mut sp = loaded.initial_rsp;
        let argc = mem.read_u64(sp).unwrap();
        assert_eq!(argc, 1);
        sp += 8 * (1 + argc + 1); // skip argc, argv[0], NULL
        while mem.read_u64(sp).unwrap() != 0 {
            sp += 8;
        }
        sp += 8; // skip envp NULL
        let mut saw_vdso = false;
        let mut saw_hwcap = false;
        let mut saw_platform = false;
        loop {
            let k = mem.read_u64(sp).unwrap();
            let v = mem.read_u64(sp + 8).unwrap();
            sp += 16;
            if k == AT_NULL {
                break;
            }
            if k == AT_SYSINFO_EHDR {
                assert_eq!(v, loaded.vdso_addr);
                saw_vdso = true;
            } else if k == AT_HWCAP {
                assert_eq!(v, Arch::Aarch64.default_hwcap());
                saw_hwcap = true;
            } else if k == AT_PLATFORM {
                assert_eq!(mem.read_cstr(v, 32).unwrap(), "aarch64");
                saw_platform = true;
            }
        }
        assert!(saw_vdso && saw_hwcap && saw_platform);

        // Dispatch AArch64 syscalls through GuestKernel::handle_vcpu_syscall.
        let mut cfg = KernelConfig::new(PathBuf::from("/tmp"));
        cfg.guest_arch = Arch::Aarch64;
        let mut kernel =
            GuestKernel::new(cfg, &loaded, StdioMode::Capture, NoopPrivilegeRatchet::default())
                .unwrap();

        // 1. AArch64 uname (X8 = 160) reports machine="aarch64".
        let scratch = 0x0050_0000u64;
        let mut regs = Aarch64Regs::default();
        regs.x[8] = 160;
        regs.x[0] = scratch;
        assert_eq!(
            kernel.handle_vcpu_syscall(&mut mem, &VcpuRegs::Aarch64(regs)),
            SyscallOutcome::Continue(0)
        );
        let machine = mem.read_cstr(scratch + 260, 65).unwrap();
        assert_eq!(machine, "aarch64");

        // 2. AArch64 fstat(1, scratch) (X8 = 80) writes 128-byte asm-generic stat (st_mode at offset 16).
        mem.write_bytes(scratch, &[0xAAu8; 144]).unwrap();
        regs.x[8] = 80;
        regs.x[0] = 1;
        regs.x[1] = scratch;
        assert_eq!(
            kernel.handle_vcpu_syscall(&mut mem, &VcpuRegs::Aarch64(regs)),
            SyscallOutcome::Continue(0)
        );
        let mut st_raw = [0u8; 144];
        mem.read_bytes(scratch, &mut st_raw).unwrap();
        let st_mode = u32::from_le_bytes(st_raw[16..20].try_into().unwrap());
        assert_ne!(st_mode, 0);
        // Bytes 128..144 must remain untouched because AArch64 struct stat is 128 bytes!
        assert_eq!(&st_raw[128..144], &[0xAAu8; 16]);

        // 3. AArch64 epoll_create1 (X8=20), pipe2 (X8=59), epoll_ctl (X8=21), epoll_pwait (X8=22) use 16-byte epoll_event!
        regs.x[8] = 20;
        regs.x[0] = 0;
        let SyscallOutcome::Continue(epfd) =
            kernel.handle_vcpu_syscall(&mut mem, &VcpuRegs::Aarch64(regs))
        else {
            panic!("expected epoll_create1 fd");
        };
        assert!(epfd >= 3);

        regs.x[8] = 59;
        regs.x[0] = scratch;
        regs.x[1] = 0;
        assert_eq!(
            kernel.handle_vcpu_syscall(&mut mem, &VcpuRegs::Aarch64(regs)),
            SyscallOutcome::Continue(0)
        );
        let mut fds_raw = [0u8; 8];
        mem.read_bytes(scratch, &mut fds_raw).unwrap();
        let rfd = i32::from_le_bytes(fds_raw[0..4].try_into().unwrap());
        let wfd = i32::from_le_bytes(fds_raw[4..8].try_into().unwrap());

        // Write 1 byte to pipe so rfd is EPOLLIN-ready.
        mem.write_bytes(scratch + 0x100, b"X").unwrap();
        regs.x[8] = 64; // write
        regs.x[0] = wfd as u64;
        regs.x[1] = scratch + 0x100;
        regs.x[2] = 1;
        assert_eq!(
            kernel.handle_vcpu_syscall(&mut mem, &VcpuRegs::Aarch64(regs)),
            SyscallOutcome::Continue(1)
        );

        // Register rfd using 16-byte AArch64 epoll_event.
        let ev_in = LinuxEpollEvent {
            events: EPOLLIN,
            data: 0x1122_3344_5566_7788,
        };
        mem.write_bytes(scratch + 0x200, &ev_in.to_bytes_aarch64())
            .unwrap();
        regs.x[8] = 21; // epoll_ctl
        regs.x[0] = epfd as u64;
        regs.x[1] = 1; // EPOLL_CTL_ADD
        regs.x[2] = rfd as u64;
        regs.x[3] = scratch + 0x200;
        assert_eq!(
            kernel.handle_vcpu_syscall(&mut mem, &VcpuRegs::Aarch64(regs)),
            SyscallOutcome::Continue(0)
        );

        // Wait with epoll_pwait (X8=22) and verify 16-byte aligned output.
        regs.x[8] = 22;
        regs.x[0] = epfd as u64;
        regs.x[1] = scratch + 0x300;
        regs.x[2] = 4;
        regs.x[3] = 0;
        regs.x[4] = 0;
        assert_eq!(
            kernel.handle_vcpu_syscall(&mut mem, &VcpuRegs::Aarch64(regs)),
            SyscallOutcome::Continue(1)
        );
        let mut ev_out_raw = [0u8; 16];
        mem.read_bytes(scratch + 0x300, &mut ev_out_raw).unwrap();
        let ev_out = LinuxEpollEvent::from_bytes_aarch64(&ev_out_raw);
        assert_eq!(ev_out.data, 0x1122_3344_5566_7788);
        assert_ne!(ev_out.events & EPOLLIN, 0);
    }

    #[test]
    fn milestone5o_syscalls_mseal_aio_dnotify_pty_and_fork_state() {
        use hypercage_abi::elf::build_minimal_elf64;
        use hypercage_abi::errno::{self, E2BIG, EAGAIN, EBADF, EINVAL, EOPNOTSUPP, EPERM, ESRCH};
        use hypercage_abi::memory::{GuestMemory, MemoryError, PagePerms};
        use hypercage_abi::ratchet::NoopPrivilegeRatchet;
        use hypercage_abi::structs::GuestRegs;
        use hypercage_abi::syscall::{
            DN_ATTRIB, DN_MULTISHOT, F_NOTIFY, F_SETSIG, MADV_DONTNEED, MAP_ANONYMOUS, MAP_FIXED,
            MAP_PRIVATE, PROT_NONE, PROT_READ, PROT_WRITE, SYS_CACHESTAT, SYS_FCNTL, SYS_IOPRIO_GET,
            SYS_IOPRIO_SET, SYS_IO_CANCEL, SYS_IO_DESTROY, SYS_IO_GETEVENTS, SYS_IO_SETUP,
            SYS_IO_SUBMIT, SYS_KCMP, SYS_LISTMOUNT, SYS_LSM_GET_SELF_ATTR, SYS_LSM_LIST_MODULES,
            SYS_MADVISE, SYS_MEMBARRIER, SYS_MMAP, SYS_MPROTECT, SYS_MREMAP, SYS_MSEAL, SYS_MUNMAP,
            SYS_OPENAT, SYS_READAHEAD, SYS_SYNC_FILE_RANGE, SYS_SYSFS, SYS_USTAT,
        };

        struct FlatMem {
            ram: Vec<u8>,
            fs_base: u64,
        }
        impl GuestMemory for FlatMem {
            fn ram_size(&self) -> u64 {
                self.ram.len() as u64
            }
            fn read_bytes(&self, addr: u64, buf: &mut [u8]) -> Result<(), MemoryError> {
                let s = addr as usize;
                let e = s + buf.len();
                if e > self.ram.len() {
                    return Err(MemoryError::OutOfBounds {
                        addr,
                        len: buf.len(),
                    });
                }
                buf.copy_from_slice(&self.ram[s..e]);
                Ok(())
            }
            fn write_bytes(&mut self, addr: u64, data: &[u8]) -> Result<(), MemoryError> {
                let s = addr as usize;
                let e = s + data.len();
                if e > self.ram.len() {
                    return Err(MemoryError::OutOfBounds {
                        addr,
                        len: data.len(),
                    });
                }
                self.ram[s..e].copy_from_slice(data);
                Ok(())
            }
            fn map_pages(&mut self, _a: u64, _l: u64, _p: PagePerms) -> Result<(), MemoryError> {
                Ok(())
            }
            fn unmap_pages(&mut self, _a: u64, _l: u64) -> Result<(), MemoryError> {
                Ok(())
            }
            fn set_fs_base(&mut self, base: u64) -> Result<(), MemoryError> {
                self.fs_base = base;
                Ok(())
            }
            fn fs_base(&self) -> u64 {
                self.fs_base
            }
        }

        let tmp = std::env::temp_dir().join(format!(
            "hypercage_m5o_unit_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&tmp).unwrap();
        let mut mem = FlatMem {
            ram: vec![0u8; 8 * 1024 * 1024],
            fs_base: 0,
        };
        let elf = build_minimal_elf64(&[0x0f, 0x05], 0x0040_0000);
        let loaded = load_elf64_for_arch(
            &mut mem,
            Arch::X86_64,
            &elf,
            &["/bin/test".into()],
            &[],
            1000,
            1000,
        )
        .unwrap();
        let cfg = KernelConfig::new(tmp.clone());
        let mut kernel = GuestKernel::new(
            cfg,
            &loaded,
            StdioMode::Capture,
            NoopPrivilegeRatchet::default(),
        )
        .unwrap();
        let scratch = 0x200000u64;

        let call = |k: &mut GuestKernel<NoopPrivilegeRatchet>,
                    m: &mut FlatMem,
                    nr: u64,
                    a0: u64,
                    a1: u64,
                    a2: u64,
                    a3: u64,
                    a4: u64,
                    a5: u64|
         -> i64 {
            let regs = GuestRegs {
                rax: nr,
                rdi: a0,
                rsi: a1,
                rdx: a2,
                r10: a3,
                r8: a4,
                r9: a5,
                ..GuestRegs::default()
            };
            match k.handle_syscall(m, &regs) {
                SyscallOutcome::Continue(v) => v,
                other => panic!("unexpected outcome for syscall {nr}: {other:?}"),
            }
        };

        // 1. mseal(2) blocks munmap, mprotect, mremap, mmap(MAP_FIXED), and MADV_DONTNEED on RO anon VMA.
        let base = call(
            &mut kernel,
            &mut mem,
            SYS_MMAP,
            0,
            4096 * 4,
            u64::from(PROT_READ),
            u64::from(MAP_PRIVATE | MAP_ANONYMOUS),
            u64::MAX,
            0,
        );
        assert!(base > 0);
        assert_eq!(
            call(&mut kernel, &mut mem, SYS_MSEAL, base as u64, 4096, 1, 0, 0, 0),
            errno::neg(EINVAL)
        );
        assert_eq!(
            call(&mut kernel, &mut mem, SYS_MSEAL, base as u64, 4096 * 2, 0, 0, 0, 0),
            0
        );
        assert_eq!(
            call(&mut kernel, &mut mem, SYS_MUNMAP, base as u64, 4096, 0, 0, 0, 0),
            errno::neg(EPERM)
        );
        assert_eq!(
            call(
                &mut kernel,
                &mut mem,
                SYS_MPROTECT,
                base as u64,
                4096,
                u64::from(PROT_NONE),
                0,
                0,
                0
            ),
            errno::neg(EPERM)
        );
        assert_eq!(
            call(
                &mut kernel,
                &mut mem,
                SYS_MADVISE,
                base as u64,
                4096,
                MADV_DONTNEED as u64,
                0,
                0,
                0
            ),
            errno::neg(EPERM)
        );
        assert_eq!(
            call(
                &mut kernel,
                &mut mem,
                SYS_MREMAP,
                base as u64,
                4096,
                8192,
                1, // MREMAP_MAYMOVE
                0,
                0
            ),
            errno::neg(EPERM)
        );
        assert_eq!(
            call(
                &mut kernel,
                &mut mem,
                SYS_MMAP,
                base as u64,
                4096,
                u64::from(PROT_READ | PROT_WRITE),
                u64::from(MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED),
                u64::MAX,
                0
            ),
            errno::neg(EPERM)
        );

        // 2. ioprio_get / ioprio_set
        let orig = call(&mut kernel, &mut mem, SYS_IOPRIO_GET, 1, 0, 0, 0, 0, 0);
        assert_eq!(orig, (2 << 13) | 4);
        assert_eq!(
            call(&mut kernel, &mut mem, SYS_IOPRIO_SET, 1, 0, (2 << 13) | 2, 0, 0, 0),
            0
        );
        assert_eq!(
            call(&mut kernel, &mut mem, SYS_IOPRIO_GET, 1, 0, 0, 0, 0, 0),
            (2 << 13) | 2
        );
        assert_eq!(
            call(&mut kernel, &mut mem, SYS_IOPRIO_SET, 1, 0, (2 << 13) | 8, 0, 0, 0),
            errno::neg(EINVAL)
        );

        // 3. kcmp(2)
        let pid = u64::from(kernel.config.pid);
        assert_eq!(
            call(&mut kernel, &mut mem, SYS_KCMP, pid, pid, 1 /* KCMP_VM */, 0, 0, 0),
            0
        );
        assert_eq!(
            call(&mut kernel, &mut mem, SYS_KCMP, pid, 999_999, 0, 0, 0, 0),
            errno::neg(ESRCH)
        );
        assert_eq!(
            call(&mut kernel, &mut mem, SYS_KCMP, pid, pid, 99, 0, 0, 0),
            errno::neg(EINVAL)
        );

        // 4. sysfs(2) & ustat(2)
        let n_fs = call(&mut kernel, &mut mem, SYS_SYSFS, 3, 0, 0, 0, 0, 0);
        assert!(n_fs >= 4);
        mem.write_bytes(scratch, b"ext4\0").unwrap();
        assert_eq!(
            call(&mut kernel, &mut mem, SYS_SYSFS, 1, scratch, 0, 0, 0, 0),
            0
        );
        assert_eq!(
            call(&mut kernel, &mut mem, SYS_USTAT, u64::from(u32::MAX), scratch, 0, 0, 0, 0),
            errno::neg(EINVAL)
        );

        // 5. lsm_list_modules & lsm_get_self_attr
        mem.write_u32(scratch, 4).unwrap();
        assert_eq!(
            call(&mut kernel, &mut mem, SYS_LSM_LIST_MODULES, scratch + 16, scratch, 0, 0, 0, 0),
            errno::neg(E2BIG)
        );
        mem.write_u32(scratch, 64).unwrap();
        assert_eq!(
            call(&mut kernel, &mut mem, SYS_LSM_LIST_MODULES, scratch + 16, scratch, 0, 0, 0, 0),
            2
        );
        assert_eq!(
            call(&mut kernel, &mut mem, SYS_LSM_GET_SELF_ATTR, 100, 0, scratch, 0, 0, 0),
            errno::neg(EOPNOTSUPP)
        );

        // 6. membarrier(2), listmount(2), readahead(2), sync_file_range(2), cachestat(2)
        let mb_mask = call(&mut kernel, &mut mem, SYS_MEMBARRIER, 0, 0, 0, 0, 0, 0);
        assert_ne!(mb_mask & 1, 0);
        assert_eq!(
            call(&mut kernel, &mut mem, SYS_MEMBARRIER, 1 << 3, 0, 0, 0, 0, 0),
            errno::neg(EPERM)
        );
        assert_eq!(
            call(&mut kernel, &mut mem, SYS_MEMBARRIER, 1 << 4, 0, 0, 0, 0, 0),
            0
        );
        assert_eq!(
            call(&mut kernel, &mut mem, SYS_MEMBARRIER, 1 << 3, 0, 0, 0, 0, 0),
            0
        );
        assert_eq!(
            call(&mut kernel, &mut mem, SYS_READAHEAD, u64::MAX, 0, 4096, 0, 0, 0),
            errno::neg(EBADF)
        );
        assert_eq!(
            call(&mut kernel, &mut mem, SYS_SYNC_FILE_RANGE, u64::MAX, 0, 1, 2, 0, 0),
            errno::neg(EBADF)
        );
        assert_eq!(
            call(&mut kernel, &mut mem, SYS_LISTMOUNT, 0, scratch, 4, 0, 0, 0),
            errno::neg(hypercage_abi::errno::EFAULT)
        );
        mem.write_bytes(scratch + 0x100, b"/\0").unwrap();
        let dir_fd = call(
            &mut kernel,
            &mut mem,
            SYS_OPENAT,
            hypercage_abi::syscall::AT_FDCWD as u64,
            scratch + 0x100,
            0,
            0,
            0,
            0,
        );
        assert!(dir_fd >= 3);
        assert_eq!(
            call(&mut kernel, &mut mem, SYS_FCNTL, dir_fd as u64, F_SETSIG, 35, 0, 0, 0),
            0
        );
        assert_eq!(
            call(
                &mut kernel,
                &mut mem,
                SYS_FCNTL,
                dir_fd as u64,
                F_NOTIFY,
                u64::from(DN_ATTRIB | DN_MULTISHOT),
                0,
                0,
                0
            ),
            0
        );
        // cachestat on directory fd returns 0 cached pages cleanly
        mem.write_bytes(scratch + 0x200, &[0u8; 16]).unwrap();
        assert_eq!(
            call(
                &mut kernel,
                &mut mem,
                SYS_CACHESTAT,
                dir_fd as u64,
                scratch + 0x200,
                scratch + 0x240,
                0,
                0,
                0
            ),
            0
        );

        // 7. Linux AIO (io_setup / io_submit / io_getevents / io_cancel / io_destroy)
        mem.write_u64(scratch + 0x300, 0).unwrap();
        assert_eq!(
            call(&mut kernel, &mut mem, SYS_IO_SETUP, 4, scratch + 0x300, 0, 0, 0, 0),
            0
        );
        let ctx_id = mem.read_u64(scratch + 0x300).unwrap();
        assert_ne!(ctx_id, 0);
        assert_eq!(
            call(&mut kernel, &mut mem, SYS_IO_SUBMIT, ctx_id, 0, 0, 0, 0, 0),
            0
        );
        assert_eq!(
            call(&mut kernel, &mut mem, SYS_IO_GETEVENTS, ctx_id, 0, 4, scratch + 0x320, 0, 0),
            0
        );
        assert_eq!(
            call(
                &mut kernel,
                &mut mem,
                SYS_IO_CANCEL,
                ctx_id,
                scratch + 0x320,
                scratch + 0x380,
                0,
                0,
                0
            ),
            errno::neg(EAGAIN)
        );
        assert_eq!(
            call(&mut kernel, &mut mem, SYS_IO_DESTROY, ctx_id, 0, 0, 0, 0, 0),
            0
        );

        // 8. Virtual /dev/ptmx + become_fork_child resets child CPU ticks & propagates subreaper
        mem.write_bytes(scratch + 0x400, b"/dev/ptmx\0").unwrap();
        let ptmx_fd = call(
            &mut kernel,
            &mut mem,
            SYS_OPENAT,
            hypercage_abi::syscall::AT_FDCWD as u64,
            scratch + 0x400,
            2, // O_RDWR
            0,
            0,
            0,
        );
        assert!(ptmx_fd >= 3);
        assert!(kernel.fs.pty_index(ptmx_fd as i32).is_some());

        kernel.child_subreaper.store(true, Ordering::Release);
        kernel.child_utime_ticks.store(42, Ordering::Release);
        let parent_pid = kernel.config.pid;
        let fork_req = ForkRequest {
            child_guest_pid: 2001,
            child_regs: GuestRegs::default(),
            child_aarch64_regs: None,
            parent_tid_ptr: 0,
            child_tid_ptr: 0,
            set_child_tid: false,
            clear_child_tid: false,
            clone_parent: false,
            pidfd_ptr: 0,
            clone_newpid: false,
            clone_newuser: false,
            clone_newns: false,
            clone_newnet: false,
            clone_newipc: false,
            clone_newuts: false,
            clone_vfork: false,
            clone_flags: 0,
        };
        kernel.become_fork_child(&fork_req);
        assert_eq!(kernel.child_utime_ticks.load(Ordering::Acquire), 0);
        assert_eq!(kernel.ancestor_subreaper_pid, parent_pid);
        assert!(!kernel.child_subreaper.load(Ordering::Acquire));

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn milestone_5p_pty_ioctls_fork_cbpf_clone3_and_arm64_raw_denied_stats() {
        use hypercage_abi::elf::build_minimal_elf64;
        use hypercage_abi::errno::{self, EAGAIN, ENOSYS};
        use hypercage_abi::hypervisor::{Aarch64Regs, Arch, VcpuRegs};
        use hypercage_abi::memory::{MemoryError, PagePerms};
        use hypercage_abi::ratchet::NoopPrivilegeRatchet;
        use hypercage_abi::syscall::{
            AF_UNIX, AT_FDCWD, CLONE_SETTLS, CLONE_THREAD, CLONE_VM, SIGWINCH, SOCK_DGRAM,
            SOL_SOCKET, SYS_CLONE3, SYS_CLOSE, SYS_IOCTL, SYS_OPENAT, SYS_READ, SYS_RECVFROM,
            SYS_SENDTO, SYS_SETSOCKOPT, SYS_SOCKETPAIR, SYS_WRITE, TCGETS, TIOCGPGRP, TIOCGWINSZ,
            TIOCSPGRP,
        };

        struct FlatMem {
            ram: Vec<u8>,
            fs_base: u64,
        }
        impl GuestMemory for FlatMem {
            fn ram_size(&self) -> u64 {
                self.ram.len() as u64
            }
            fn read_bytes(&self, addr: u64, buf: &mut [u8]) -> Result<(), MemoryError> {
                let s = addr as usize;
                let e = s
                    .checked_add(buf.len())
                    .ok_or(MemoryError::OutOfBounds { addr, len: buf.len() })?;
                if e > self.ram.len() {
                    return Err(MemoryError::OutOfBounds { addr, len: buf.len() });
                }
                buf.copy_from_slice(&self.ram[s..e]);
                Ok(())
            }
            fn write_bytes(&mut self, addr: u64, data: &[u8]) -> Result<(), MemoryError> {
                let s = addr as usize;
                let e = s
                    .checked_add(data.len())
                    .ok_or(MemoryError::OutOfBounds { addr, len: data.len() })?;
                if e > self.ram.len() {
                    return Err(MemoryError::OutOfBounds { addr, len: data.len() });
                }
                self.ram[s..e].copy_from_slice(data);
                Ok(())
            }
            fn map_pages(&mut self, _addr: u64, _len: u64, _perms: PagePerms) -> Result<(), MemoryError> {
                Ok(())
            }
            fn unmap_pages(&mut self, _addr: u64, _len: u64) -> Result<(), MemoryError> {
                Ok(())
            }
            fn set_fs_base(&mut self, base: u64) -> Result<(), MemoryError> {
                self.fs_base = base;
                Ok(())
            }
            fn fs_base(&self) -> u64 {
                self.fs_base
            }
        }

        let tmp = std::env::temp_dir().join(format!(
            "hc_m5p_kernel_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::create_dir_all(&tmp);
        let mut mem = FlatMem {
            ram: vec![0u8; 8 * 1024 * 1024],
            fs_base: 0,
        };
        let elf = build_minimal_elf64(&[0x0f, 0x05], 0x0040_0000);
        let loaded = load_elf64_for_arch(
            &mut mem,
            Arch::X86_64,
            &elf,
            &["/bin/test".into()],
            &[],
            1000,
            1000,
        )
        .unwrap();
        let mut cfg = KernelConfig::new(tmp.clone());
        cfg.guest_arch = Arch::Aarch64;
        cfg.allow_container_bpf_keyring = false;
        let mut kernel = GuestKernel::new(
            cfg,
            &loaded,
            StdioMode::Capture,
            NoopPrivilegeRatchet::default(),
        )
        .unwrap();
        let scratch = 0x200000u64;

        let call = |k: &mut GuestKernel<NoopPrivilegeRatchet>,
                    m: &mut FlatMem,
                    nr: u64,
                    a0: u64,
                    a1: u64,
                    a2: u64,
                    a3: u64,
                    a4: u64,
                    a5: u64|
         -> i64 {
            let regs = GuestRegs {
                rax: nr,
                rdi: a0,
                rsi: a1,
                rdx: a2,
                r10: a3,
                r8: a4,
                r9: a5,
                ..Default::default()
            };
            match k.handle_syscall(m, &regs) {
                SyscallOutcome::Continue(r) => r,
                other => panic!("unexpected outcome for syscall {nr}: {other:?}"),
            }
        };

        // 1. Bug R6: Virtual PTY (/dev/ptmx + /dev/pts/<n>) ioctls + SIGWINCH + I/O + fork export/import
        mem.write_bytes(scratch, b"/dev/ptmx\0").unwrap();
        let mfd = call(&mut kernel, &mut mem, SYS_OPENAT, AT_FDCWD as u64, scratch, 2, 0, 0, 0);
        assert!(mfd >= 3);
        const TIOCGPTN: u64 = 0x8004_5430;
        const TIOCSPTLCK: u64 = 0x4004_5431;
        const TIOCSWINSZ: u64 = 0x5414;
        const TIOCSCTTY: u64 = 0x540E;
        const TCSETS: u64 = 0x5402;

        mem.write_u32(scratch + 0x100, 0).unwrap();
        assert_eq!(call(&mut kernel, &mut mem, SYS_IOCTL, mfd as u64, TIOCSPTLCK, scratch + 0x100, 0, 0, 0), 0);
        assert_eq!(call(&mut kernel, &mut mem, SYS_IOCTL, mfd as u64, TIOCGPTN, scratch + 0x104, 0, 0, 0), 0);
        let pty_n = mem.read_u32(scratch + 0x104).unwrap();
        let pts_path = format!("/dev/pts/{pty_n}\0");
        mem.write_bytes(scratch + 0x120, pts_path.as_bytes()).unwrap();
        let sfd = call(&mut kernel, &mut mem, SYS_OPENAT, AT_FDCWD as u64, scratch + 0x120, 2, 0, 0, 0);
        assert!(sfd >= 3);

        // TIOCSCTTY + TIOCSPGRP/TIOCGPGRP
        assert_eq!(call(&mut kernel, &mut mem, SYS_IOCTL, sfd as u64, TIOCSCTTY, 0, 0, 0, 0), 0);
        mem.write_u32(scratch + 0x140, 777).unwrap();
        assert_eq!(call(&mut kernel, &mut mem, SYS_IOCTL, sfd as u64, TIOCSPGRP, scratch + 0x140, 0, 0, 0), 0);
        assert_eq!(call(&mut kernel, &mut mem, SYS_IOCTL, mfd as u64, TIOCGPGRP, scratch + 0x144, 0, 0, 0), 0);
        assert_eq!(mem.read_u32(scratch + 0x144).unwrap(), 777);

        // TIOCSWINSZ -> TIOCGWINSZ round-trip + SIGWINCH delivery when pgrp matches self
        let own_pgid = kernel.config.pgid;
        mem.write_u32(scratch + 0x140, own_pgid).unwrap();
        assert_eq!(call(&mut kernel, &mut mem, SYS_IOCTL, sfd as u64, TIOCSPGRP, scratch + 0x140, 0, 0, 0), 0);
        let mut ws = [0u8; 8];
        ws[0..2].copy_from_slice(&40u16.to_le_bytes());
        ws[2..4].copy_from_slice(&120u16.to_le_bytes());
        mem.write_bytes(scratch + 0x150, &ws).unwrap();
        assert_eq!(call(&mut kernel, &mut mem, SYS_IOCTL, mfd as u64, TIOCSWINSZ, scratch + 0x150, 0, 0, 0), 0);
        let mut ws_out = [0u8; 8];
        assert_eq!(call(&mut kernel, &mut mem, SYS_IOCTL, sfd as u64, TIOCGWINSZ, scratch + 0x160, 0, 0, 0), 0);
        mem.read_bytes(scratch + 0x160, &mut ws_out).unwrap();
        assert_eq!(u16::from_le_bytes([ws_out[0], ws_out[1]]), 40);
        assert_eq!(u16::from_le_bytes([ws_out[2], ws_out[3]]), 120);
        assert_ne!(kernel.signals.pending_mask(kernel.tid) & (1u64 << (SIGWINCH - 1)), 0);

        // TCGETS / TCSETS persistence across master <-> slave
        let mut termios = [0u8; 60];
        assert_eq!(call(&mut kernel, &mut mem, SYS_IOCTL, sfd as u64, TCGETS, scratch + 0x200, 0, 0, 0), 0);
        mem.read_bytes(scratch + 0x200, &mut termios).unwrap();
        termios[12..16].copy_from_slice(&0x1234u32.to_le_bytes());
        mem.write_bytes(scratch + 0x200, &termios).unwrap();
        assert_eq!(call(&mut kernel, &mut mem, SYS_IOCTL, sfd as u64, TCSETS, scratch + 0x200, 0, 0, 0), 0);
        let mut termios2 = [0u8; 60];
        assert_eq!(call(&mut kernel, &mut mem, SYS_IOCTL, mfd as u64, TCGETS, scratch + 0x240, 0, 0, 0), 0);
        mem.read_bytes(scratch + 0x240, &mut termios2).unwrap();
        assert_eq!(&termios2[12..16], &0x1234u32.to_le_bytes());

        // Live master -> slave I/O + ForkFdSpec export/import preservation
        mem.write_bytes(scratch + 0x300, b"pty-hi").unwrap();
        assert_eq!(call(&mut kernel, &mut mem, SYS_WRITE, mfd as u64, scratch + 0x300, 6, 0, 0, 0), 6);
        assert_eq!(call(&mut kernel, &mut mem, SYS_READ, sfd as u64, scratch + 0x310, 6, 0, 0, 0), 6);
        let mut pty_buf = [0u8; 6];
        mem.read_bytes(scratch + 0x310, &mut pty_buf).unwrap();
        assert_eq!(&pty_buf, b"pty-hi");

        let (specs, raw_fds) = kernel.fs.export_fork_fd_specs();
        assert!(specs.iter().any(|s| s.guest_fd == mfd as i32 && s.kind == ForkFdKind::PtyMaster));
        assert!(specs.iter().any(|s| s.guest_fd == sfd as i32 && s.kind == ForkFdKind::PtySlave));
        assert!(raw_fds.len() >= 2);

        // 2. Bug R5a: SO_ATTACH_FILTER (classic BPF sock_fprog) on AF_UNIX SOCK_DGRAM
        assert_eq!(
            call(&mut kernel, &mut mem, SYS_SOCKETPAIR, u64::from(AF_UNIX), (SOCK_DGRAM as u64) | 0o4000, 0, scratch + 0x400, 0, 0),
            0
        );
        let sv0 = mem.read_u32(scratch + 0x400).unwrap() as i32;
        let sv1 = mem.read_u32(scratch + 0x404).unwrap() as i32;
        // Filter: accept if byte[0] == b'K' returning 3 bytes, else return 0 (drop).
        let filter_addr = scratch + 0x440;
        let mut insns = Vec::new();
        for (code, jt, jf, k) in [
            (0x30u16, 0u8, 0u8, 0u32),             // BPF_LD | BPF_B | BPF_ABS, k=0
            (0x15u16, 0u8, 1u8, u32::from(b'K')),  // BPF_JMP | BPF_JEQ | BPF_K
            (0x06u16, 0u8, 0u8, 3u32),             // BPF_RET | BPF_K, k=3
            (0x06u16, 0u8, 0u8, 0u32),             // BPF_RET | BPF_K, k=0
        ] {
            insns.extend_from_slice(&code.to_le_bytes());
            insns.push(jt);
            insns.push(jf);
            insns.extend_from_slice(&k.to_le_bytes());
        }
        mem.write_bytes(filter_addr, &insns).unwrap();
        let mut fprog = [0u8; 16];
        fprog[0..2].copy_from_slice(&4u16.to_le_bytes());
        fprog[8..16].copy_from_slice(&filter_addr.to_le_bytes());
        mem.write_bytes(scratch + 0x420, &fprog).unwrap();
        assert_eq!(
            call(&mut kernel, &mut mem, SYS_SETSOCKOPT, sv1 as u64, SOL_SOCKET as u64, 26, scratch + 0x420, 16, 0),
            0
        );
        mem.write_bytes(scratch + 0x500, b"DROPME").unwrap();
        assert_eq!(call(&mut kernel, &mut mem, SYS_SENDTO, sv0 as u64, scratch + 0x500, 6, 0, 0, 0), 6);
        assert_eq!(
            call(&mut kernel, &mut mem, SYS_RECVFROM, sv1 as u64, scratch + 0x520, 16, 0, 0, 0),
            errno::neg(EAGAIN)
        );
        mem.write_bytes(scratch + 0x500, b"KEEPME").unwrap();
        assert_eq!(call(&mut kernel, &mut mem, SYS_SENDTO, sv0 as u64, scratch + 0x500, 6, 0, 0, 0), 6);
        assert_eq!(call(&mut kernel, &mut mem, SYS_RECVFROM, sv1 as u64, scratch + 0x520, 16, 0, 0, 0), 3);
        let mut kept = [0u8; 3];
        mem.read_bytes(scratch + 0x520, &mut kept).unwrap();
        assert_eq!(&kept, b"KEE");

        // 3. Bug R5b: SYS_CLONE3(NULL, 0) -> -ENOSYS, valid clone_args -> CloneThread with stack top + TLS
        assert_eq!(call(&mut kernel, &mut mem, SYS_CLONE3, 0, 0, 0, 0, 0, 0), errno::neg(ENOSYS));
        const CLONE_SIGHAND_TEST: u64 = 0x0000_0800;
        let mut cl_args = [0u8; 64];
        cl_args[0..8].copy_from_slice(
            &(CLONE_VM | CLONE_SIGHAND_TEST | CLONE_THREAD | CLONE_SETTLS).to_le_bytes(),
        );
        cl_args[40..48].copy_from_slice(&0x20000u64.to_le_bytes()); // stack base
        cl_args[48..56].copy_from_slice(&0x4000u64.to_le_bytes());  // stack size
        cl_args[56..64].copy_from_slice(&0x1234_5678u64.to_le_bytes()); // tls
        mem.write_bytes(scratch + 0x600, &cl_args).unwrap();
        let mut aarch64_clone3 = Aarch64Regs::default();
        aarch64_clone3.x[8] = 435; // AArch64 SYS_clone3
        aarch64_clone3.x[0] = scratch + 0x600;
        aarch64_clone3.x[1] = 64;
        aarch64_clone3.sp = 0x30000;
        match kernel.handle_vcpu_syscall(&mut mem, &VcpuRegs::Aarch64(aarch64_clone3)) {
            SyscallOutcome::CloneThread(req) => {
                assert_eq!(req.child_regs.rsp, 0x24000);
                assert_eq!(req.child_tls, Some(0x1234_5678));
                let child_a64 = req.child_aarch64_regs.expect("aarch64 child regs");
                assert_eq!(child_a64.sp, 0x24000);
                assert_eq!(child_a64.tpidr_el0, 0x1234_5678);
            }
            other => panic!("expected CloneThread from clone3, got {other:?}"),
        }

        // 4. Bug R8: ARM64 denied syscall records raw AArch64 nr (217 for add_key, NOT x86_64 248)
        let mut aarch64_add_key = Aarch64Regs::default();
        aarch64_add_key.x[8] = 217; // AArch64 SYS_add_key (x86_64 is 248)
        let _ = kernel.handle_vcpu_syscall(&mut mem, &VcpuRegs::Aarch64(aarch64_add_key));
        assert!(kernel.stats.guest_arch_aarch64);
        assert_eq!(kernel.stats.denied_syscalls.get(&217), Some(&1));
        assert_eq!(kernel.stats.denied_syscalls.get(&248), None);

        let _ = call(&mut kernel, &mut mem, SYS_CLOSE, mfd as u64, 0, 0, 0, 0, 0);
        let _ = call(&mut kernel, &mut mem, SYS_CLOSE, sfd as u64, 0, 0, 0, 0, 0);
        let _ = call(&mut kernel, &mut mem, SYS_CLOSE, sv0 as u64, 0, 0, 0, 0, 0);
        let _ = call(&mut kernel, &mut mem, SYS_CLOSE, sv1 as u64, 0, 0, 0, 0, 0);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_milestone5q_kernel_parity_fixes() {
        use hypercage_abi::elf::build_minimal_elf64;
        use hypercage_abi::errno::{self, E2BIG, EFAULT, EINVAL, ENOENT};
        use hypercage_abi::hypervisor::Arch;
        use hypercage_abi::memory::{MemoryError, PagePerms};
        use hypercage_abi::ratchet::NoopPrivilegeRatchet;
        use hypercage_abi::syscall::{
            AF_INET, AT_FDCWD, CLONE_FS, CLONE_NEWNS, SOCK_STREAM, SYS_CLONE3, SYS_CLOSE,
            SYS_OPENAT, SYS_READ, SYS_SETSOCKOPT, SYS_SOCKET,
        };

        struct FlatMem {
            ram: Vec<u8>,
            fs_base: u64,
        }
        impl GuestMemory for FlatMem {
            fn ram_size(&self) -> u64 {
                self.ram.len() as u64
            }
            fn read_bytes(&self, addr: u64, buf: &mut [u8]) -> Result<(), MemoryError> {
                let s = addr as usize;
                let e = s
                    .checked_add(buf.len())
                    .ok_or(MemoryError::OutOfBounds { addr, len: buf.len() })?;
                if e > self.ram.len() {
                    return Err(MemoryError::OutOfBounds { addr, len: buf.len() });
                }
                buf.copy_from_slice(&self.ram[s..e]);
                Ok(())
            }
            fn write_bytes(&mut self, addr: u64, data: &[u8]) -> Result<(), MemoryError> {
                let s = addr as usize;
                let e = s
                    .checked_add(data.len())
                    .ok_or(MemoryError::OutOfBounds { addr, len: data.len() })?;
                if e > self.ram.len() {
                    return Err(MemoryError::OutOfBounds { addr, len: data.len() });
                }
                self.ram[s..e].copy_from_slice(data);
                Ok(())
            }
            fn map_pages(&mut self, _addr: u64, _len: u64, _perms: PagePerms) -> Result<(), MemoryError> {
                Ok(())
            }
            fn unmap_pages(&mut self, _addr: u64, _len: u64) -> Result<(), MemoryError> {
                Ok(())
            }
            fn set_fs_base(&mut self, base: u64) -> Result<(), MemoryError> {
                self.fs_base = base;
                Ok(())
            }
            fn fs_base(&self) -> u64 {
                self.fs_base
            }
        }

        let tmp = std::env::temp_dir().join(format!(
            "hc_m5q_parity_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::create_dir_all(&tmp);
        let mut mem = FlatMem {
            ram: vec![0u8; 8 * 1024 * 1024],
            fs_base: 0,
        };
        let elf = build_minimal_elf64(&[0x0f, 0x05], 0x0040_0000);
        let loaded = load_elf64_for_arch(
            &mut mem,
            Arch::X86_64,
            &elf,
            &["/bin/test".into()],
            &[],
            1000,
            1000,
        )
        .unwrap();
        let mut cfg = KernelConfig::new(tmp.clone());
        cfg.no_net = false;
        cfg.virt_net = Some(VirtNetContext::default_isolated());
        let mut kernel = GuestKernel::new(
            cfg,
            &loaded,
            StdioMode::Capture,
            NoopPrivilegeRatchet::default(),
        )
        .unwrap();
        let scratch = 0x200000u64;

        let call = |k: &mut GuestKernel<NoopPrivilegeRatchet>,
                    m: &mut FlatMem,
                    nr: u64,
                    a0: u64,
                    a1: u64,
                    a2: u64,
                    a3: u64,
                    a4: u64,
                    a5: u64|
         -> i64 {
            let regs = GuestRegs {
                rax: nr,
                rdi: a0,
                rsi: a1,
                rdx: a2,
                r10: a3,
                r8: a4,
                r9: a5,
                ..Default::default()
            };
            match k.handle_syscall(m, &regs) {
                SyscallOutcome::Continue(r) => r,
                other => panic!("unexpected outcome for syscall {nr}: {other:?}"),
            }
        };

        // 1. clone302 validation: extra non-zero bytes (>88) -> E2BIG, sighand-no-VM -> EINVAL,
        //    fs+newns -> EINVAL (before EPERM), CLONE_PIDFD invalid ptr -> EFAULT.
        let mut extra = [0u8; 96];
        extra[95] = 1;
        mem.write_bytes(scratch, &extra).unwrap();
        assert_eq!(call(&mut kernel, &mut mem, SYS_CLONE3, scratch, 96, 0, 0, 0, 0), errno::neg(E2BIG));

        let mut sighand_no_vm = [0u8; 64];
        sighand_no_vm[0..8].copy_from_slice(&0x0000_0800u64.to_le_bytes()); // CLONE_SIGHAND
        mem.write_bytes(scratch + 0x100, &sighand_no_vm).unwrap();
        assert_eq!(
            call(&mut kernel, &mut mem, SYS_CLONE3, scratch + 0x100, 64, 0, 0, 0, 0),
            errno::neg(EINVAL)
        );

        let mut fs_newns = [0u8; 64];
        fs_newns[0..8].copy_from_slice(&(CLONE_FS | CLONE_NEWNS).to_le_bytes());
        mem.write_bytes(scratch + 0x200, &fs_newns).unwrap();
        assert_eq!(
            call(&mut kernel, &mut mem, SYS_CLONE3, scratch + 0x200, 64, 0, 0, 0, 0),
            errno::neg(EINVAL)
        );

        let mut bad_pidfd = [0u8; 64];
        bad_pidfd[0..8].copy_from_slice(&0x0000_1000u64.to_le_bytes()); // CLONE_PIDFD
        bad_pidfd[8..16].copy_from_slice(&u64::MAX.to_le_bytes()); // invalid address
        mem.write_bytes(scratch + 0x300, &bad_pidfd).unwrap();
        assert_eq!(
            call(&mut kernel, &mut mem, SYS_CLONE3, scratch + 0x300, 64, 0, 0, 0, 0),
            errno::neg(EFAULT)
        );

        // 2. Virtual /proc/filesystems reports only supported filesystems (tmpfs, not ext4).
        let ppath = b"/proc/filesystems\0";
        mem.write_bytes(scratch + 0x400, ppath).unwrap();
        let fd = call(&mut kernel, &mut mem, SYS_OPENAT, AT_FDCWD as u64, scratch + 0x400, 0, 0, 0, 0);
        assert!(fd >= 0);
        let n = call(&mut kernel, &mut mem, SYS_READ, fd as u64, scratch + 0x500, 512, 0, 0, 0);
        assert!(n > 0);
        let mut fbuf = vec![0u8; n as usize];
        mem.read_bytes(scratch + 0x500, &mut fbuf).unwrap();
        let fstr = String::from_utf8_lossy(&fbuf);
        assert!(fstr.contains("nodev\ttmpfs\n"), "missing tmpfs: {fstr}");
        assert!(!fstr.contains("ext2") && !fstr.contains("ext4"), "unexpected block fs: {fstr}");
        let _ = call(&mut kernel, &mut mem, SYS_CLOSE, fd as u64, 0, 0, 0, 0, 0);

        // 3. setsockopt(IPPROTO_TCP, TCP_ULP=31) returns ENOENT (TLS module not loaded).
        let sfd = call(&mut kernel, &mut mem, SYS_SOCKET, u64::from(AF_INET), SOCK_STREAM as u64, 0, 0, 0, 0);
        assert!(sfd >= 0);
        mem.write_bytes(scratch + 0x800, b"tls\0").unwrap();
        assert_eq!(
            call(&mut kernel, &mut mem, SYS_SETSOCKOPT, sfd as u64, 6, 31, scratch + 0x800, 4, 0),
            errno::neg(ENOENT)
        );
        let _ = call(&mut kernel, &mut mem, SYS_CLOSE, sfd as u64, 0, 0, 0, 0, 0);

        // 4. SysvIpcState waiter counter tracking (GETNCNT / GETZCNT).
        let semid = kernel.sysvipc.semget(0x1234, 1, 0o1600, 1000, 1000).unwrap();
        kernel.sysvipc.sem_adjust_waiters(semid, 1, &[(0, -1, 0)]);
        assert_eq!(
            kernel.sysvipc.semctl(semid, 0, crate::sysvipc::GETNCNT, 0, None, None, 1000, 1000, 1000).unwrap().0,
            1
        );
        kernel.sysvipc.sem_adjust_waiters(semid, -1, &[(0, -1, 0)]);
        assert_eq!(
            kernel.sysvipc.semctl(semid, 0, crate::sysvipc::GETNCNT, 0, None, None, 1000, 1000, 1000).unwrap().0,
            0
        );
        let _ = kernel.sysvipc.semctl(semid, 0, crate::sysvipc::IPC_RMID, 0, None, None, 1000, 1000, 1000);

        // 5. file_getattr(468) / file_setattr(469) validation (file_attr04 parity).
        let fpath = b"/fattr_test\0";
        mem.write_bytes(scratch + 0x900, fpath).unwrap();
        let rfd = call(
            &mut kernel,
            &mut mem,
            SYS_OPENAT,
            AT_FDCWD as u64,
            scratch + 0x900,
            (hypercage_abi::syscall::O_RDWR | hypercage_abi::syscall::O_CREAT) as u64,
            0o644,
            0,
            0,
        );
        assert!(rfd >= 0);
        // Using a non-directory fd as dirfd with a relative filename must return ENOTDIR.
        mem.write_bytes(scratch + 0x920, b"subfile\0").unwrap();
        assert_eq!(
            call(
                &mut kernel,
                &mut mem,
                hypercage_abi::syscall::SYS_FILE_GETATTR,
                rfd as u64,
                scratch + 0x920,
                scratch + 0x940,
                24,
                0,
                0,
            ),
            errno::neg(hypercage_abi::errno::ENOTDIR)
        );
        assert_eq!(
            call(
                &mut kernel,
                &mut mem,
                hypercage_abi::syscall::SYS_FILE_SETATTR,
                rfd as u64,
                scratch + 0x920,
                scratch + 0x940,
                24,
                0,
                0,
            ),
            errno::neg(hypercage_abi::errno::ENOTDIR)
        );
        // Valid file succeeds for file_getattr and rejects undersized struct (<24) with EINVAL.
        assert_eq!(
            call(
                &mut kernel,
                &mut mem,
                hypercage_abi::syscall::SYS_FILE_GETATTR,
                AT_FDCWD as u64,
                scratch + 0x900,
                scratch + 0x940,
                24,
                0,
                0,
            ),
            0
        );
        assert_eq!(
            call(
                &mut kernel,
                &mut mem,
                hypercage_abi::syscall::SYS_FILE_GETATTR,
                AT_FDCWD as u64,
                scratch + 0x900,
                scratch + 0x940,
                20,
                0,
                0,
            ),
            errno::neg(EINVAL)
        );
        let _ = call(&mut kernel, &mut mem, SYS_CLOSE, rfd as u64, 0, 0, 0, 0, 0);
        // O_PATH fd on a regular file must also return ENOTDIR when used as dirfd.
        let pfd = call(
            &mut kernel,
            &mut mem,
            SYS_OPENAT,
            AT_FDCWD as u64,
            scratch + 0x900,
            hypercage_abi::syscall::O_PATH as u64,
            0,
            0,
            0,
        );
        assert!(pfd >= 0);
        assert_eq!(
            call(
                &mut kernel,
                &mut mem,
                hypercage_abi::syscall::SYS_FILE_GETATTR,
                pfd as u64,
                scratch + 0x920,
                scratch + 0x940,
                24,
                0,
                0,
            ),
            errno::neg(hypercage_abi::errno::ENOTDIR)
        );
        let _ = call(&mut kernel, &mut mem, SYS_CLOSE, pfd as u64, 0, 0, 0, 0, 0);

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn milestone5r_pty_fork_close_eio_abstract_unix_dev_shm_cross_pid_proc_and_profile_dir() {
        use hypercage_abi::errno::{self, EIO, EPERM};
        use hypercage_abi::memory::{GuestMemory, MemoryError, PagePerms};
        use hypercage_abi::ratchet::NoopPrivilegeRatchet;
        use hypercage_abi::syscall::{
            AF_UNIX, AT_FDCWD, CLONE_NEWIPC, CLONE_NEWNET, CLONE_NEWNS, CLONE_NEWPID,
            CLONE_NEWUSER, CLONE_NEWUTS, O_CREAT, O_DIRECTORY, O_RDWR, POLLHUP, POLLIN, R_OK,
            SOCK_STREAM, SYS_CLOSE, SYS_FACCESSAT, SYS_GETDENTS64, SYS_IOCTL, SYS_MOUNT,
            SYS_NEWFSTATAT, SYS_OPENAT, SYS_READ, SYS_SOCKET, SYS_STATX, SYS_UNSHARE, SYS_WRITE,
            W_OK, X_OK,
        };

        struct FlatMem {
            ram: Vec<u8>,
            fs_base: u64,
        }
        impl GuestMemory for FlatMem {
            fn ram_size(&self) -> u64 {
                self.ram.len() as u64
            }
            fn read_bytes(&self, addr: u64, buf: &mut [u8]) -> Result<(), MemoryError> {
                let s = addr as usize;
                let e = s
                    .checked_add(buf.len())
                    .ok_or(MemoryError::OutOfBounds { addr, len: buf.len() })?;
                if e > self.ram.len() {
                    return Err(MemoryError::OutOfBounds { addr, len: buf.len() });
                }
                buf.copy_from_slice(&self.ram[s..e]);
                Ok(())
            }
            fn write_bytes(&mut self, addr: u64, data: &[u8]) -> Result<(), MemoryError> {
                let s = addr as usize;
                let e = s
                    .checked_add(data.len())
                    .ok_or(MemoryError::OutOfBounds { addr, len: data.len() })?;
                if e > self.ram.len() {
                    return Err(MemoryError::OutOfBounds { addr, len: data.len() });
                }
                self.ram[s..e].copy_from_slice(data);
                Ok(())
            }
            fn map_pages(&mut self, _addr: u64, _len: u64, _perms: PagePerms) -> Result<(), MemoryError> {
                Ok(())
            }
            fn unmap_pages(&mut self, _addr: u64, _len: u64) -> Result<(), MemoryError> {
                Ok(())
            }
            fn set_fs_base(&mut self, base: u64) -> Result<(), MemoryError> {
                self.fs_base = base;
                Ok(())
            }
            fn fs_base(&self) -> u64 {
                self.fs_base
            }
        }

        let uniq = format!(
            "hc_m5r_unit_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        // Deliberately > 110-byte sysroot path to exercise H2-11 macOS 104-byte sun_path limit!
        let long_seg = "waycompose-hl-desktop-sysroot-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let base = std::env::temp_dir().join(&uniq);
        let ro_root = base.join(long_seg);
        let rw_tmp = base.join("rw_tmp");
        let ff_prof = rw_tmp.join("ff-prof");
        std::fs::create_dir_all(ro_root.join("tmp")).unwrap();
        std::fs::create_dir_all(&ff_prof).unwrap();
        assert!(
            ro_root.join("tmp").as_os_str().len() > 104,
            "sysroot/tmp must exceed macOS 104-byte sun_path limit"
        );

        // H2-12: Verify unified auto_back_dev_shm_mount backs `/dev/shm` with distinct
        // 0o700 ephemeral directories in rooted/sysroot mode, cleans up on drop, and
        // respects explicit `/dev/shm` mounts.
        {
            use std::os::unix::fs::MetadataExt as _;
            let created_a;
            let created_b;
            {
                let mut binds_a = Vec::new();
                let mut shared_a = Vec::new();
                let mut eph_a = Vec::new();
                let mut tmpfs_a = BTreeMap::new();
                crate::vfs::auto_back_dev_shm_mount(
                    &ro_root,
                    false,
                    &mut binds_a,
                    &mut shared_a,
                    &mut eph_a,
                    &mut tmpfs_a,
                );
                let bm_a = binds_a
                    .iter()
                    .find(|b| b.guest_path == Path::new("/dev/shm") && b.writable)
                    .expect("H2-12: rooted sysroot must auto-back writable /dev/shm");
                let meta_a = std::fs::symlink_metadata(&bm_a.host_path).unwrap();
                assert!(!meta_a.file_type().is_symlink());
                assert_eq!(meta_a.mode() & 0o777, 0o700);
                created_a = bm_a.host_path.clone();

                let mut binds_b = Vec::new();
                let mut shared_b = Vec::new();
                let mut eph_b = Vec::new();
                let mut tmpfs_b = BTreeMap::new();
                crate::vfs::auto_back_dev_shm_mount(
                    &ro_root,
                    false,
                    &mut binds_b,
                    &mut shared_b,
                    &mut eph_b,
                    &mut tmpfs_b,
                );
                let bm_b = binds_b
                    .iter()
                    .find(|b| b.guest_path == Path::new("/dev/shm") && b.writable)
                    .expect("H2-12: second rooted sysroot must auto-back writable /dev/shm");
                let meta_b = std::fs::symlink_metadata(&bm_b.host_path).unwrap();
                assert!(!meta_b.file_type().is_symlink());
                assert_eq!(meta_b.mode() & 0o777, 0o700);
                created_b = bm_b.host_path.clone();
                assert_ne!(
                    created_a, created_b,
                    "H2-12: two sandboxes on same rootfs must get distinct /dev/shm dirs"
                );
                assert_eq!(eph_a.len(), 1);
                assert_eq!(eph_b.len(), 1);
            }
            assert!(
                !created_a.exists() && !created_b.exists(),
                "H2-12: EphemeralTmpfsDir must remove auto-backed /dev/shm dirs on drop"
            );

            // Explicit bind mount overrides any earlier /dev/shm entry cleanly.
            let fs_shm = JailedFs::new(&ro_root, false, &[], StdioMode::Capture).unwrap();
            fs_shm.mount_rw_bind(&rw_tmp, Path::new("/dev/shm")).unwrap();
            let (_, hp, w) = fs_shm.resolve(AT_FDCWD, "/dev/shm").unwrap();
            assert!(w);
            assert_eq!(hp, std::fs::canonicalize(&rw_tmp).unwrap());
        }

        let mut kcfg = KernelConfig::new(ro_root.clone());
        kcfg.root_writable = false;
        kcfg.rw_binds.push(MountSpec {
            host_path: rw_tmp.clone(),
            guest_path: PathBuf::from("/tmp"),
        });
        kcfg.allow_container_bpf_keyring = true;
        kcfg.fuse_broker = Some(Arc::new(crate::FuseBroker::new()));
        let loaded = LoadedImage {
            arch: hypercage_abi::hypervisor::Arch::X86_64,
            entry_rip: 0x40_0000,
            initial_rsp: 0x70_0000,
            brk_start: 0x50_0000,
            mmap_top: 0x6f_0000,
            stack_bottom: 0x6f_0000,
            stack_top: 0x70_0000,
            vvar_addr: 0,
            vdso_addr: 0,
            vdso_rt_sigreturn_addr: 0,
            interp_base: None,
            initial_mappings: Vec::new(),
        };
        let mut kernel = GuestKernel::new(
            kcfg,
            &loaded,
            StdioMode::Capture,
            NoopPrivilegeRatchet::default(),
        )
        .unwrap();
        let mut mem = FlatMem {
            ram: vec![0u8; 8 * 1024 * 1024],
            fs_base: 0,
        };
        let scratch = 0x20_0000u64;
        let call = |k: &mut GuestKernel<NoopPrivilegeRatchet>,
                    m: &mut FlatMem,
                    nr: u64,
                    a0: u64,
                    a1: u64,
                    a2: u64,
                    a3: u64,
                    a4: u64,
                    a5: u64|
         -> i64 {
            let regs = GuestRegs {
                rax: nr,
                rdi: a0,
                rsi: a1,
                rdx: a2,
                r10: a3,
                r8: a4,
                r9: a5,
                rip: 0x40_0000,
                rsp: 0x70_0000,
                ..Default::default()
            };
            match k.handle_syscall(m, &regs) {
                SyscallOutcome::Continue(r) => r,
                other => panic!("unexpected outcome for syscall {nr}: {other:?}"),
            }
        };

        // H2-9: PTY TIOCGPTPEER + slave write -> slave close -> master drains data then gets -EIO & POLLHUP!
        mem.write_bytes(scratch, b"/dev/ptmx\0").unwrap();
        let mfd = call(&mut kernel, &mut mem, SYS_OPENAT, AT_FDCWD as u64, scratch, O_RDWR as u64, 0, 0, 0);
        assert!(mfd >= 3);
        const TIOCGPTPEER: u64 = 0x5441;
        let sfd = call(&mut kernel, &mut mem, SYS_IOCTL, mfd as u64, TIOCGPTPEER, O_RDWR as u64, 0, 0, 0);
        assert!(sfd >= 3, "TIOCGPTPEER must open slave fd, got {sfd}");
        mem.write_bytes(scratch + 0x40, b"PTY_OK\n").unwrap();
        assert_eq!(call(&mut kernel, &mut mem, SYS_WRITE, sfd as u64, scratch + 0x40, 7, 0, 0, 0), 7);
        assert_eq!(call(&mut kernel, &mut mem, SYS_CLOSE, sfd as u64, 0, 0, 0, 0, 0), 0);
        assert_eq!(call(&mut kernel, &mut mem, SYS_READ, mfd as u64, scratch + 0x80, 32, 0, 0, 0), 7);
        let mut drained = [0u8; 7];
        mem.read_bytes(scratch + 0x80, &mut drained).unwrap();
        assert_eq!(&drained, b"PTY_OK\n");
        // After slave closed and buffer drained, master read returns -EIO (Linux PTY EOF)
        // and readiness includes POLLHUP (or POLLIN on host UnixStream EOF).
        assert_eq!(
            call(&mut kernel, &mut mem, SYS_READ, mfd as u64, scratch + 0x80, 32, 0, 0, 0),
            errno::neg(EIO)
        );
        let (mask, _) = kernel.fs.poll_fd_readiness(mfd as i32, kernel.tid).unwrap();
        assert_ne!(mask & (POLLHUP | POLLIN), 0);
        let _ = call(&mut kernel, &mut mem, SYS_CLOSE, mfd as u64, 0, 0, 0, 0, 0);

        // H2-9b: Pending slave exported across fork (`export_fork_fd_specs` + `release_exported_pty_pending_slaves`).
        // Releasing the parent's `pending_slave` drops the only slave end held by the parent so
        // master reads return `-EIO` instead of hanging forever.
        let mfd2 = call(&mut kernel, &mut mem, SYS_OPENAT, AT_FDCWD as u64, scratch, O_RDWR as u64, 0, 0, 0);
        assert!(mfd2 >= 3);
        let (specs, raw_fds) = kernel.fs.export_fork_fd_specs();
        assert!(
            specs.iter().any(|s| s.kind == ForkFdKind::PtyPendingSlave),
            "H2-9: fork before slave open must export PtyPendingSlave"
        );
        assert!(raw_fds.len() >= 2);
        kernel.fs.release_exported_pty_pending_slaves();
        assert_eq!(
            call(&mut kernel, &mut mem, SYS_READ, mfd2 as u64, scratch + 0x80, 32, 0, 0, 0),
            errno::neg(EIO),
            "H2-9: parent must not hold pending_slave open after release_exported_pty_pending_slaves"
        );
        let _ = call(&mut kernel, &mut mem, SYS_CLOSE, mfd2 as u64, 0, 0, 0, 0, 0);

        // H2-11: Abstract Unix socket under RO long (>104 byte) sysroot + rw /tmp bind.
        let srv_fd = call(
            &mut kernel,
            &mut mem,
            SYS_SOCKET,
            u64::from(AF_UNIX),
            SOCK_STREAM as u64,
            0,
            0,
            0,
            0,
        ) as i32;
        let cli_fd = call(
            &mut kernel,
            &mut mem,
            SYS_SOCKET,
            u64::from(AF_UNIX),
            SOCK_STREAM as u64,
            0,
            0,
            0,
            0,
        ) as i32;
        assert!(srv_fd >= 3 && cli_fd >= 3);
        let abs_name = format!("hl-rust-m5r-abs-{}", std::process::id());
        kernel
            .fs
            .unix_socket_bind_abstract(srv_fd, abs_name.as_bytes())
            .expect("H2-11: abstract Unix bind must succeed under RO long sysroot");
        kernel.fs.unix_socket_listen(srv_fd).unwrap();
        kernel
            .fs
            .unix_socket_connect_abstract(cli_fd, abs_name.as_bytes())
            .expect("H2-11: abstract Unix connect must succeed");
        let acc_fd = kernel
            .fs
            .unix_socket_accept(srv_fd, false, false, || false)
            .unwrap();
        assert_eq!(kernel.fs.write(cli_fd, b"ABS_OK", 0).unwrap(), 6);
        let mut abuf = [0u8; 6];
        assert_eq!(kernel.fs.read(acc_fd, &mut abuf).unwrap(), 6);
        assert_eq!(&abuf, b"ABS_OK");
        let _ = kernel.fs.close(acc_fd);
        let _ = kernel.fs.close(cli_fd);
        let _ = kernel.fs.close(srv_fd);

        // H2-13: /dev/fuse opens cleanly when fuse_broker is attached.
        mem.write_bytes(scratch + 0x100, b"/dev/fuse\0").unwrap();
        let fuse_fd = call(&mut kernel, &mut mem, SYS_OPENAT, AT_FDCWD as u64, scratch + 0x100, O_RDWR as u64, 0, 0, 0);
        assert!(fuse_fd >= 3, "H2-13: /dev/fuse open must succeed, got {fuse_fd}");
        let _ = call(&mut kernel, &mut mem, SYS_CLOSE, fuse_fd as u64, 0, 0, 0, 0, 0);

        // H2-14: Cross-PID `/proc/<child_pid>/{setgroups,uid_map,gid_map}` + userns unshare & tmpfs mount.
        let fake_child_pid = 815i32;
        kernel
            .known_children
            .lock()
            .unwrap()
            .insert(fake_child_pid, Arc::new(AtomicBool::new(false)));
        kernel
            .proc_pid_maps
            .lock()
            .unwrap()
            .register_user_ns(fake_child_pid as u32);

        mem.write_bytes(scratch + 0x200, b"/proc/815/setgroups\0").unwrap();
        let sg_fd = call(&mut kernel, &mut mem, SYS_OPENAT, AT_FDCWD as u64, scratch + 0x200, O_RDWR as u64, 0, 0, 0);
        assert!(sg_fd >= 3, "H2-14: /proc/815/setgroups must open, got {sg_fd}");
        mem.write_bytes(scratch + 0x240, b"deny\n").unwrap();
        assert_eq!(call(&mut kernel, &mut mem, SYS_WRITE, sg_fd as u64, scratch + 0x240, 5, 0, 0, 0), 5);
        let _ = call(&mut kernel, &mut mem, SYS_CLOSE, sg_fd as u64, 0, 0, 0, 0, 0);

        mem.write_bytes(scratch + 0x260, b"/proc/815/uid_map\0").unwrap();
        let um_fd = call(&mut kernel, &mut mem, SYS_OPENAT, AT_FDCWD as u64, scratch + 0x260, O_RDWR as u64, 0, 0, 0);
        assert!(um_fd >= 3);
        mem.write_bytes(scratch + 0x280, b"0 1000 1\n").unwrap();
        assert_eq!(call(&mut kernel, &mut mem, SYS_WRITE, um_fd as u64, scratch + 0x280, 9, 0, 0, 0), 9);
        let _ = call(&mut kernel, &mut mem, SYS_CLOSE, um_fd as u64, 0, 0, 0, 0, 0);

        mem.write_bytes(scratch + 0x2A0, b"/proc/815/gid_map\0").unwrap();
        let gm_fd = call(&mut kernel, &mut mem, SYS_OPENAT, AT_FDCWD as u64, scratch + 0x2A0, O_RDWR as u64, 0, 0, 0);
        assert!(gm_fd >= 3);
        assert_eq!(call(&mut kernel, &mut mem, SYS_WRITE, gm_fd as u64, scratch + 0x280, 9, 0, 0, 0), 9);
        let _ = call(&mut kernel, &mut mem, SYS_CLOSE, gm_fd as u64, 0, 0, 0, 0, 0);

        // Before CLONE_NEWUSER, mount("tmpfs") returns EPERM (not ENOSYS even with fuse_broker!).
        std::fs::create_dir_all(rw_tmp.join("mnt_probe")).unwrap();
        mem.write_bytes(scratch + 0x300, b"tmpfs\0").unwrap();
        mem.write_bytes(scratch + 0x320, b"/tmp/mnt_probe\0").unwrap();
        assert_eq!(
            call(&mut kernel, &mut mem, SYS_MOUNT, scratch + 0x300, scratch + 0x320, scratch + 0x300, 0, 0, 0),
            errno::neg(EPERM)
        );
        // After unshare(CLONE_NEWUSER), non-user namespaces + mount("tmpfs") succeed!
        assert_eq!(call(&mut kernel, &mut mem, SYS_UNSHARE, CLONE_NEWUSER, 0, 0, 0, 0, 0), 0);
        assert_eq!(
            call(
                &mut kernel,
                &mut mem,
                SYS_UNSHARE,
                CLONE_NEWNS | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWPID | CLONE_NEWNET,
                0,
                0,
                0,
                0,
                0,
            ),
            0
        );
        assert_eq!(
            call(&mut kernel, &mut mem, SYS_MOUNT, scratch + 0x300, scratch + 0x320, scratch + 0x300, 0, 0, 0),
            0
        );

        // H2-15: Bound writable `/tmp/ff-prof` under RO sysroot across statx, fstatat,
        // access(R_OK|W_OK|X_OK), openat(O_DIRECTORY), getdents64, and file creation.
        mem.write_bytes(scratch + 0x400, b"/tmp/ff-prof\0").unwrap();
        assert_eq!(
            call(&mut kernel, &mut mem, SYS_STATX, AT_FDCWD as u64, scratch + 0x400, 0, 0x7ff, scratch + 0x440, 0),
            0
        );
        assert_eq!(
            call(&mut kernel, &mut mem, SYS_NEWFSTATAT, AT_FDCWD as u64, scratch + 0x400, scratch + 0x580, 0, 0, 0),
            0
        );
        assert_eq!(
            call(
                &mut kernel,
                &mut mem,
                SYS_FACCESSAT,
                AT_FDCWD as u64,
                scratch + 0x400,
                (R_OK | W_OK | X_OK) as u64,
                0,
                0,
                0,
            ),
            0
        );
        let dfd = call(&mut kernel, &mut mem, SYS_OPENAT, AT_FDCWD as u64, scratch + 0x400, O_DIRECTORY as u64, 0, 0, 0);
        assert!(dfd >= 3);
        let dents = call(&mut kernel, &mut mem, SYS_GETDENTS64, dfd as u64, scratch + 0x600, 1024, 0, 0, 0);
        assert!(dents > 0);
        let _ = call(&mut kernel, &mut mem, SYS_CLOSE, dfd as u64, 0, 0, 0, 0, 0);
        mem.write_bytes(scratch + 0x420, b"/tmp/ff-prof/.parentlock\0").unwrap();
        let lfd = call(
            &mut kernel,
            &mut mem,
            SYS_OPENAT,
            AT_FDCWD as u64,
            scratch + 0x420,
            (O_CREAT | O_RDWR) as u64,
            0o600,
            0,
            0,
        );
        assert!(lfd >= 3);
        let _ = call(&mut kernel, &mut mem, SYS_CLOSE, lfd as u64, 0, 0, 0, 0, 0);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn test_milestone5u_landlock_abi_v6_fioasync_and_shmctl05_rmid() {
        use hypercage_abi::errno::{E2BIG, EBADF, EIDRM, EINVAL, EPERM};
        use hypercage_abi::memory::{GuestMemory, MemoryError, PagePerms};
        use hypercage_abi::ratchet::NoopPrivilegeRatchet;
        use hypercage_abi::structs::LandlockRulesetAttr;
        use hypercage_abi::syscall::{
            AT_FDCWD, FIOASYNC, LANDLOCK_ACCESS_FS_EXECUTE, LANDLOCK_CREATE_RULESET_VERSION,
            LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET, LANDLOCK_SCOPE_SIGNAL, O_RDONLY,
            PR_SET_NO_NEW_PRIVS, SYS_CLOSE, SYS_IOCTL, SYS_LANDLOCK_ADD_RULE,
            SYS_LANDLOCK_CREATE_RULESET, SYS_LANDLOCK_RESTRICT_SELF, SYS_OPENAT, SYS_PRCTL,
            SYS_REMAP_FILE_PAGES, SYS_SHMAT, SYS_SHMCTL, SYS_SHMDT, SYS_SHMGET,
        };

        struct FlatMem {
            ram: Vec<u8>,
            fs_base: u64,
        }
        impl GuestMemory for FlatMem {
            fn ram_size(&self) -> u64 {
                self.ram.len() as u64
            }
            fn read_bytes(&self, addr: u64, buf: &mut [u8]) -> Result<(), MemoryError> {
                let s = addr as usize;
                let e = s
                    .checked_add(buf.len())
                    .ok_or(MemoryError::OutOfBounds { addr, len: buf.len() })?;
                if e > self.ram.len() {
                    return Err(MemoryError::OutOfBounds { addr, len: buf.len() });
                }
                buf.copy_from_slice(&self.ram[s..e]);
                Ok(())
            }
            fn write_bytes(&mut self, addr: u64, data: &[u8]) -> Result<(), MemoryError> {
                let s = addr as usize;
                let e = s
                    .checked_add(data.len())
                    .ok_or(MemoryError::OutOfBounds { addr, len: data.len() })?;
                if e > self.ram.len() {
                    return Err(MemoryError::OutOfBounds { addr, len: data.len() });
                }
                self.ram[s..e].copy_from_slice(data);
                Ok(())
            }
            fn map_pages(
                &mut self,
                _addr: u64,
                _len: u64,
                _perms: PagePerms,
            ) -> Result<(), MemoryError> {
                Ok(())
            }
            fn unmap_pages(&mut self, _addr: u64, _len: u64) -> Result<(), MemoryError> {
                Ok(())
            }
            fn set_fs_base(&mut self, base: u64) -> Result<(), MemoryError> {
                self.fs_base = base;
                Ok(())
            }
            fn fs_base(&self) -> u64 {
                self.fs_base
            }
        }

        // 1. Landlock ABI v6 `copy_struct_from_user` semantics (incl. xz 5.8.4 48B zero-padded).
        let mut attr48 = [0u8; 48];
        attr48[0..8].copy_from_slice(&LANDLOCK_ACCESS_FS_EXECUTE.to_le_bytes());
        attr48[16..24].copy_from_slice(&LANDLOCK_SCOPE_SIGNAL.to_le_bytes());
        let parsed = LandlockRulesetAttr::from_user_slice_abi_v6(&attr48).expect("48B zero-padded");
        assert_eq!(parsed.handled_access_fs, LANDLOCK_ACCESS_FS_EXECUTE);
        assert_eq!(parsed.scoped, LANDLOCK_SCOPE_SIGNAL);
        attr48[32] = 1;
        assert_eq!(
            LandlockRulesetAttr::from_user_slice_abi_v6(&attr48),
            Err(E2BIG)
        );

        // 2. Domain hierarchy scoping semantics (`landlock_domain_is_scoped`).
        assert!(!landlock_domain_is_scoped(
            &[],
            &[(10, LANDLOCK_SCOPE_SIGNAL)],
            LANDLOCK_SCOPE_SIGNAL
        ));
        assert!(landlock_domain_is_scoped(
            &[(20, LANDLOCK_SCOPE_SIGNAL)],
            &[],
            LANDLOCK_SCOPE_SIGNAL
        ));
        assert!(!landlock_domain_is_scoped(
            &[(20, LANDLOCK_SCOPE_SIGNAL)],
            &[(20, LANDLOCK_SCOPE_SIGNAL)],
            LANDLOCK_SCOPE_SIGNAL
        ));
        assert!(landlock_domain_is_scoped(
            &[(20, LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET)],
            &[(30, LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET)],
            LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET
        ));

        // 3. Live GuestKernel syscalls: ABI v6 version, landlock02 EBADF order,
        //    landlock06 FIOASYNC on /dev/zero, and shmctl05 IPC_RMID -> EIDRM.
        let mut mem = FlatMem {
            ram: vec![0u8; 8 * 1024 * 1024],
            fs_base: 0,
        };
        let base = std::env::temp_dir().join(format!("hc_m5u_unit_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&base);
        let mut kcfg = KernelConfig::new(base.clone());
        kcfg.allow_container_bpf_keyring = true;
        let loaded = LoadedImage {
            arch: hypercage_abi::hypervisor::Arch::X86_64,
            entry_rip: 0x0040_0000,
            initial_rsp: 0x0070_0000,
            brk_start: 0x0050_0000,
            mmap_top: 0x006F_0000,
            stack_bottom: 0x006F_0000,
            stack_top: 0x0070_0000,
            vvar_addr: 0,
            vdso_addr: 0,
            vdso_rt_sigreturn_addr: 0,
            interp_base: None,
            initial_mappings: Vec::new(),
        };
        let mut kernel = GuestKernel::new(
            kcfg,
            &loaded,
            StdioMode::Capture,
            NoopPrivilegeRatchet::default(),
        )
        .unwrap();
        let scratch = 0x0020_0000u64;

        let call = |k: &mut GuestKernel<NoopPrivilegeRatchet>,
                    m: &mut FlatMem,
                    nr: u64,
                    a0: u64,
                    a1: u64,
                    a2: u64,
                    a3: u64,
                    a4: u64,
                    a5: u64|
         -> i64 {
            let regs = GuestRegs {
                rax: nr,
                rdi: a0,
                rsi: a1,
                rdx: a2,
                r10: a3,
                r8: a4,
                r9: a5,
                ..Default::default()
            };
            match k.handle_syscall(m, &regs) {
                SyscallOutcome::Continue(v) => v,
                other => panic!("unexpected outcome for syscall {nr}: {other:?}"),
            }
        };

        // Version == 6
        assert_eq!(
            call(
                &mut kernel,
                &mut mem,
                SYS_LANDLOCK_CREATE_RULESET,
                0,
                0,
                u64::from(LANDLOCK_CREATE_RULESET_VERSION),
                0,
                0,
                0
            ),
            6
        );
        // landlock02: invalid ruleset_fd (-1) with rule_type=0 MUST return EBADF (not EINVAL)
        assert_eq!(
            call(
                &mut kernel,
                &mut mem,
                SYS_LANDLOCK_ADD_RULE,
                (-1i32) as u64,
                0,
                scratch,
                0,
                0,
                0
            ),
            -(EBADF as i64)
        );
        // landlock06: ioctl(/dev/zero, FIOASYNC, &flag) MUST return 0
        mem.write_bytes(scratch, b"/dev/zero\0").unwrap();
        let zfd = call(
            &mut kernel,
            &mut mem,
            SYS_OPENAT,
            AT_FDCWD as u64,
            scratch,
            O_RDONLY as u64,
            0,
            0,
            0,
        );
        assert!(zfd >= 3);
        mem.write_bytes(scratch + 64, &0u32.to_le_bytes()).unwrap();
        assert_eq!(
            call(
                &mut kernel,
                &mut mem,
                SYS_IOCTL,
                zfd as u64,
                FIOASYNC,
                scratch + 64,
                0,
                0,
                0
            ),
            0
        );
        assert_eq!(
            call(&mut kernel, &mut mem, SYS_CLOSE, zfd as u64, 0, 0, 0, 0, 0),
            0
        );

        // shmctl05: remap_file_pages after shmctl(IPC_RMID) MUST return -EIDRM
        let shmid = call(
            &mut kernel,
            &mut mem,
            SYS_SHMGET,
            0xF00F,
            4096,
            (crate::sysvipc::IPC_CREAT | 0o700) as u64,
            0,
            0,
            0,
        );
        assert!(shmid > 0);
        let shmaddr = call(&mut kernel, &mut mem, SYS_SHMAT, shmid as u64, 0, 0, 0, 0, 0);
        assert!(shmaddr > 0);
        assert_eq!(
            call(
                &mut kernel,
                &mut mem,
                SYS_REMAP_FILE_PAGES,
                shmaddr as u64,
                4096,
                0,
                0,
                0,
                0
            ),
            0
        );
        assert_eq!(
            call(
                &mut kernel,
                &mut mem,
                SYS_SHMCTL,
                shmid as u64,
                crate::sysvipc::IPC_RMID as u64,
                0,
                0,
                0,
                0
            ),
            0
        );
        assert_eq!(
            call(
                &mut kernel,
                &mut mem,
                SYS_REMAP_FILE_PAGES,
                shmaddr as u64,
                4096,
                0,
                0,
                0,
                0
            ),
            -(EIDRM as i64)
        );
        assert_eq!(
            call(&mut kernel, &mut mem, SYS_SHMDT, shmaddr as u64, 0, 0, 0, 0, 0),
            0
        );

        // Landlock ABI v6 scoped ruleset creation + enforcement
        let mut scoped_attr = [0u8; 24];
        scoped_attr[16..24].copy_from_slice(&LANDLOCK_SCOPE_SIGNAL.to_le_bytes());
        mem.write_bytes(scratch + 128, &scoped_attr).unwrap();
        let rs_fd = call(
            &mut kernel,
            &mut mem,
            SYS_LANDLOCK_CREATE_RULESET,
            scratch + 128,
            24,
            0,
            0,
            0,
            0,
        );
        assert!(rs_fd >= 3);
        assert_eq!(
            call(&mut kernel, &mut mem, SYS_PRCTL, PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0, 0),
            0
        );
        assert_eq!(
            call(&mut kernel, &mut mem, SYS_LANDLOCK_RESTRICT_SELF, rs_fd as u64, 0, 0, 0, 0, 0),
            0
        );
        // Unknown scope bit returns EINVAL
        scoped_attr[16..24].copy_from_slice(&(1u64 << 3).to_le_bytes());
        mem.write_bytes(scratch + 128, &scoped_attr).unwrap();
        assert_eq!(
            call(
                &mut kernel,
                &mut mem,
                SYS_LANDLOCK_CREATE_RULESET,
                scratch + 128,
                24,
                0,
                0,
                0,
                0
            ),
            -(EINVAL as i64)
        );
        // Check signal scoping against an unrestricted peer PID registered in the scope table
        kernel.fs.register_landlock_child_domains(2000);
        assert_eq!(kernel.fs.check_landlock_signal(2000), Ok(()));
        // A peer with no domains is outside our scoped domain -> EPERM
        let other_reg = std::sync::Arc::new(crate::vfs::InProcessLandlockScopeRegistry::new());
        other_reg.register_process_domains(3000, &[]);
        kernel.fs.set_landlock_scope_registry(other_reg, 1000);
        assert_eq!(kernel.fs.check_landlock_signal(3000), Err(EPERM));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn milestone6c_rlimit_nofile_monotonic_and_dynamic_fd_limit() {
        use hypercage_abi::errno::EMFILE;
        use hypercage_abi::memory::{MemoryError, PagePerms};
        use hypercage_abi::ratchet::NoopPrivilegeRatchet;
        use hypercage_abi::syscall::{SYS_CLOSE, SYS_PIPE2, SYS_PRLIMIT64};

        struct FlatMem {
            ram: Vec<u8>,
            fs_base: u64,
        }
        impl GuestMemory for FlatMem {
            fn ram_size(&self) -> u64 {
                self.ram.len() as u64
            }
            fn read_bytes(&self, addr: u64, buf: &mut [u8]) -> Result<(), MemoryError> {
                let s = addr as usize;
                let e = s + buf.len();
                if e > self.ram.len() {
                    return Err(MemoryError::OutOfBounds { addr, len: buf.len() });
                }
                buf.copy_from_slice(&self.ram[s..e]);
                Ok(())
            }
            fn write_bytes(&mut self, addr: u64, data: &[u8]) -> Result<(), MemoryError> {
                let s = addr as usize;
                let e = s + data.len();
                if e > self.ram.len() {
                    return Err(MemoryError::OutOfBounds { addr, len: data.len() });
                }
                self.ram[s..e].copy_from_slice(data);
                Ok(())
            }
            fn map_pages(&mut self, _a: u64, _l: u64, _p: PagePerms) -> Result<(), MemoryError> {
                Ok(())
            }
            fn unmap_pages(&mut self, _a: u64, _l: u64) -> Result<(), MemoryError> {
                Ok(())
            }
            fn set_fs_base(&mut self, base: u64) -> Result<(), MemoryError> {
                self.fs_base = base;
                Ok(())
            }
            fn fs_base(&self) -> u64 {
                self.fs_base
            }
        }

        let base = std::env::temp_dir().join(format!(
            "hc_m6c_nofile_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&base).unwrap();

        let mut mem = FlatMem {
            ram: vec![0u8; 8 * 1024 * 1024],
            fs_base: 0,
        };
        let loaded = LoadedImage {
            arch: Arch::X86_64,
            entry_rip: 0x0040_0000,
            initial_rsp: 0x0070_0000,
            brk_start: 0x0050_0000,
            mmap_top: 0x006f_0000,
            stack_bottom: 0x006f_0000,
            stack_top: 0x0070_0000,
            vvar_addr: 0,
            vdso_addr: 0,
            vdso_rt_sigreturn_addr: 0,
            interp_base: None,
            initial_mappings: Vec::new(),
        };
        let mut kernel = GuestKernel::new(
            KernelConfig::new(base.clone()),
            &loaded,
            StdioMode::Capture,
            NoopPrivilegeRatchet::default(),
        )
        .unwrap();
        let call = |k: &mut GuestKernel<NoopPrivilegeRatchet>,
                    m: &mut FlatMem,
                    nr: u64,
                    a0: u64,
                    a1: u64,
                    a2: u64,
                    a3: u64|
         -> i64 {
            let regs = GuestRegs {
                rax: nr,
                rdi: a0,
                rsi: a1,
                rdx: a2,
                r10: a3,
                ..Default::default()
            };
            match dispatch::dispatch_syscall(k, m, &regs) {
                crate::SyscallOutcome::Continue(v) => v,
                other => panic!("unexpected outcome: {other:?}"),
            }
        };

        let scratch = 0x20_0000u64;
        let (host_cur_before, host_max_before) = hypercage_container::host_nofile_limits();
        // GuestKernel::new called raise_nofile_limit(65_536).
        assert!(
            host_cur_before >= 4_096u64.min(host_max_before),
            "host_cur_before={host_cur_before}, host_max_before={host_max_before}"
        );

        // Raise guest RLIMIT_NOFILE to 8192 (above old 4096 cap) when host allows it.
        let target_guest = 8192u64.min(kernel.fs.max_host_fds() as u64);
        let raise_lim = LinuxRlimit {
            rlim_cur: target_guest,
            rlim_max: target_guest.max(kernel.rlimits.lock().unwrap()[RLIMIT_NOFILE as usize].rlim_max),
        };
        mem.write_bytes(scratch, &raise_lim.to_bytes()).unwrap();
        assert_eq!(
            call(
                &mut kernel,
                &mut mem,
                SYS_PRLIMIT64,
                0,
                RLIMIT_NOFILE as u64,
                scratch,
                scratch + 32,
            ),
            0
        );
        assert_eq!(kernel.fs.effective_nofile_limit(), target_guest as i32);
        let (host_cur_after_raise, _) = hypercage_container::host_nofile_limits();
        assert!(host_cur_after_raise >= host_cur_before);

        // Lowering guest RLIMIT_NOFILE to 24 MUST enforce EMFILE in guest while NEVER lowering host RLIMIT_NOFILE.
        let low_lim = LinuxRlimit {
            rlim_cur: 24,
            rlim_max: raise_lim.rlim_max,
        };
        mem.write_bytes(scratch, &low_lim.to_bytes()).unwrap();
        assert_eq!(
            call(
                &mut kernel,
                &mut mem,
                SYS_PRLIMIT64,
                0,
                RLIMIT_NOFILE as u64,
                scratch,
                0,
            ),
            0
        );
        assert_eq!(kernel.fs.effective_nofile_limit(), 24);
        let (host_cur_after_lower, _) = hypercage_container::host_nofile_limits();
        assert_eq!(
            host_cur_after_lower, host_cur_after_raise,
            "lowering guest RLIMIT_NOFILE must NEVER lower host RLIMIT_NOFILE"
        );

        let mut opened = Vec::new();
        let mut hit_emfile = false;
        for _ in 0..20 {
            let rc = call(&mut kernel, &mut mem, SYS_PIPE2, scratch + 64, 0, 0, 0);
            if rc == -(EMFILE as i64) {
                hit_emfile = true;
                break;
            }
            assert_eq!(rc, 0);
            let mut fds_raw = [0u8; 8];
            mem.read_bytes(scratch + 64, &mut fds_raw).unwrap();
            opened.push(i32::from_le_bytes(fds_raw[0..4].try_into().unwrap()));
            opened.push(i32::from_le_bytes(fds_raw[4..8].try_into().unwrap()));
        }
        assert!(hit_emfile, "guest RLIMIT_NOFILE=24 must enforce EMFILE");
        for fd in opened {
            assert_eq!(call(&mut kernel, &mut mem, SYS_CLOSE, fd as u64, 0, 0, 0), 0);
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn milestone6c_shared_file_backing_zero_dup_and_inmemory_fallback() {
        use hypercage_abi::memory::{MemoryError, PagePerms};
        use hypercage_abi::ratchet::NoopPrivilegeRatchet;
        use hypercage_abi::syscall::{
            MAP_ANONYMOUS, MAP_SHARED, MREMAP_MAYMOVE, PROT_READ, PROT_WRITE, SYS_CLOSE, SYS_MMAP,
            SYS_MPROTECT, SYS_MREMAP, SYS_MUNMAP, SYS_OPENAT,
        };

        struct MockMem {
            ram: Vec<u8>,
            fs_base: u64,
            direct_mmap: bool,
        }
        impl GuestMemory for MockMem {
            fn ram_size(&self) -> u64 {
                self.ram.len() as u64
            }
            fn read_bytes(&self, addr: u64, buf: &mut [u8]) -> Result<(), MemoryError> {
                let s = addr as usize;
                let e = s + buf.len();
                if e > self.ram.len() {
                    return Err(MemoryError::OutOfBounds { addr, len: buf.len() });
                }
                buf.copy_from_slice(&self.ram[s..e]);
                Ok(())
            }
            fn write_bytes(&mut self, addr: u64, data: &[u8]) -> Result<(), MemoryError> {
                let s = addr as usize;
                let e = s + data.len();
                if e > self.ram.len() {
                    return Err(MemoryError::OutOfBounds { addr, len: data.len() });
                }
                self.ram[s..e].copy_from_slice(data);
                Ok(())
            }
            fn map_pages(&mut self, _a: u64, _l: u64, _p: PagePerms) -> Result<(), MemoryError> {
                Ok(())
            }
            fn unmap_pages(&mut self, _a: u64, _l: u64) -> Result<(), MemoryError> {
                Ok(())
            }
            fn set_fs_base(&mut self, base: u64) -> Result<(), MemoryError> {
                self.fs_base = base;
                Ok(())
            }
            fn fs_base(&self) -> u64 {
                self.fs_base
            }
            fn map_shared_file(
                &mut self,
                _addr: u64,
                _len: u64,
                _raw_fd: i32,
                _file_offset: u64,
                _writable: bool,
            ) -> Result<bool, MemoryError> {
                Ok(self.direct_mmap)
            }
        }

        let base = std::env::temp_dir().join(format!(
            "hc_m6c_shared_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&base).unwrap();
        let file_data = vec![0x5Au8; 6 * 4096];
        std::fs::write(base.join("shared.bin"), &file_data).unwrap();

        let call = |k: &mut GuestKernel<NoopPrivilegeRatchet>,
                    m: &mut MockMem,
                    nr: u64,
                    a0: u64,
                    a1: u64,
                    a2: u64,
                    a3: u64,
                    a4: u64,
                    a5: u64|
         -> i64 {
            let regs = GuestRegs {
                rax: nr,
                rdi: a0,
                rsi: a1,
                rdx: a2,
                r10: a3,
                r8: a4,
                r9: a5,
                ..Default::default()
            };
            match dispatch::dispatch_syscall(k, m, &regs) {
                crate::SyscallOutcome::Continue(v) => v,
                other => panic!("unexpected outcome: {other:?}"),
            }
        };

        // 1. Direct-mmap backend (`map_shared_file` -> Ok(true)): zero `last_synced` allocation
        //    across anon MAP_SHARED, file MAP_SHARED, partial mprotect, partial munmap, and mremap.
        {
            let mut mem = MockMem {
                ram: vec![0u8; 8 * 1024 * 1024],
                fs_base: 0,
                direct_mmap: true,
            };
            let loaded = LoadedImage {
                arch: Arch::X86_64,
                entry_rip: 0x0040_0000,
                initial_rsp: 0x0070_0000,
                brk_start: 0x0050_0000,
                mmap_top: 0x006f_0000,
                stack_bottom: 0x006f_0000,
                stack_top: 0x0070_0000,
                vvar_addr: 0,
                vdso_addr: 0,
                vdso_rt_sigreturn_addr: 0,
                interp_base: None,
                initial_mappings: Vec::new(),
            };
            let mut kernel = GuestKernel::new(
                KernelConfig::new(base.clone()),
                &loaded,
                StdioMode::Capture,
                NoopPrivilegeRatchet::default(),
            )
            .unwrap();
            let scratch = 0x20_0000u64;

            // Anonymous MAP_SHARED (4 pages)
            let anon = call(
                &mut kernel,
                &mut mem,
                SYS_MMAP,
                0,
                4 * 4096,
                (PROT_READ | PROT_WRITE) as u64,
                (MAP_SHARED | MAP_ANONYMOUS) as u64,
                u64::MAX,
                0,
            );
            assert!(anon > 0, "anon MAP_SHARED failed: {anon}");
            assert_eq!(kernel.vma.shared_backing_info(anon as u64), Some((true, 0, 0)));

            // Partial mprotect (splits VMA into 3 pieces via SharedFileBacking::subslice)
            assert_eq!(
                call(
                    &mut kernel,
                    &mut mem,
                    SYS_MPROTECT,
                    (anon as u64) + 4096,
                    4096,
                    PROT_READ as u64,
                    0,
                    0,
                    0,
                ),
                0
            );
            assert_eq!(kernel.vma.shared_backing_info(anon as u64), Some((true, 0, 0)));
            assert_eq!(
                kernel.vma.shared_backing_info((anon as u64) + 4096),
                Some((true, 0, 0))
            );
            assert_eq!(
                kernel.vma.shared_backing_info((anon as u64) + 2 * 4096),
                Some((true, 0, 0))
            );

            // Partial munmap (middle page)
            assert_eq!(
                call(
                    &mut kernel,
                    &mut mem,
                    SYS_MUNMAP,
                    (anon as u64) + 4096,
                    4096,
                    0,
                    0,
                    0,
                    0,
                ),
                0
            );
            assert_eq!(kernel.vma.shared_backing_info(anon as u64), Some((true, 0, 0)));
            assert_eq!(
                kernel.vma.shared_backing_info((anon as u64) + 2 * 4096),
                Some((true, 0, 0))
            );

            // File-backed MAP_SHARED (6 pages) -> direct-mmap fast-path with zero last_synced
            mem.write_bytes(scratch, b"/shared.bin\0").unwrap();
            let fd = call(
                &mut kernel,
                &mut mem,
                SYS_OPENAT,
                hypercage_abi::syscall::AT_FDCWD as u64,
                scratch,
                hypercage_abi::syscall::O_RDWR as u64,
                0,
                0,
                0,
            );
            assert!(fd >= 3, "open /shared.bin failed: {fd}");
            let fm = call(
                &mut kernel,
                &mut mem,
                SYS_MMAP,
                0,
                6 * 4096,
                (PROT_READ | PROT_WRITE) as u64,
                MAP_SHARED as u64,
                fd as u64,
                0,
            );
            assert!(fm > 0, "file MAP_SHARED direct failed: {fm}");
            assert_eq!(kernel.vma.shared_backing_info(fm as u64), Some((true, 0, 0)));

            // mremap shrink + relocate on direct-mapped VMA must keep capacity == 0
            let shrunk = call(
                &mut kernel,
                &mut mem,
                SYS_MREMAP,
                fm as u64,
                6 * 4096,
                3 * 4096,
                MREMAP_MAYMOVE as u64,
                0,
                0,
            );
            assert!(shrunk > 0, "mremap shrink failed: {shrunk}");
            assert_eq!(
                kernel.vma.shared_backing_info(shrunk as u64),
                Some((true, 0, 0))
            );
            let grown = call(
                &mut kernel,
                &mut mem,
                SYS_MREMAP,
                shrunk as u64,
                3 * 4096,
                5 * 4096,
                MREMAP_MAYMOVE as u64,
                0,
                0,
            );
            assert!(grown > 0, "mremap grow failed: {grown}");
            assert_eq!(
                kernel.vma.shared_backing_info(grown as u64),
                Some((true, 0, 0))
            );
            assert_eq!(
                call(&mut kernel, &mut mem, SYS_CLOSE, fd as u64, 0, 0, 0, 0, 0),
                0
            );
        }

        // 2. InMemoryVm fallback (`map_shared_file` -> Ok(false)): file-backed MAP_SHARED MUST
        //    NOT fail with -ENODEV; it falls back cleanly to buffered read_file_at + last_synced.
        {
            let mut mem = MockMem {
                ram: vec![0u8; 8 * 1024 * 1024],
                fs_base: 0,
                direct_mmap: false,
            };
            let loaded = LoadedImage {
                arch: Arch::X86_64,
                entry_rip: 0x0040_0000,
                initial_rsp: 0x0070_0000,
                brk_start: 0x0050_0000,
                mmap_top: 0x006f_0000,
                stack_bottom: 0x006f_0000,
                stack_top: 0x0070_0000,
                vvar_addr: 0,
                vdso_addr: 0,
                vdso_rt_sigreturn_addr: 0,
                interp_base: None,
                initial_mappings: Vec::new(),
            };
            let mut kernel = GuestKernel::new(
                KernelConfig::new(base.clone()),
                &loaded,
                StdioMode::Capture,
                NoopPrivilegeRatchet::default(),
            )
            .unwrap();
            let scratch = 0x20_0000u64;
            mem.write_bytes(scratch, b"/shared.bin\0").unwrap();
            let fd = call(
                &mut kernel,
                &mut mem,
                SYS_OPENAT,
                hypercage_abi::syscall::AT_FDCWD as u64,
                scratch,
                hypercage_abi::syscall::O_RDWR as u64,
                0,
                0,
                0,
            );
            assert!(fd >= 3);
            let fm = call(
                &mut kernel,
                &mut mem,
                SYS_MMAP,
                0,
                2 * 4096,
                (PROT_READ | PROT_WRITE) as u64,
                MAP_SHARED as u64,
                fd as u64,
                0,
            );
            assert!(fm > 0, "InMemoryVm file MAP_SHARED fallback failed: {fm}");
            let (is_direct, ls_len, _ls_cap) =
                kernel.vma.shared_backing_info(fm as u64).unwrap();
            assert!(!is_direct);
            assert_eq!(ls_len, 2 * 4096);
            let mut got = [0u8; 16];
            mem.read_bytes(fm as u64, &mut got).unwrap();
            assert_eq!(got, [0x5Au8; 16]);
            assert_eq!(
                call(&mut kernel, &mut mem, SYS_CLOSE, fd as u64, 0, 0, 0, 0, 0),
                0
            );
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn milestone6c_dev_shm_isolation_and_raii_cleanup_on_ro_rootfs() {
        use hypercage_abi::syscall::AT_FDCWD;
        use std::os::unix::fs::MetadataExt as _;

        let base = std::env::temp_dir().join(format!(
            "hc_m6c_shm_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let ro_root = base.join("ro_root");
        std::fs::create_dir_all(ro_root.join("dev/shm")).unwrap();

        let shm_a;
        let shm_b;
        {
            let fs_a = JailedFs::new(&ro_root, false, &[], StdioMode::Capture).unwrap();
            let fs_b = JailedFs::new(&ro_root, false, &[], StdioMode::Capture).unwrap();
            let (_, hp_a, w_a) = fs_a.resolve(AT_FDCWD, "/dev/shm").unwrap();
            let (_, hp_b, w_b) = fs_b.resolve(AT_FDCWD, "/dev/shm").unwrap();
            assert!(w_a && w_b, "/dev/shm must be writable in both ro-root sandboxes");
            assert_ne!(
                hp_a, hp_b,
                "two sandboxes against the same ro rootfs must get distinct /dev/shm dirs"
            );
            for hp in [&hp_a, &hp_b] {
                let meta = std::fs::symlink_metadata(hp).expect("symlink_metadata on shm dir");
                assert!(!meta.file_type().is_symlink());
                assert!(meta.file_type().is_dir());
                assert_eq!(meta.mode() & 0o777, 0o700);
            }
            // Write a marker in sandbox A and verify sandbox B cannot see it.
            std::fs::write(hp_a.join("secret_a"), b"A_ONLY").unwrap();
            assert!(!hp_b.join("secret_a").exists());
            shm_a = hp_a;
            shm_b = hp_b;
        }
        assert!(
            !shm_a.exists() && !shm_b.exists(),
            "auto-backed /dev/shm dirs must be cleaned up on creator drop"
        );

        let _ = std::fs::remove_dir_all(&base);
    }
}
