#![forbid(unsafe_code)]

//! High-level HyperCage sandbox runner wiring `hypercage-kvm`, `hypercage-kernel`,
//! and `hypercage-host-security` into a single `#![forbid(unsafe_code)]` orchestrator.

pub mod backend;
pub mod daemon;
pub mod hl_cli;
pub mod hvf_fork;

use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use hypercage_abi::elf::ParsedElf;
use hypercage_abi::errno::{self, ECHILD, EFAULT, EINVAL, ENOENT, ENOEXEC, ENOSYS, EPERM, ESRCH};
use hypercage_abi::memory::GuestMemory;
use hypercage_abi::ratchet::{OuterSeccompTightening, PrivilegeRatchet, RatchetSnapshot};
use hypercage_abi::structs::LinuxSigInfo;
use hypercage_abi::syscall::{
    AT_FDCWD, CLD_EXITED, CLD_KILLED, P_ALL, P_PGID, P_PID, P_PIDFD, SIGCHLD, SIGKILL, SI_USER,
    WCONTINUED, WEXITED, WNOHANG, WNOWAIT, WUNTRACED,
};
pub use backend::{
    build_seatbelt_policy_for_sandbox, notify_parent_then_teardown_parallel, run_elf_on_vcpu,
    run_guest_hvf, run_macho_host_passthrough, run_vcpu_loop, run_vcpu_loop_with_config,
    validate_guest_ram_stage2_admission, BackendVcpu, VmBackend, VmBackendKind,
};
pub use daemon::{
    default_daemon_socket_path, DaemonClient, DaemonConfig, DaemonRunRequest, DaemonRunResponse,
    HyperCageDaemon, VmReaper, WarmVmPool,
};
pub use hl_cli::{
    hl_usage, is_hl_argv0, parse_bind_spec, parse_hl_args, should_auto_activate_hl_mode,
    HlBindSpec, HlFsMode, HlInvocation, HlRunOptions,
};
pub use hvf_fork::{run_hvf_fork_child, HvfChildrenState, HvfForkSnapshot};
pub use hypercage_android;
pub use hypercage_container;
pub use hypercage_fuse;
pub use hypercage_fuse::FuseBroker;
pub use hypercage_hvf;
use hypercage_host_security::HostPrivilegeRatchet;
pub use hypercage_kernel::{
    CapabilityPolicy, HostExecPolicy, KernelHostGateway, MachOKind, PortalClass, VirtNetContext,
};
use hypercage_kernel::{
    load_elf64_with_interp, AuditStats, CloneThreadRequest, EventBus, FutexTable, GuestKernel,
    JailedFs, KernelConfig, KillRequest, LoadError, MountSpec, PendingSignal, PidFdOpenRequest,
    SignalDelivery, SignalState, StdioMode, SyscallOutcome, VirtualDeviceFactory, Wait4Request,
    WaitIdRequest,
};
pub use hypercage_net;
pub use hypercage_uring;
use hypercage_kvm::process::{
    exit_child_process_now, fork_child_process, reap_host_pids_nonblocking,
    ChildSignalReceiver, ChildStatusReader, ChildStatusWriter, ForkOutcome,
    LinuxHostFileLockBackend, ParentSignalSender,
};
use hypercage_kvm::{KvmConfig, KvmError, KvmVcpu, KvmVm, VmExit};

/// Configuration for executing an ELF64 binary inside HyperCage.
#[derive(Clone)]
pub struct SandboxConfig {
    pub root_dir: PathBuf,
    /// True when running in transparent-by-default host-root mode (`--root` omitted).
    pub transparent_root: bool,
    /// Initial virtual working directory inside the sandbox.
    pub initial_cwd: PathBuf,
    pub root_writable: bool,
    pub ro_binds: Vec<MountSpec>,
    /// Writable host directory bind mounts (`--bind host:guest` / `HL_VFS_MOUNTS`).
    pub rw_binds: Vec<MountSpec>,
    /// Pre-mounted in-memory `tmpfs` directories inside the guest (e.g. `"/tmp"`).
    pub tmpfs_mounts: Vec<PathBuf>,
    pub no_net: bool,
    /// Enforce capability-gated host portal forwarding (true in jailed/`--sandbox` mode).
    pub enforce_portals: bool,
    /// Opt-in non-security-boundary Vulkan forwarding (`--allow-vulkan-unsafe`, default `false`).
    /// WARNING: GPU/Vulkan passthrough is NOT a security boundary.
    pub allow_vulkan_unsafe: bool,
    /// Opt-in PipeWire (`pipewire-0`) and PulseAudio (`pulse/native`) forwarding (`--allow-audio`, default `false`).
    pub allow_audio: bool,
    /// Opt-in Wayland (`$WAYLAND_DISPLAY`) socket forwarding (`--allow-wayland`, default `false`).
    pub allow_wayland: bool,
    /// Opt-in D-Bus (`$DBUS_SESSION_BUS_ADDRESS` / `/run/dbus/system_bus_socket`) forwarding (`--allow-dbus`, default `false`).
    pub allow_dbus: bool,
    /// Optional explicit `CapabilityPolicy` override (for deterministic portal paths in tests).
    pub capability_policy_override: Option<CapabilityPolicy>,
    /// Proactively drop `PR_SET_NO_NEW_PRIVS` + all capabilities on guest and outer host VMM before entry (`--drop-caps`).
    pub drop_caps: bool,
    /// Opt-in general-purpose `io_uring` engine (`--allow-io-uring`, default `false`;
    /// automatically enabled when `fuse_broker` is configured).
    pub allow_io_uring: bool,
    /// Opt-in Hardware W^X Page-Flipping for JIT runtimes such as V8 (`--allow-jit`, default `false`).
    /// Preserves strict hardware W^X (zero PTEs are ever writable+executable simultaneously) by
    /// lazily flipping individual 4 KiB pages between `USER_RW` and `USER_RX` on `#PF`.
    pub allow_jit_wx: bool,
    pub seccomp_vmm: bool,
    pub apply_initial_host_landlock: bool,
    pub ram_size: u64,
    pub ro_shared_region: Option<Vec<u8>>,
    pub stdio: StdioMode,
    /// Skip synchronous `KvmVm` drop on one-shot CLI process exit (OS reclaims on exit).
    pub leak_vm_for_fast_exit: bool,
    /// Optional explicit executable path reported by `/proc/self/exe`.
    pub exe_path: Option<String>,
    /// Pluggable character device factories (e.g. `/dev/fuse`).
    pub custom_devices: Vec<(PathBuf, Arc<dyn VirtualDeviceFactory>)>,
    /// Shared FUSE 7.45-7.48 mount broker across processes in this HyperCage instance.
    pub fuse_broker: Option<Arc<FuseBroker>>,
    /// Virtual network namespace + userspace socket router + monotonic firewall policy.
    pub virt_net: Option<VirtNetContext>,
    /// Optional wall-clock execution timeout for the guest sandbox run.
    pub timeout: Option<Duration>,
    /// Policy governing host Mach-O binary execution on `execve` (Seatbelt passthrough).
    pub host_exec_policy: HostExecPolicy,
    /// Optional explicit virtual guest UID (`--uid` / `HL_VIRTUAL_UID`).
    pub guest_uid: Option<u32>,
    /// Optional explicit virtual guest GID (`--gid` / `HL_VIRTUAL_GID`).
    pub guest_gid: Option<u32>,
    /// Optional container manager IPC socket (`--container-socket` / `HL_CONTAINER_SOCKET`).
    pub container_socket: Option<PathBuf>,
    /// Opt-in container `SYS_BPF` and Linux keyring (`add_key`/`request_key`/`keyctl`)
    /// support (default `false` so strict sandboxes return `-ENOSYS`).
    pub allow_container_bpf_keyring: bool,
    /// Opt-in Android/DRM devices (`/dev/binder`, `/dev/ashmem`, `/dev/dri/card0`,
    /// `/dev/dri/renderD128`; default `false` so strict sandboxes keep them absent).
    pub allow_android_devices: bool,
    /// Opt-in virtual `/dev/dri/card0` & `/dev/dri/renderD128` KMS/PRIME nodes
    /// (`WC_HL_DRM` / `WC_HL_PRIME` / `WC_HL_MEMFD` sealed token protocol).
    pub allow_drm_virtual: bool,
    /// Optional host `WC_HL_PRIME` Unix socket path for registering sealed PRIME tokens.
    pub wc_hl_prime_socket: Option<PathBuf>,
}

impl fmt::Debug for SandboxConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SandboxConfig")
            .field("root_dir", &self.root_dir)
            .field("transparent_root", &self.transparent_root)
            .field("initial_cwd", &self.initial_cwd)
            .field("root_writable", &self.root_writable)
            .field("ro_binds", &self.ro_binds)
            .field("no_net", &self.no_net)
            .field("enforce_portals", &self.enforce_portals)
            .field("allow_vulkan_unsafe", &self.allow_vulkan_unsafe)
            .field("allow_audio", &self.allow_audio)
            .field("allow_wayland", &self.allow_wayland)
            .field("allow_dbus", &self.allow_dbus)
            .field("drop_caps", &self.drop_caps)
            .field("allow_io_uring", &self.allow_io_uring)
            .field("seccomp_vmm", &self.seccomp_vmm)
            .field("apply_initial_host_landlock", &self.apply_initial_host_landlock)
            .field("ram_size", &self.ram_size)
            .field("stdio", &self.stdio)
            .field("leak_vm_for_fast_exit", &self.leak_vm_for_fast_exit)
            .field("exe_path", &self.exe_path)
            .field("custom_devices_count", &self.custom_devices.len())
            .field("has_fuse_broker", &self.fuse_broker.is_some())
            .field("virt_net", &self.virt_net)
            .finish()
    }
}

impl SandboxConfig {
    /// Jailed mode rooted at `root_dir` (`--root <dir>`).
    pub fn new(root_dir: PathBuf) -> Self {
        Self {
            root_dir,
            transparent_root: false,
            initial_cwd: PathBuf::from("/"),
            root_writable: true,
            ro_binds: Vec::new(),
            rw_binds: Vec::new(),
            tmpfs_mounts: Vec::new(),
            no_net: true,
            enforce_portals: true,
            allow_vulkan_unsafe: false,
            allow_audio: false,
            allow_wayland: false,
            allow_dbus: false,
            capability_policy_override: None,
            drop_caps: false,
            allow_io_uring: false,
            allow_jit_wx: false,
            seccomp_vmm: false,
            apply_initial_host_landlock: false,
            ram_size: 64 * 1024 * 1024,
            ro_shared_region: None,
            stdio: StdioMode::InheritHost,
            leak_vm_for_fast_exit: false,
            exe_path: None,
            custom_devices: Vec::new(),
            fuse_broker: None,
            virt_net: None,
            timeout: None,
            host_exec_policy: HostExecPolicy::Denied,
            guest_uid: None,
            guest_gid: None,
            container_socket: None,
            allow_container_bpf_keyring: false,
            allow_android_devices: false,
            allow_drm_virtual: false,
            wc_hl_prime_socket: None,
        }
    }

    /// Strict sandbox mode (`--sandbox <dir>`): jails `/` to `root_dir`, enforces
    /// default-deny host portal policy, drops capabilities (`NoNewPrivs` + `capset`),
    /// and applies initial outer host Landlock confinement.
    pub fn sandbox(root_dir: PathBuf) -> Self {
        let mut cfg = Self::new(root_dir);
        cfg.enforce_portals = true;
        cfg.drop_caps = true;
        cfg.apply_initial_host_landlock = true;
        cfg.host_exec_policy = HostExecPolicy::Denied;
        cfg
    }

    /// Transparent-by-default mode matching HyperLinux (`--root` omitted):
    /// defaults to host `/` routed through safe-Rust syscall interpretation,
    /// activating full privilege/namespace enforcement + co-permission dropping
    /// as soon as the guest drops capabilities or installs Landlock/seccomp/chroot.
    pub fn transparent() -> Self {
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
        Self {
            root_dir: PathBuf::from("/"),
            transparent_root: true,
            initial_cwd: cwd,
            root_writable: true,
            ro_binds: Vec::new(),
            rw_binds: Vec::new(),
            tmpfs_mounts: Vec::new(),
            no_net: true,
            enforce_portals: false,
            allow_vulkan_unsafe: false,
            allow_audio: false,
            allow_wayland: false,
            allow_dbus: false,
            capability_policy_override: None,
            drop_caps: false,
            allow_io_uring: false,
            allow_jit_wx: false,
            seccomp_vmm: false,
            apply_initial_host_landlock: false,
            ram_size: 64 * 1024 * 1024,
            ro_shared_region: None,
            stdio: StdioMode::InheritHost,
            leak_vm_for_fast_exit: false,
            exe_path: None,
            custom_devices: Vec::new(),
            fuse_broker: None,
            virt_net: None,
            timeout: None,
            host_exec_policy: HostExecPolicy::Sandboxed,
            guest_uid: None,
            guest_gid: None,
            container_socket: None,
            allow_container_bpf_keyring: false,
            allow_android_devices: false,
            allow_drm_virtual: false,
            wc_hl_prime_socket: None,
        }
    }
}

/// Execution telemetry and outputs returned after a sandbox run finishes.
#[derive(Debug, Clone)]
pub struct RunReport {
    pub exit_code: i32,
    pub setup_duration: Duration,
    pub exec_duration: Duration,
    pub stats: AuditStats,
    pub ratchet: RatchetSnapshot,
    pub captured_stdout: Vec<u8>,
    pub captured_stderr: Vec<u8>,
    pub vvar_addr: u64,
    pub vdso_addr: u64,
    pub transparent_root: bool,
    pub allow_vulkan_unsafe: bool,
}

#[derive(Debug)]
pub enum SandboxError {
    Io(std::io::Error),
    Kvm(KvmError),
    Backend(String),
    Load(LoadError),
    HostSecurity(i32),
    GuestFault {
        vector: u8,
        name: &'static str,
        rip: u64,
        cr2: u64,
        error_code: u64,
    },
    UnexpectedHalt,
    TimedOut,
}

impl fmt::Display for SandboxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::Kvm(e) => write!(f, "KVM error: {e}"),
            Self::Backend(msg) => write!(f, "hypervisor backend error: {msg}"),
            Self::Load(e) => write!(f, "ELF load error: {e}"),
            Self::HostSecurity(e) => write!(f, "host security enforcement failed (errno {e})"),
            Self::GuestFault {
                vector,
                name,
                rip,
                cr2,
                error_code,
            } => write!(
                f,
                "guest CPU fault vector={vector} ({name}) rip={rip:#x} cr2={cr2:#x} err={error_code:#x}"
            ),
            Self::UnexpectedHalt => write!(f, "guest vCPU halted without calling exit"),
            Self::TimedOut => write!(f, "guest execution timed out"),
        }
    }
}

impl std::error::Error for SandboxError {}

impl From<std::io::Error> for SandboxError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<KvmError> for SandboxError {
    fn from(e: KvmError) -> Self {
        Self::Kvm(e)
    }
}

impl From<LoadError> for SandboxError {
    fn from(e: LoadError) -> Self {
        Self::Load(e)
    }
}

fn build_kernel_config(config: &SandboxConfig, argv: &[String]) -> KernelConfig {
    let mut kcfg = if config.transparent_root {
        KernelConfig::transparent()
    } else {
        KernelConfig::new(config.root_dir.clone())
    };
    kcfg.root_dir = config.root_dir.clone();
    kcfg.transparent_root = config.transparent_root;
    kcfg.initial_cwd = config.initial_cwd.clone();
    kcfg.root_writable = config.root_writable;
    kcfg.ro_binds = config.ro_binds.clone();
    kcfg.tmpfs_mounts = config.tmpfs_mounts.clone();
    kcfg.no_net = config.no_net;
    kcfg.allow_vulkan_unsafe = config.allow_vulkan_unsafe;
    let mut cap_policy = config.capability_policy_override.clone().unwrap_or_else(|| {
        if config.enforce_portals {
            CapabilityPolicy::sandbox_default()
        } else {
            CapabilityPolicy::transparent_default()
        }
    });
    cap_policy.enforce_portals = config.enforce_portals;
    if config.allow_vulkan_unsafe {
        cap_policy.allow_vulkan_unsafe = true;
    }
    if config.allow_audio {
        cap_policy.allow_audio = true;
    }
    if config.allow_wayland {
        cap_policy.allow_wayland = true;
    }
    if config.allow_dbus {
        cap_policy.allow_dbus = true;
    }
    kcfg.capability_policy = cap_policy;
    kcfg.allow_io_uring = config.allow_io_uring;
    kcfg.allow_jit_wx = config.allow_jit_wx;
    kcfg.exe_path = config
        .exe_path
        .clone()
        .or_else(|| argv.first().cloned())
        .unwrap_or_else(|| "/bin/guest".to_string());
    kcfg.argv = argv.to_vec();
    kcfg.custom_devices = config.custom_devices.clone();
    kcfg.fuse_broker = config.fuse_broker.clone();
    kcfg.virt_net = config.virt_net.clone();
    kcfg.host_lock_backend = Some(Arc::new(LinuxHostFileLockBackend::new()));
    kcfg.ram_size = config.ram_size;
    kcfg.host_exec_policy = config.host_exec_policy;
    kcfg.allow_container_bpf_keyring = config.allow_container_bpf_keyring;
    kcfg.allow_android_devices = config.allow_android_devices;
    kcfg.allow_drm_virtual = config.allow_drm_virtual;
    kcfg.wc_hl_prime_socket = config.wc_hl_prime_socket.clone();
    if let Some(ref sock_path) = config.container_socket {
        kcfg.container_proc_bridge = Some(Arc::new(WcHlManagerProcBridge {
            sock_path: sock_path.clone(),
        }));
    }
    if let Some(uid) = config.guest_uid {
        kcfg.uid = uid;
        if uid == 0 && !config.drop_caps {
            let valid_mask = (1u64 << (hypercage_abi::syscall::CAP_LAST_CAP + 1)) - 1;
            kcfg.initial_cap_effective = valid_mask;
            kcfg.initial_cap_permitted = valid_mask;
        }
    }
    if let Some(gid) = config.guest_gid {
        kcfg.gid = gid;
    }
    kcfg
}

/// Cross-process `wc-hl-manager` (`HL_CONTAINER_SOCKET`) `/proc/<vpid>` and PID bridge.
struct WcHlManagerProcBridge {
    sock_path: PathBuf,
}

impl WcHlManagerProcBridge {
    fn connect(&self) -> Result<hypercage_container::ManagerClient, i32> {
        hypercage_container::ManagerClient::connect(&self.sock_path, None)
            .map_err(|e| -(e.raw_os_error().unwrap_or(hypercage_abi::errno::EIO)))
    }
}

impl hypercage_kernel::ContainerProcBridge for WcHlManagerProcBridge {
    fn proc_read(&self, caller_vpid: i32, rel_path: &str) -> Result<Vec<u8>, i32> {
        let mut client = self.connect()?;
        client.proc_read(caller_vpid, rel_path)
    }

    fn proc_readlink(&self, caller_vpid: i32, rel_path: &str) -> Result<String, i32> {
        let mut client = self.connect()?;
        client.proc_readlink(caller_vpid, rel_path)
    }

    fn proc_readdir(&self, rel_path: &str) -> Result<Vec<(String, u64, bool)>, i32> {
        let mut client = self.connect()?;
        let entries = client.proc_readdir(rel_path)?;
        Ok(entries
            .into_iter()
            .map(|e| {
                (
                    e.name,
                    e.ino,
                    e.kind == hypercage_container::VfsEntryKind::Dir,
                )
            })
            .collect())
    }

    fn resolve_host_pid(&self, vpid: i32) -> Result<i32, i32> {
        let mut client = self.connect()?;
        client.resolve_host_pid(vpid)
    }
}

/// Synchronize initial guest capability sets with the live outer host process so
/// guest `capget()`/`capset()`/`PR_CAPBSET_DROP` mirror real host capabilities 1:1.
fn sync_initial_host_caps(kcfg: &mut KernelConfig) {
    if let Ok(st) = hypercage_host_security::read_proc_status() {
        let valid_mask = (1u64 << (hypercage_abi::syscall::CAP_LAST_CAP + 1)) - 1;
        if kcfg.initial_cap_effective == 0 && kcfg.initial_cap_permitted == 0 {
            kcfg.initial_cap_effective = st.cap_eff & valid_mask;
            kcfg.initial_cap_permitted = st.cap_prm & valid_mask;
        }
        kcfg.initial_cap_inheritable = st.cap_inh & valid_mask;
        kcfg.initial_cap_bounding = st.cap_bnd & valid_mask;
    }
}

/// Resolve `#!` shebang scripts on initial launch (up to 4 nested interpreters,
/// matching Linux `BINPRM_MAX_RECURSION`) so NixOS wrapper scripts (`g++`, `gcc`,
/// `pytest`, shell scripts) execute directly via `hypercage run`.
fn resolve_initial_shebang(
    elf_bytes: &[u8],
    argv: &[String],
    config: &SandboxConfig,
) -> Result<(Option<Vec<u8>>, Vec<String>, Option<String>), LoadError> {
    if parse_shebang(elf_bytes).is_none() {
        return Ok((None, argv.to_vec(), config.exe_path.clone()));
    }
    let mut cur_bytes = elf_bytes.to_vec();
    let mut cur_argv = argv.to_vec();
    let mut cur_exe = config
        .exe_path
        .clone()
        .or_else(|| argv.first().cloned())
        .unwrap_or_else(|| "/bin/guest".to_string());
    for depth in 0..=4 {
        let Some((interp_path, opt_arg)) = parse_shebang(&cur_bytes) else {
            return Ok((Some(cur_bytes), cur_argv, Some(cur_exe)));
        };
        if depth == 4 {
            return Err(LoadError::InterpreterReadFailed {
                path: interp_path,
                detail: "too many nested shebang interpreters".to_string(),
            });
        }
        let next_bytes = read_interp_for_config(config, &interp_path)?;
        let mut next_argv = Vec::with_capacity(cur_argv.len() + 2);
        next_argv.push(interp_path.clone());
        if let Some(arg) = opt_arg {
            next_argv.push(arg);
        }
        next_argv.push(cur_exe);
        if cur_argv.len() > 1 {
            next_argv.extend_from_slice(&cur_argv[1..]);
        }
        cur_argv = next_argv;
        cur_exe = interp_path;
        cur_bytes = next_bytes;
    }
    Ok((Some(cur_bytes), cur_argv, Some(cur_exe)))
}

pub(crate) fn read_cached_host_interp(
    host_path: &std::path::Path,
    interp_path: &str,
) -> Result<Vec<u8>, LoadError> {
    if host_path.starts_with("/nix/store/") {
        static INTERP_CACHE: std::sync::OnceLock<Mutex<BTreeMap<PathBuf, Vec<u8>>>> =
            std::sync::OnceLock::new();
        let cache = INTERP_CACHE.get_or_init(|| Mutex::new(BTreeMap::new()));
        if let Some(cached) = cache.lock().unwrap().get(host_path) {
            return Ok(cached.clone());
        }
        let bytes = std::fs::read(host_path).map_err(|e| LoadError::InterpreterReadFailed {
            path: interp_path.to_string(),
            detail: e.to_string(),
        })?;
        cache
            .lock()
            .unwrap()
            .insert(host_path.to_path_buf(), bytes.clone());
        return Ok(bytes);
    }
    std::fs::read(host_path).map_err(|e| LoadError::InterpreterReadFailed {
        path: interp_path.to_string(),
        detail: e.to_string(),
    })
}

fn read_interp_for_config(config: &SandboxConfig, interp_path: &str) -> Result<Vec<u8>, LoadError> {
    let host_path = if config.transparent_root && interp_path.starts_with('/') {
        PathBuf::from(interp_path)
    } else {
        let fs = JailedFs::new_with_cwd(
            &config.root_dir,
            config.root_writable,
            &config.ro_binds,
            config.initial_cwd.clone(),
            StdioMode::InheritHost,
        )
        .map_err(|e| LoadError::InterpreterReadFailed {
            path: interp_path.to_string(),
            detail: e.to_string(),
        })?;
        for b in &config.rw_binds {
            let _ = fs.mount_rw_bind(&b.host_path, &b.guest_path);
        }
        let (_, hp, _) =
            fs.resolve(AT_FDCWD, interp_path)
                .map_err(|e| LoadError::InterpreterReadFailed {
                    path: interp_path.to_string(),
                    detail: format!("resolve failed (errno {e})"),
                })?;
        hp
    };
    read_cached_host_interp(&host_path, interp_path)
}

#[derive(Debug, Clone, Copy)]
enum WaitFilter {
    Any,
    Pid(i32),
    Pgid(u32),
}

impl WaitFilter {
    fn matches(self, gpid: i32, pgid: u32) -> bool {
        match self {
            Self::Any => true,
            Self::Pid(want) => gpid == want,
            Self::Pgid(want) => pgid == want,
        }
    }
}

struct ChildrenInner {
    running: Vec<(ChildStatusReader, u32)>, // (reader, pgid)
    inproc_running: Vec<(i32, u32)>,        // (guest_pid, pgid) for CLONE_VM|CLONE_FS children
    exited: Vec<(i32, i32, i32, u32)>,      // (guest_pid, host_pid, wstatus, pgid)
    pending_reap_pids: Vec<i32>,
    watcher_started: bool,
    shutdown: bool,
}

struct SharedChildrenState {
    inner: Mutex<ChildrenInner>,
    cvar: Condvar,
    watcher_handle: Mutex<Option<JoinHandle<()>>>,
    signals: Arc<SignalState>,
    futex: Arc<FutexTable>,
    event_bus: Arc<EventBus>,
    known_children: Arc<Mutex<BTreeMap<i32, Arc<AtomicBool>>>>,
    known_child_host_pids: Arc<Mutex<BTreeMap<i32, i32>>>,
    uid: u32,
}

impl SharedChildrenState {
    fn new(
        signals: Arc<SignalState>,
        futex: Arc<FutexTable>,
        event_bus: Arc<EventBus>,
        known_children: Arc<Mutex<BTreeMap<i32, Arc<AtomicBool>>>>,
        known_child_host_pids: Arc<Mutex<BTreeMap<i32, i32>>>,
        uid: u32,
    ) -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(ChildrenInner {
                running: Vec::new(),
                inproc_running: Vec::new(),
                exited: Vec::new(),
                pending_reap_pids: Vec::new(),
                watcher_started: false,
                shutdown: false,
            }),
            cvar: Condvar::new(),
            watcher_handle: Mutex::new(None),
            signals,
            futex,
            event_bus,
            known_children,
            known_child_host_pids,
            uid,
        })
    }

    fn mark_child_exited(&self, gpid: i32) {
        if let Some(flag) = self.known_children.lock().unwrap().get(&gpid) {
            flag.store(true, Ordering::Release);
            self.event_bus.notify();
        }
    }

    fn push_inproc_child(&self, gpid: i32, pgid: u32) {
        self.known_children
            .lock()
            .unwrap()
            .insert(gpid, Arc::new(AtomicBool::new(false)));
        let mut g = self.inner.lock().unwrap();
        g.inproc_running.push((gpid, pgid));
    }

    fn finish_inproc_child(&self, gpid: i32, wstatus: i32) {
        let pgid = {
            let mut g = self.inner.lock().unwrap();
            let pg = if let Some(pos) = g.inproc_running.iter().position(|&(p, _)| p == gpid) {
                g.inproc_running.remove(pos).1
            } else {
                0
            };
            g.exited.push((gpid, 0, wstatus, pg));
            pg
        };
        let _ = pgid;
        self.mark_child_exited(gpid);
        let sig = wstatus & 0x7F;
        let si_code = if sig == 0 { CLD_EXITED } else { CLD_KILLED };
        self.signals.queue_to_process(PendingSignal {
            signum: SIGCHLD,
            si_code,
            si_pid: gpid,
            si_uid: self.uid,
            si_value: None,
            si_sigsys: None,
        });
        self.futex.notify_signals();
        self.event_bus.notify();
        self.cvar.notify_all();
    }

    fn push_child(self: &Arc<Self>, reader: ChildStatusReader, pgid: u32) {
        self.known_children
            .lock()
            .unwrap()
            .insert(reader.guest_pid, Arc::new(AtomicBool::new(false)));
        self.known_child_host_pids
            .lock()
            .unwrap()
            .insert(reader.guest_pid, reader.host_pid);
        let should_spawn = {
            let mut g = self.inner.lock().unwrap();
            g.running.push((reader, pgid));
            if !g.watcher_started {
                g.watcher_started = true;
                true
            } else {
                false
            }
        };
        if should_spawn {
            let state = Arc::clone(self);
            if let Ok(handle) = std::thread::Builder::new()
                .name("hypercage-sigchld".to_string())
                .spawn(move || state.watcher_loop())
            {
                *self.watcher_handle.lock().unwrap() = Some(handle);
            }
        }
        self.cvar.notify_all();
    }

    fn watcher_loop(&self) {
        loop {
            let mut newly_exited: Vec<(i32, i32, i32, u32)> = Vec::new();
            let mut parent_signals: Vec<(u32, i32, i32, Option<u64>)> = Vec::new();
            {
                let mut g = self.inner.lock().unwrap();
                while g.running.is_empty() && !g.shutdown {
                    g = self.cvar.wait(g).unwrap();
                }
                if g.shutdown {
                    return;
                }
                let mut i = 0usize;
                while i < g.running.len() {
                    while let Some(pkt) = g.running[i].0.try_read_parent_signal() {
                        parent_signals.push(pkt);
                    }
                    match g.running[i].0.try_read_status() {
                        Ok(Some((gpid, wstatus))) => {
                            while let Some(pkt) = g.running[i].0.try_read_parent_signal() {
                                parent_signals.push(pkt);
                            }
                            let actual_gpid = if gpid == 0 {
                                g.running[i].0.guest_pid
                            } else {
                                gpid
                            };
                            let (removed, pgid) = g.running.remove(i);
                            newly_exited.push((actual_gpid, removed.host_pid, wstatus, pgid));
                        }
                        Ok(None) => {
                            i += 1;
                        }
                        Err(_) => {
                            let (removed, pgid) = g.running.remove(i);
                            newly_exited.push((removed.guest_pid, removed.host_pid, 9, pgid));
                        }
                    }
                }
            }
            let had_activity = !parent_signals.is_empty() || !newly_exited.is_empty();
            // Queue all child->parent signals BEFORE publishing child exit status into
            // `g.exited`, so a parent returning from `waitpid(child)` is guaranteed to
            // observe any signal the child sent prior to `_exit()`.
            for (signum, si_code, si_pid, si_value) in parent_signals {
                self.signals.queue_to_process(PendingSignal {
                    signum,
                    si_code,
                    si_pid,
                    si_uid: self.uid,
                    si_value,
                    si_sigsys: None,
                });
                self.futex.notify_signals();
                self.event_bus.notify();
            }
            if !newly_exited.is_empty() {
                {
                    let mut g = self.inner.lock().unwrap();
                    for &(gpid, host_pid, wstatus, pgid) in &newly_exited {
                        g.exited.push((gpid, host_pid, wstatus, pgid));
                    }
                }
                for (gpid, _host_pid, wstatus, _pgid) in newly_exited {
                    self.mark_child_exited(gpid);
                    let sig = wstatus & 0x7F;
                    let si_code = if sig == 0 { CLD_EXITED } else { CLD_KILLED };
                    self.signals.queue_to_process(PendingSignal {
                        signum: SIGCHLD,
                        si_code,
                        si_pid: gpid,
                        si_uid: self.uid,
                        si_value: None,
                        si_sigsys: None,
                    });
                }
                self.futex.notify_signals();
                self.event_bus.notify();
                self.cvar.notify_all();
            } else if !had_activity {
                let g = self.inner.lock().unwrap();
                if g.shutdown {
                    return;
                }
                let _ = self
                    .cvar
                    .wait_timeout(g, Duration::from_millis(1))
                    .unwrap();
            }
        }
    }

    fn shutdown(&self) {
        {
            let mut g = self.inner.lock().unwrap();
            g.shutdown = true;
        }
        self.cvar.notify_all();
        if let Some(h) = self.watcher_handle.lock().unwrap().take() {
            let _ = h.join();
        }
    }

    fn send_signal_to_child(&self, target_pid: i32, signum: u32) -> i64 {
        let g = self.inner.lock().unwrap();
        if let Some((child, _)) = g.running.iter().find(|(c, _)| c.guest_pid == target_pid) {
            if signum == 0 {
                return 0;
            }
            return match child.send_signal(signum) {
                Ok(()) => 0,
                Err(e) => errno::neg(e),
            };
        }
        // An unreaped zombie child still exists in Linux (kill(zombie, 0/sig) returns 0).
        if g.exited.iter().any(|&(gp, _, _, _)| gp == target_pid) {
            return 0;
        }
        errno::neg(ESRCH)
    }

    fn send_signal_to_pgid(&self, target_pgid: u32, signum: u32) -> i64 {
        let g = self.inner.lock().unwrap();
        let mut matched = false;
        for (child, pgid) in &g.running {
            if *pgid == target_pgid {
                matched = true;
                if signum != 0 {
                    let _ = child.send_signal(signum);
                }
            }
        }
        if matched || g.exited.iter().any(|&(_, _, _, pg)| pg == target_pgid) {
            0
        } else {
            errno::neg(ESRCH)
        }
    }

    fn pidfd_exited_flag(&self, target_pid: i32, self_pid: i32) -> Result<Arc<AtomicBool>, i32> {
        if target_pid <= 0 {
            return Err(EINVAL);
        }
        if target_pid == self_pid {
            return Ok(Arc::new(AtomicBool::new(false)));
        }
        if let Some(flag) = self.known_children.lock().unwrap().get(&target_pid) {
            return Ok(Arc::clone(flag));
        }
        Err(ESRCH)
    }

    fn reap_pending(&self) {
        let mut g = self.inner.lock().unwrap();
        reap_host_pids_nonblocking(&mut g.pending_reap_pids);
    }

    /// Reap (or peek when `nowait` is true, e.g. `waitid(..., WNOWAIT)`) a child matching `filter`.
    fn wait_for_child(
        &self,
        filter: WaitFilter,
        nonblocking: bool,
        nowait: bool,
        should_abort: impl Fn() -> bool,
    ) -> Result<Option<(i32, i32)>, i32> {
        loop {
            let mut g = self.inner.lock().unwrap();
            reap_host_pids_nonblocking(&mut g.pending_reap_pids);

            // 1. Check already-exited children matching `filter` first.
            if let Some(pos) = g
                .exited
                .iter()
                .position(|&(gp, _, _, pg)| filter.matches(gp, pg))
            {
                if nowait {
                    let (gpid, _, wstatus, _) = g.exited[pos];
                    self.mark_child_exited(gpid);
                    return Ok(Some((gpid, wstatus)));
                }
                let (gpid, host_pid, wstatus, _) = g.exited.remove(pos);
                self.mark_child_exited(gpid);
                self.known_children.lock().unwrap().remove(&gpid);
                self.known_child_host_pids.lock().unwrap().remove(&gpid);
                if host_pid > 0 {
                    g.pending_reap_pids.push(host_pid);
                    reap_host_pids_nonblocking(&mut g.pending_reap_pids);
                }
                return Ok(Some((gpid, wstatus)));
            }

            let has_matching_running = g
                .running
                .iter()
                .any(|(c, pg)| filter.matches(c.guest_pid, *pg))
                || g.inproc_running
                    .iter()
                    .any(|&(gp, pg)| filter.matches(gp, pg));
            if !has_matching_running {
                return Err(ECHILD);
            }

            // 2. Poll matching running children directly in case one exited before the watcher ticked.
            let mut idx = 0usize;
            while idx < g.running.len() {
                if !filter.matches(g.running[idx].0.guest_pid, g.running[idx].1) {
                    idx += 1;
                    continue;
                }
                match g.running[idx].0.try_read_status() {
                    Ok(Some((gpid, wstatus))) => {
                        let actual_gpid = if gpid == 0 {
                            g.running[idx].0.guest_pid
                        } else {
                            gpid
                        };
                        let (removed, pgid) = g.running.remove(idx);
                        self.mark_child_exited(actual_gpid);
                        if nowait {
                            g.exited
                                .push((actual_gpid, removed.host_pid, wstatus, pgid));
                            return Ok(Some((actual_gpid, wstatus)));
                        }
                        self.known_children.lock().unwrap().remove(&actual_gpid);
                        self.known_child_host_pids
                            .lock()
                            .unwrap()
                            .remove(&actual_gpid);
                        g.pending_reap_pids.push(removed.host_pid);
                        reap_host_pids_nonblocking(&mut g.pending_reap_pids);
                        return Ok(Some((actual_gpid, wstatus)));
                    }
                    Ok(None) => {
                        idx += 1;
                    }
                    Err(_) => {
                        let (removed, pgid) = g.running.remove(idx);
                        let gpid = removed.guest_pid;
                        self.mark_child_exited(gpid);
                        if nowait {
                            g.exited.push((gpid, removed.host_pid, 9, pgid));
                            return Ok(Some((gpid, 9)));
                        }
                        self.known_children.lock().unwrap().remove(&gpid);
                        self.known_child_host_pids.lock().unwrap().remove(&gpid);
                        g.pending_reap_pids.push(removed.host_pid);
                        reap_host_pids_nonblocking(&mut g.pending_reap_pids);
                        return Ok(Some((gpid, 9)));
                    }
                }
            }
            if nonblocking {
                return Ok(None);
            }

            if should_abort() {
                return Err(hypercage_abi::errno::EINTR);
            }
            let _ = self
                .cvar
                .wait_timeout(g, Duration::from_millis(5))
                .unwrap();
        }
    }
}

fn handle_wait4_outcome<M: GuestMemory, R: PrivilegeRatchet>(
    mem: &mut M,
    kernel: &GuestKernel<R>,
    shared_children: &SharedChildrenState,
    req: Wait4Request,
) -> i64 {
    let valid_opts = WNOHANG | WUNTRACED | WCONTINUED | 0x2000_0000 | 0x4000_0000 | (0x8000_0000u32 as i32);
    if (req.options & !valid_opts) != 0 {
        return errno::neg(EINVAL);
    }
    if req.pid == i32::MIN {
        return errno::neg(ESRCH);
    }
    let nonblocking = (req.options & WNOHANG) != 0;
    let filter = if req.pid > 0 {
        WaitFilter::Pid(req.pid)
    } else if req.pid == 0 {
        WaitFilter::Pgid(kernel.config.pgid)
    } else if req.pid == -1 {
        WaitFilter::Any
    } else {
        WaitFilter::Pgid((-req.pid) as u32)
    };
    match shared_children.wait_for_child(filter, nonblocking, false, || kernel.futex.is_exiting()) {
        Ok(Some((gpid, wstatus))) => {
            if req.wstatus_ptr != 0 && mem.write_u32(req.wstatus_ptr, wstatus as u32).is_err() {
                return errno::neg(EFAULT);
            }
            if req.rusage_ptr != 0 {
                let _ = mem.zero_bytes(req.rusage_ptr, 144);
            }
            i64::from(gpid)
        }
        Ok(None) => 0,
        Err(e) => errno::neg(e),
    }
}

fn handle_waitid_outcome<M: GuestMemory, R: PrivilegeRatchet>(
    mem: &mut M,
    kernel: &GuestKernel<R>,
    shared_children: &SharedChildrenState,
    req: WaitIdRequest,
) -> i64 {
    if (req.options & (WEXITED | hypercage_abi::syscall::WSTOPPED | WCONTINUED)) == 0 {
        return errno::neg(EINVAL);
    }
    let nonblocking = (req.options & WNOHANG) != 0;
    let nowait = (req.options & WNOWAIT) != 0;
    let filter = match req.idtype {
        P_PID => WaitFilter::Pid(req.id),
        P_PIDFD => match kernel.fs.pidfd_pid(req.id) {
            Ok(p) => WaitFilter::Pid(p),
            Err(e) => return errno::neg(e),
        },
        P_PGID => {
            if req.id < 0 {
                return errno::neg(EINVAL);
            }
            let want_pgid = if req.id == 0 {
                kernel.config.pgid
            } else {
                req.id as u32
            };
            WaitFilter::Pgid(want_pgid)
        }
        P_ALL => WaitFilter::Any,
        _ => return errno::neg(EINVAL),
    };
    match shared_children.wait_for_child(filter, nonblocking, nowait, || kernel.futex.is_exiting()) {
        Ok(Some((gpid, wstatus))) => {
            if req.infop != 0 {
                let sig = wstatus & 0x7F;
                let (si_code, si_status) = if sig == 0 {
                    (CLD_EXITED, (wstatus >> 8) & 0xFF)
                } else {
                    let is_core_sig = matches!(sig, 3 | 4 | 5 | 6 | 7 | 8 | 11 | 24 | 25 | 31);
                    let rlim_core = kernel.rlimits.lock().unwrap()[hypercage_abi::syscall::RLIMIT_CORE as usize].rlim_cur;
                    let code = if is_core_sig && rlim_core > 0 {
                        3 // CLD_DUMPED
                    } else {
                        CLD_KILLED
                    };
                    (code, sig)
                };
                let si = LinuxSigInfo {
                    si_signo: SIGCHLD as i32,
                    si_errno: 0,
                    si_code,
                    si_pid: gpid,
                    si_uid: kernel.config.uid,
                    si_status,
                    si_addr: None,
                    si_value: None,
                    si_sigsys: None,
                };
                if mem.write_bytes(req.infop, &si.to_bytes()).is_err() {
                    return errno::neg(EFAULT);
                }
            }
            if req.rusage_ptr != 0 {
                let _ = mem.zero_bytes(req.rusage_ptr, 144);
            }
            0
        }
        Ok(None) => {
            if req.infop != 0 {
                let _ = mem.zero_bytes(req.infop, LinuxSigInfo::SIZE);
            }
            0
        }
        Err(e) => errno::neg(e),
    }
}

fn handle_kill_outcome<R: PrivilegeRatchet>(
    kernel: &GuestKernel<R>,
    shared_children: &SharedChildrenState,
    parent_sig_tx: Option<&Arc<ParentSignalSender>>,
    req: KillRequest,
) -> i64 {
    if req.pid == 1 && kernel.config.pid != 1 {
        return errno::neg(EPERM);
    }
    if req.pid > 0 {
        if req.pid == kernel.config.ppid as i32 {
            if let Some(tx) = parent_sig_tx {
                let sender_pid = if kernel.parent_ns_pid > 0 {
                    kernel.parent_ns_pid
                } else {
                    kernel.config.pid as i32
                };
                return match tx.send_signal(req.signum, req.si_code, sender_pid, req.si_value) {
                    Ok(()) => 0,
                    Err(e) => errno::neg(e),
                };
            }
        }
        shared_children.send_signal_to_child(req.pid, req.signum)
    } else if req.pid == 0 || req.pid < -1 {
        let target_pgid = if req.pid == 0 {
            kernel.config.pgid
        } else {
            (-req.pid) as u32
        };
        let mut delivered = false;
        if target_pgid == kernel.config.pgid {
            delivered = true;
            if let Some(tx) = parent_sig_tx {
                let sender_pid = if kernel.parent_ns_pid > 0 {
                    kernel.parent_ns_pid
                } else {
                    kernel.config.pid as i32
                };
                let _ = tx.send_signal(req.signum, req.si_code, sender_pid, req.si_value);
            }
        }
        if shared_children.send_signal_to_pgid(target_pgid, req.signum) == 0 {
            delivered = true;
        }
        if delivered {
            0
        } else {
            errno::neg(ESRCH)
        }
    } else {
        errno::neg(ESRCH)
    }
}

fn handle_pidfd_open_outcome<R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    shared_children: &SharedChildrenState,
    req: PidFdOpenRequest,
) -> i64 {
    let flag_res = if req.pid == 1 && req.pid != kernel.config.pid as i32 {
        Ok(Arc::new(AtomicBool::new(false)))
    } else {
        shared_children.pidfd_exited_flag(req.pid, kernel.config.pid as i32)
    };
    match flag_res {
        Ok(flag) => match kernel.fs.pidfd_open(req.pid, req.flags, flag) {
            Ok(fd) => i64::from(fd),
            Err(e) => errno::neg(e),
        },
        Err(e) => errno::neg(e),
    }
}

fn spawn_child_signal_receiver<R: PrivilegeRatchet>(
    sig_rx: ChildSignalReceiver,
    kernel: &GuestKernel<R>,
) -> Option<JoinHandle<()>> {
    let signals = Arc::clone(&kernel.signals);
    let futex = Arc::clone(&kernel.futex);
    let exit_code = Arc::clone(&kernel.exit_group_code);
    let exit_sig = Arc::clone(&kernel.exit_group_signal);
    let bus = kernel.fs.event_bus();
    let ppid = kernel.config.ppid as i32;
    let uid = kernel.config.uid;
    std::thread::Builder::new()
        .name("hypercage-sig-rx".to_string())
        .spawn(move || loop {
            if futex.is_exiting() {
                return;
            }
            match sig_rx.poll_signal(50) {
                Ok(Some(signum)) => {
                    if signum == SIGKILL {
                        let _ = exit_sig.compare_exchange(
                            0,
                            SIGKILL as i32,
                            Ordering::SeqCst,
                            Ordering::SeqCst,
                        );
                        let _ = exit_code.compare_exchange(
                            -1,
                            128 + SIGKILL as i32,
                            Ordering::SeqCst,
                            Ordering::SeqCst,
                        );
                        futex.wake_all_for_exit();
                        bus.notify();
                        return;
                    }
                    signals.queue_to_process(PendingSignal {
                        signum,
                        si_code: SI_USER,
                        si_pid: ppid,
                        si_uid: uid,
                        si_value: None,
                        si_sigsys: None,
                    });
                    futex.notify_signals();
                    bus.notify();
                }
                Ok(None) => {}
                Err(_) => return,
            }
        })
        .ok()
}

fn spawn_guest_thread<R: PrivilegeRatchet + Send + 'static>(
    parent_vcpu: &KvmVcpu,
    parent_kernel: &GuestKernel<R>,
    req: &CloneThreadRequest,
    worker_handles: &Arc<Mutex<Vec<JoinHandle<()>>>>,
    shared_children: &Arc<SharedChildrenState>,
    parent_sig_tx: Option<Arc<ParentSignalSender>>,
    vvar_addr: u64,
) -> Result<(), i32> {
    let mut child_vcpu = parent_vcpu.spawn_vcpu().map_err(|_| hypercage_abi::errno::ENOMEM)?;
    if req.parent_tid_ptr != 0 {
        let _ = child_vcpu.write_u32(req.parent_tid_ptr, req.child_tid);
    }
    if req.set_child_tid && req.child_tid_ptr != 0 {
        let _ = child_vcpu.write_u32(req.child_tid_ptr, req.child_tid);
    }
    if let Some(tls) = req.child_tls {
        let _ = child_vcpu.set_fs_base(tls);
    } else {
        let _ = child_vcpu.set_fs_base(parent_vcpu.fs_base());
    }
    let clear_ctid = if req.clear_child_tid {
        req.child_tid_ptr
    } else {
        0
    };
    let child_ratchet = parent_kernel.ratchet.clone_for_thread();
    let waitable_pid = req.waitable_child_pid;
    let child_kernel = if let Some(gpid) = waitable_pid {
        shared_children.push_inproc_child(gpid, parent_kernel.config.pgid);
        parent_kernel.clone_for_waitable_vm_child(gpid, clear_ctid, child_ratchet)
    } else {
        parent_kernel.clone_for_thread(req.child_tid, clear_ctid, child_ratchet)
    };
    child_vcpu
        .enter_ring3_with_regs(&req.child_regs)
        .map_err(|_| {
            if let Some(gpid) = waitable_pid {
                shared_children.finish_inproc_child(gpid, 1 << 8);
            }
            hypercage_abi::errno::EINVAL
        })?;

    let handles_bg = Arc::clone(worker_handles);
    let children_bg = Arc::clone(shared_children);
    let handle = std::thread::Builder::new()
        .name(format!("hypercage-vcpu-{}", req.child_tid))
        .spawn(move || {
            run_worker_vcpu_loop(
                child_vcpu,
                child_kernel,
                handles_bg,
                children_bg,
                parent_sig_tx,
                vvar_addr,
                waitable_pid,
            );
        })
        .map_err(|_| {
            if let Some(gpid) = waitable_pid {
                shared_children.finish_inproc_child(gpid, 1 << 8);
            }
            hypercage_abi::errno::EAGAIN
        })?;
    worker_handles.lock().unwrap().push(handle);
    Ok(())
}

fn run_worker_vcpu_loop<R: PrivilegeRatchet + Send + 'static>(
    mut vcpu: KvmVcpu,
    mut kernel: GuestKernel<R>,
    worker_handles: Arc<Mutex<Vec<JoinHandle<()>>>>,
    shared_children: Arc<SharedChildrenState>,
    parent_sig_tx: Option<Arc<ParentSignalSender>>,
    vvar_addr: u64,
    waitable_pid: Option<i32>,
) {
    let finish_if_waitable = |kernel: &mut GuestKernel<R>, vcpu: &mut KvmVcpu, wstatus: i32| {
        // Unregister thread BEFORE waking parent's wait4 so `/proc/self/task` immediately
        // reflects single-threaded `st_nlink == 3` with zero race!
        kernel.handle_thread_exit(vcpu);
        if let Some(gpid) = waitable_pid {
            shared_children.finish_inproc_child(gpid, wstatus);
        }
    };
    loop {
        if kernel.futex.is_exiting()
            || ((kernel.stats.total_syscalls & 63) == 0 && kernel.is_timed_out())
        {
            finish_if_waitable(&mut kernel, &mut vcpu, 9);
            return;
        }
        match vcpu.run_until_exit() {
            Ok(VmExit::Syscall(regs)) => {
                if kernel.futex.is_exiting() {
                    finish_if_waitable(&mut kernel, &mut vcpu, 9);
                    return;
                }
                match kernel.handle_syscall(&mut vcpu, &regs) {
                    SyscallOutcome::Continue(ret) => {
                        match kernel.try_deliver_pending_signal(&mut vcpu, &regs, ret) {
                            Ok(Some(SignalDelivery::InvokeHandler { handler_regs, .. })) => {
                                if vcpu.enter_ring3_with_regs(&handler_regs).is_err() {
                                    finish_if_waitable(&mut kernel, &mut vcpu, 11);
                                    return;
                                }
                            }
                            Ok(Some(SignalDelivery::Terminate(code))) => {
                                if waitable_pid.is_some() {
                                    let sig = (code - 128).clamp(1, 64);
                                    finish_if_waitable(&mut kernel, &mut vcpu, sig);
                                    return;
                                }
                                let sig = code - 128;
                                if sig > 0 && sig <= 64 {
                                    kernel.signal_process_exit_signal(sig);
                                } else {
                                    kernel.signal_process_exit(code);
                                }
                                kernel.handle_thread_exit(&mut vcpu);
                                return;
                            }
                            _ => {
                                if vcpu.complete_syscall(ret).is_err() {
                                    finish_if_waitable(&mut kernel, &mut vcpu, 11);
                                    return;
                                }
                            }
                        }
                    }
                    SyscallOutcome::SigReturn(restored) => {
                        match kernel.try_deliver_pending_signal(&mut vcpu, &restored, restored.rax as i64) {
                            Ok(Some(SignalDelivery::InvokeHandler { handler_regs, .. })) => {
                                if vcpu.enter_ring3_with_regs(&handler_regs).is_err() {
                                    finish_if_waitable(&mut kernel, &mut vcpu, 11);
                                    return;
                                }
                            }
                            Ok(Some(SignalDelivery::Terminate(code))) => {
                                if waitable_pid.is_some() {
                                    let sig = (code - 128).clamp(1, 64);
                                    finish_if_waitable(&mut kernel, &mut vcpu, sig);
                                    return;
                                }
                                let sig = code - 128;
                                if sig > 0 && sig <= 64 {
                                    kernel.signal_process_exit_signal(sig);
                                } else {
                                    kernel.signal_process_exit(code);
                                }
                                kernel.handle_thread_exit(&mut vcpu);
                                return;
                            }
                            _ => {
                                if vcpu.resume_from_sigreturn(&restored).is_err() {
                                    finish_if_waitable(&mut kernel, &mut vcpu, 11);
                                    return;
                                }
                            }
                        }
                    }
                    SyscallOutcome::ThreadExit(code) => {
                        finish_if_waitable(&mut kernel, &mut vcpu, (code & 0xFF) << 8);
                        return;
                    }
                    SyscallOutcome::Exit(code) => {
                        if waitable_pid.is_some() {
                            finish_if_waitable(&mut kernel, &mut vcpu, (code & 0xFF) << 8);
                            return;
                        }
                        kernel.signal_process_exit(code);
                        kernel.handle_thread_exit(&mut vcpu);
                        return;
                    }
                    SyscallOutcome::CloneThread(req) => {
                        match spawn_guest_thread(
                            &vcpu,
                            &kernel,
                            &req,
                            &worker_handles,
                            &shared_children,
                            parent_sig_tx.clone(),
                            vvar_addr,
                        ) {
                            Ok(()) => {
                                if vcpu.complete_syscall(i64::from(req.child_tid)).is_err() {
                                    kernel.handle_thread_exit(&mut vcpu);
                                    return;
                                }
                            }
                            Err(e) => {
                                if vcpu.complete_syscall(errno::neg(e)).is_err() {
                                    kernel.handle_thread_exit(&mut vcpu);
                                    return;
                                }
                            }
                        }
                    }
                    SyscallOutcome::Wait4(req) => {
                        let ret = handle_wait4_outcome(&mut vcpu, &kernel, &shared_children, req);
                        match kernel.try_deliver_pending_signal(&mut vcpu, &regs, ret) {
                            Ok(Some(SignalDelivery::InvokeHandler { handler_regs, .. })) => {
                                if vcpu.enter_ring3_with_regs(&handler_regs).is_err() {
                                    kernel.handle_thread_exit(&mut vcpu);
                                    return;
                                }
                            }
                            Ok(Some(SignalDelivery::Terminate(code))) => {
                                let sig = code - 128;
                                if sig > 0 && sig <= 64 {
                                    kernel.signal_process_exit_signal(sig);
                                } else {
                                    kernel.signal_process_exit(code);
                                }
                                kernel.handle_thread_exit(&mut vcpu);
                                return;
                            }
                            _ => {
                                if vcpu.complete_syscall(ret).is_err() {
                                    kernel.handle_thread_exit(&mut vcpu);
                                    return;
                                }
                            }
                        }
                    }
                    SyscallOutcome::WaitId(req) => {
                        let ret = handle_waitid_outcome(&mut vcpu, &kernel, &shared_children, req);
                        match kernel.try_deliver_pending_signal(&mut vcpu, &regs, ret) {
                            Ok(Some(SignalDelivery::InvokeHandler { handler_regs, .. })) => {
                                if vcpu.enter_ring3_with_regs(&handler_regs).is_err() {
                                    kernel.handle_thread_exit(&mut vcpu);
                                    return;
                                }
                            }
                            Ok(Some(SignalDelivery::Terminate(code))) => {
                                let sig = code - 128;
                                if sig > 0 && sig <= 64 {
                                    kernel.signal_process_exit_signal(sig);
                                } else {
                                    kernel.signal_process_exit(code);
                                }
                                kernel.handle_thread_exit(&mut vcpu);
                                return;
                            }
                            _ => {
                                if vcpu.complete_syscall(ret).is_err() {
                                    kernel.handle_thread_exit(&mut vcpu);
                                    return;
                                }
                            }
                        }
                    }
                    SyscallOutcome::Kill(req) => {
                        let ret = handle_kill_outcome(
                            &kernel,
                            &shared_children,
                            parent_sig_tx.as_ref(),
                            req,
                        );
                        match kernel.try_deliver_pending_signal(&mut vcpu, &regs, ret) {
                            Ok(Some(SignalDelivery::InvokeHandler { handler_regs, .. })) => {
                                if vcpu.enter_ring3_with_regs(&handler_regs).is_err() {
                                    kernel.handle_thread_exit(&mut vcpu);
                                    return;
                                }
                            }
                            Ok(Some(SignalDelivery::Terminate(code))) => {
                                let sig = code - 128;
                                if sig > 0 && sig <= 64 {
                                    kernel.signal_process_exit_signal(sig);
                                } else {
                                    kernel.signal_process_exit(code);
                                }
                                kernel.handle_thread_exit(&mut vcpu);
                                return;
                            }
                            _ => {
                                if vcpu.complete_syscall(ret).is_err() {
                                    kernel.handle_thread_exit(&mut vcpu);
                                    return;
                                }
                            }
                        }
                    }
                    SyscallOutcome::PidFdOpen(req) => {
                        let ret = handle_pidfd_open_outcome(&mut kernel, &shared_children, req);
                        if vcpu.complete_syscall(ret).is_err() {
                            kernel.handle_thread_exit(&mut vcpu);
                            return;
                        }
                    }
                    SyscallOutcome::CreateFifo(req) => {
                        let ret = match hypercage_host_security::create_fifo(
                            &req.host_path,
                            req.mode,
                        ) {
                            Ok(()) => 0,
                            Err(e) => hypercage_abi::errno::neg(e),
                        };
                        if vcpu.complete_syscall(ret).is_err() {
                            kernel.handle_thread_exit(&mut vcpu);
                            return;
                        }
                    }
                    SyscallOutcome::Fork(req) => {
                        let fork_res = kernel.fs.with_fork_quiesce(|| {
                            kernel.vma.with_locked(|| {
                                vcpu.with_pt_locked(|| {
                                    kernel.signals.with_actions_locked(|| {
                                        fork_child_process(req.child_guest_pid)
                                    })
                                })
                            })
                        });
                        match fork_res {
                            Ok(ForkOutcome::Parent(reader)) => {
                                if req.parent_tid_ptr != 0 {
                                    let _ = vcpu
                                        .write_u32(req.parent_tid_ptr, req.child_guest_pid as u32);
                                }
                                shared_children.push_child(reader, kernel.config.pgid);
                                if vcpu.complete_syscall(i64::from(req.child_guest_pid)).is_err() {
                                    kernel.handle_thread_exit(&mut vcpu);
                                    return;
                                }
                            }
                            Ok(ForkOutcome::Child(writer, sig_rx, child_parent_sig_tx)) => {
                                // In the forked child process only this calling thread survives:
                                // snapshot COW user memory, create a fresh KVM VM, and take over
                                // as the child's main process loop until exit/execve.
                                let snap = vcpu.snapshot_user_memory();
                                let ro_copy = vcpu.ro_shared_copy();
                                let mut child_vm = match vcpu.fork_child_vm(KvmConfig {
                                    ram_size: snap.ram_size,
                                    ro_shared_region: ro_copy,
                                }) {
                                    Ok(v) => v,
                                    Err(_) => {
                                        writer.notify_exit_and_close(req.child_guest_pid, 9);
                                        exit_child_process_now(1);
                                    }
                                };
                                if child_vm.restore_user_memory(&snap).is_err() {
                                    writer.notify_exit_and_close(req.child_guest_pid, 9);
                                    exit_child_process_now(1);
                                }
                                kernel.vma.rebind_shared_mappings(&mut child_vm);
                                // Forget parent's thread handles & children state without locking.
                                std::mem::forget(worker_handles);
                                std::mem::forget(shared_children);
                                // Forget parent vCPU handle so we don't contend on vanished parent state.
                                std::mem::forget(vcpu);
                                kernel.become_fork_child(&req);
                                if req.set_child_tid && req.child_tid_ptr != 0 {
                                    let _ = child_vm.write_u32(req.child_tid_ptr, kernel.config.pid);
                                }
                                let mono_anchor = Instant::now();
                                if let Ok(vvar) = child_vm.populate_vvar(
                                    vvar_addr,
                                    kernel.config.pid,
                                    kernel.config.pid,
                                ) {
                                    kernel.set_monotonic_base_at(
                                        Duration::new(
                                            vvar.mono_sec.max(0) as u64,
                                            vvar.mono_nsec.max(0) as u32,
                                        ),
                                        mono_anchor,
                                    );
                                }
                                if child_vm.enter_ring3_with_regs(&req.child_regs).is_err() {
                                    writer.notify_exit_and_close(kernel.parent_ns_pid, 9);
                                    exit_child_process_now(1);
                                }
                                let _ = execute_vm_loop_inner(
                                    &mut child_vm,
                                    &mut kernel,
                                    vvar_addr,
                                    Some(writer),
                                    Some(sig_rx),
                                    Some(Arc::new(child_parent_sig_tx)),
                                );
                                exit_child_process_now(0);
                            }
                            Err(e) => {
                                if vcpu.complete_syscall(errno::neg(e)).is_err() {
                                    kernel.handle_thread_exit(&mut vcpu);
                                    return;
                                }
                            }
                        }
                    }
                    SyscallOutcome::Execve(_) | SyscallOutcome::SigReturnAarch64(_) => {
                        if vcpu.complete_syscall(errno::neg(ENOSYS)).is_err() {
                            kernel.handle_thread_exit(&mut vcpu);
                            return;
                        }
                    }
                }
            }
            Ok(VmExit::GuestFault {
                vector,
                cr2,
                error_code,
                regs,
                ..
            }) => {
                if vector == 14 && kernel.vma.handle_wx_page_fault(&mut vcpu, cr2, error_code) {
                    if vcpu.resume_from_sigreturn(&regs).is_err() {
                        kernel.handle_thread_exit(&mut vcpu);
                        return;
                    }
                    continue;
                }
                if let Ok(Some(SignalDelivery::InvokeHandler { handler_regs, .. })) =
                    kernel.try_deliver_fault_signal(&mut vcpu, vector, cr2, error_code, &regs)
                {
                    if vcpu.enter_ring3_with_regs(&handler_regs).is_err() {
                        kernel.handle_thread_exit(&mut vcpu);
                        return;
                    }
                    continue;
                }
                let fault_sig = match vector {
                    0 => 8,  // SIGFPE
                    3 => 5,  // SIGTRAP
                    6 => 4,  // SIGILL
                    _ => 11, // SIGSEGV
                };
                kernel.signal_process_exit_signal(fault_sig);
                kernel.handle_thread_exit(&mut vcpu);
                return;
            }
            Ok(VmExit::Halted) | Err(_) => {
                kernel.handle_thread_exit(&mut vcpu);
                return;
            }
        }
    }
}

fn join_all_workers(worker_handles: &Arc<Mutex<Vec<JoinHandle<()>>>>) {
    loop {
        let batch: Vec<JoinHandle<()>> = {
            let mut g = worker_handles.lock().unwrap();
            std::mem::take(&mut *g)
        };
        if batch.is_empty() {
            break;
        }
        for h in batch {
            let _ = h.join();
        }
    }
}

/// Parse a Linux `#!` shebang header (`#!interpreter [optional-arg]`), returning
/// `(interpreter_path, optional_arg)`. Mirrors Linux `fs/binfmt_script.c`.
fn parse_shebang(bytes: &[u8]) -> Option<(String, Option<String>)> {
    if bytes.len() < 2 || &bytes[0..2] != b"#!" {
        return None;
    }
    let line_end = bytes
        .iter()
        .take(256)
        .position(|&b| b == b'\n' || b == 0)
        .unwrap_or_else(|| bytes.len().min(256));
    let mut line = &bytes[2..line_end];
    if line.last() == Some(&b'\r') {
        line = &line[..line.len() - 1];
    }
    let s = std::str::from_utf8(line).ok()?;
    let trimmed = s.trim_start_matches([' ', '\t']);
    if trimmed.is_empty() {
        return None;
    }
    let mut parts = trimmed.splitn(2, [' ', '\t']);
    let interp = parts.next()?.trim();
    if interp.is_empty() {
        return None;
    }
    let arg = parts
        .next()
        .map(|a| a.trim_matches([' ', '\t']))
        .filter(|a| !a.is_empty())
        .map(str::to_string);
    Some((interp.to_string(), arg))
}

fn execute_vm_loop<R: PrivilegeRatchet + Send + 'static>(
    vm: &mut KvmVm,
    kernel: &mut GuestKernel<R>,
    vvar_addr: u64,
) -> Result<i32, SandboxError> {
    execute_vm_loop_inner(vm, kernel, vvar_addr, None, None, None)
}

fn execute_vm_loop_inner<R: PrivilegeRatchet + Send + 'static>(
    vm: &mut KvmVm,
    kernel: &mut GuestKernel<R>,
    mut vvar_addr: u64,
    mut parent_status_writer: Option<ChildStatusWriter>,
    initial_signal_rx: Option<ChildSignalReceiver>,
    mut parent_sig_tx: Option<Arc<ParentSignalSender>>,
) -> Result<i32, SandboxError> {
    let mut shared_children = SharedChildrenState::new(
        Arc::clone(&kernel.signals),
        Arc::clone(&kernel.futex),
        kernel.fs.event_bus(),
        Arc::clone(&kernel.known_children),
        Arc::clone(&kernel.known_child_host_pids),
        kernel.config.uid,
    );
    let mut worker_handles: Arc<Mutex<Vec<JoinHandle<()>>>> = Arc::new(Mutex::new(Vec::new()));
    let mut sig_rx_handle: Option<JoinHandle<()>> = initial_signal_rx
        .and_then(|rx| spawn_child_signal_receiver(rx, kernel));

    let finish_exit = |code: i32,
                       term_sig: Option<i32>,
                       vm: &mut KvmVm,
                       kernel: &mut GuestKernel<R>,
                       parent_status_writer: &mut Option<ChildStatusWriter>,
                       sig_rx_handle: &mut Option<JoinHandle<()>>,
                       shared_children: &SharedChildrenState,
                       worker_handles: &Arc<Mutex<Vec<JoinHandle<()>>>>|
     -> i32 {
        if let Some(sig) = term_sig {
            kernel.signal_process_exit_signal(sig);
        } else {
            kernel.signal_process_exit(code);
        }
        kernel.handle_thread_exit(vm);
        join_all_workers(worker_handles);
        if parent_status_writer.is_none() {
            if let Some(h) = sig_rx_handle.take() {
                let _ = h.join();
            }
        } else {
            let _ = sig_rx_handle.take();
        }
        shared_children.shutdown();
        kernel.flush_shared_mappings(vm);
        kernel.fs.flush_stdio();
        kernel.fs.shutdown_all_io_urings();
        if let Some(writer) = parent_status_writer.take() {
            kernel.fs.close_range(0, u32::MAX);
            let final_sig = term_sig
                .filter(|&s| s > 0)
                .or_else(|| {
                    let s = kernel.exit_group_signal.load(Ordering::Acquire);
                    (s > 0).then_some(s)
                });
            let wstatus = if let Some(sig) = final_sig {
                let s = sig & 0x7F;
                let is_core_sig = matches!(s, 3 | 4 | 5 | 6 | 7 | 8 | 11 | 24 | 25 | 31);
                let rlim_core = kernel.rlimits.lock().unwrap()
                    [hypercage_abi::syscall::RLIMIT_CORE as usize]
                    .rlim_cur;
                if is_core_sig && rlim_core > 0 && kernel.dumpable != 0 {
                    s | 0x80
                } else {
                    s
                }
            } else {
                (code & 0xFF) << 8
            };
            writer.notify_exit_and_close(kernel.parent_ns_pid, wstatus);
            exit_child_process_now(0);
        }
        shared_children.reap_pending();
        code
    };

    loop {
        if (kernel.stats.total_syscalls & 63) == 0 && kernel.is_timed_out() {
            let _ = finish_exit(
                124,
                None,
                vm,
                kernel,
                &mut parent_status_writer,
                &mut sig_rx_handle,
                &shared_children,
                &worker_handles,
            );
            return Err(SandboxError::TimedOut);
        }
        if kernel.futex.is_exiting() {
            let sig = kernel.exit_group_signal.load(Ordering::Acquire);
            let group_code = kernel.exit_group_code.load(Ordering::Acquire).max(0);
            return Ok(finish_exit(
                group_code,
                (sig > 0).then_some(sig),
                vm,
                kernel,
                &mut parent_status_writer,
                &mut sig_rx_handle,
                &shared_children,
                &worker_handles,
            ));
        }
        match vm.run_until_exit()? {
            VmExit::Syscall(regs) => match kernel.handle_syscall(vm, &regs) {
                SyscallOutcome::Continue(ret) => {
                    if kernel.futex.is_exiting() {
                        let sig = kernel.exit_group_signal.load(Ordering::Acquire);
                        let group_code = kernel.exit_group_code.load(Ordering::Acquire).max(0);
                        return Ok(finish_exit(
                            group_code,
                            (sig > 0).then_some(sig),
                            vm,
                            kernel,
                            &mut parent_status_writer,
                            &mut sig_rx_handle,
                            &shared_children,
                            &worker_handles,
                        ));
                    }
                    match kernel.try_deliver_pending_signal(vm, &regs, ret) {
                        Ok(Some(SignalDelivery::InvokeHandler { handler_regs, .. })) => {
                            vm.enter_ring3_with_regs(&handler_regs)?;
                        }
                        Ok(Some(SignalDelivery::Terminate(code))) => {
                            let sig = code - 128;
                            return Ok(finish_exit(
                                code,
                                (sig > 0 && sig <= 64).then_some(sig),
                                vm,
                                kernel,
                                &mut parent_status_writer,
                                &mut sig_rx_handle,
                                &shared_children,
                                &worker_handles,
                            ));
                        }
                        _ => vm.complete_syscall(ret)?,
                    }
                }
                SyscallOutcome::SigReturn(restored) => {
                    match kernel.try_deliver_pending_signal(vm, &restored, restored.rax as i64) {
                        Ok(Some(SignalDelivery::InvokeHandler { handler_regs, .. })) => {
                            vm.enter_ring3_with_regs(&handler_regs)?;
                        }
                        Ok(Some(SignalDelivery::Terminate(code))) => {
                            let sig = code - 128;
                            return Ok(finish_exit(
                                code,
                                (sig > 0 && sig <= 64).then_some(sig),
                                vm,
                                kernel,
                                &mut parent_status_writer,
                                &mut sig_rx_handle,
                                &shared_children,
                                &worker_handles,
                            ));
                        }
                        _ => vm.resume_from_sigreturn(&restored)?,
                    }
                }
                SyscallOutcome::ThreadExit(code) => {
                    kernel.handle_thread_exit(vm);
                    join_all_workers(&worker_handles);
                    let sig = kernel.exit_group_signal.load(Ordering::Acquire);
                    let group_code = kernel.exit_group_code.load(Ordering::Acquire);
                    let final_code = if group_code >= 0 { group_code } else { code };
                    return Ok(finish_exit(
                        final_code,
                        (sig > 0).then_some(sig),
                        vm,
                        kernel,
                        &mut parent_status_writer,
                        &mut sig_rx_handle,
                        &shared_children,
                        &worker_handles,
                    ));
                }
                SyscallOutcome::Exit(code) => {
                    return Ok(finish_exit(
                        code,
                        None,
                        vm,
                        kernel,
                        &mut parent_status_writer,
                        &mut sig_rx_handle,
                        &shared_children,
                        &worker_handles,
                    ));
                }
                SyscallOutcome::CloneThread(req) => {
                    vm.mark_vvar_multithreaded(vvar_addr);
                    match spawn_guest_thread(
                        vm.vcpu0(),
                        kernel,
                        &req,
                        &worker_handles,
                        &shared_children,
                        parent_sig_tx.clone(),
                        vvar_addr,
                    ) {
                        Ok(()) => vm.complete_syscall(i64::from(req.child_tid))?,
                        Err(e) => vm.complete_syscall(errno::neg(e))?,
                    }
                }
                SyscallOutcome::Fork(req) => {
                    let fork_res = kernel.fs.with_fork_quiesce(|| {
                        kernel.vma.with_locked(|| {
                            vm.with_pt_locked(|| {
                                kernel
                                    .signals
                                    .with_actions_locked(|| fork_child_process(req.child_guest_pid))
                            })
                        })
                    });
                    match fork_res {
                    Ok(ForkOutcome::Parent(reader)) => {
                        if req.parent_tid_ptr != 0 {
                            let _ = vm.write_u32(req.parent_tid_ptr, req.child_guest_pid as u32);
                        }
                        shared_children.push_child(reader, kernel.config.pgid);
                        vm.complete_syscall(i64::from(req.child_guest_pid))?;
                    }
                    Ok(ForkOutcome::Child(writer, sig_rx, child_parent_sig_tx)) => {
                        // Child process: snapshot COW user pages, drop parent's VM handle
                        // (just a refcount decrement, ~10 us), create fresh KVM VM, restore!
                        let snap = vm.snapshot_user_memory();
                        let ro_copy = vm.ro_shared_copy();
                        let mut child_vm = match vm.fork_child_vm(KvmConfig {
                            ram_size: snap.ram_size,
                            ro_shared_region: ro_copy,
                        }) {
                            Ok(v) => v,
                            Err(_) => {
                                writer.notify_exit_and_close(req.child_guest_pid, 9);
                                exit_child_process_now(1);
                            }
                        };
                        if child_vm.restore_user_memory(&snap).is_err() {
                            writer.notify_exit_and_close(req.child_guest_pid, 9);
                            exit_child_process_now(1);
                        }
                        kernel.vma.rebind_shared_mappings(&mut child_vm);
                        // Replace `*vm` with `child_vm` (drops parent's VM fd in child).
                        *vm = child_vm;
                        // Parent worker threads do not exist in the forked child process:
                        // detach/forget their `JoinHandle`s and replace `shared_children`
                        // without locking or calling `pthread_join` on vanished parent tids!
                        let old_workers = std::mem::replace(
                            &mut worker_handles,
                            Arc::new(Mutex::new(Vec::new())),
                        );
                        std::mem::forget(old_workers);
                        if let Some(old_sig_h) = sig_rx_handle.take() {
                            std::mem::forget(old_sig_h);
                        }
                        kernel.become_fork_child(&req);
                        let old_children = std::mem::replace(
                            &mut shared_children,
                            SharedChildrenState::new(
                                Arc::clone(&kernel.signals),
                                Arc::clone(&kernel.futex),
                                kernel.fs.event_bus(),
                                Arc::clone(&kernel.known_children),
                                Arc::clone(&kernel.known_child_host_pids),
                                kernel.config.uid,
                            ),
                        );
                        std::mem::forget(old_children);
                        if let Some(old_ptx) = parent_sig_tx.replace(Arc::new(child_parent_sig_tx)) {
                            std::mem::forget(old_ptx);
                        }
                        if req.set_child_tid && req.child_tid_ptr != 0 {
                            let _ = vm.write_u32(req.child_tid_ptr, kernel.config.pid);
                        }
                        let mono_anchor = Instant::now();
                        if let Ok(vvar) =
                            vm.populate_vvar(vvar_addr, kernel.config.pid, kernel.config.pid)
                        {
                            kernel.set_monotonic_base_at(
                                Duration::new(
                                    vvar.mono_sec.max(0) as u64,
                                    vvar.mono_nsec.max(0) as u32,
                                ),
                                mono_anchor,
                            );
                        }
                        if vm.enter_ring3_with_regs(&req.child_regs).is_err() {
                            writer.notify_exit_and_close(kernel.parent_ns_pid, 9);
                            exit_child_process_now(1);
                        }
                        sig_rx_handle = spawn_child_signal_receiver(sig_rx, kernel);
                        parent_status_writer = Some(writer);
                    }
                    Err(e) => {
                        vm.complete_syscall(errno::neg(e))?;
                    }
                    }
                }
                SyscallOutcome::Execve(req) => {
                    if req.macho.is_some() {
                        let sb_cfg = SandboxConfig {
                            root_dir: kernel.config.root_dir.clone(),
                            transparent_root: kernel.config.transparent_root,
                            initial_cwd: kernel.config.initial_cwd.clone(),
                            root_writable: kernel.config.root_writable,
                            ro_binds: kernel.config.ro_binds.clone(),
                            no_net: kernel.config.no_net,
                            allow_vulkan_unsafe: kernel.config.capability_policy.allow_vulkan_unsafe,
                            allow_audio: kernel.config.capability_policy.allow_audio,
                            allow_wayland: kernel.config.capability_policy.allow_wayland,
                            allow_dbus: kernel.config.capability_policy.allow_dbus,
                            host_exec_policy: kernel.config.host_exec_policy,
                            ..SandboxConfig::new(kernel.config.root_dir.clone())
                        };
                        let host_cwd = kernel
                            .fs
                            .resolve(hypercage_abi::syscall::AT_FDCWD, ".")
                            .ok()
                            .map(|(_, hp, _)| hp);
                        match backend::run_macho_host_passthrough(
                            &sb_cfg,
                            &req.host_path,
                            &req.argv,
                            &req.envp,
                            req.host_exec_sandboxed,
                            host_cwd.as_deref(),
                        ) {
                            Ok(code) => {
                                if let Some(writer) = parent_status_writer.take() {
                                    writer.notify_exit_and_close(
                                        kernel.parent_ns_pid,
                                        (code & 0xFF) << 8,
                                    );
                                }
                                return Ok(code);
                            }
                            Err(err) => {
                                vm.complete_syscall(errno::neg(err))?;
                                continue;
                            }
                        }
                    }
                    // Resolve up to 4 nested `#!` shebang scripts (Linux `BINPRM_MAX_RECURSION`).
                    let mut cur_host_path = req.host_path.clone();
                    let mut cur_virtual_path = req.virtual_path.clone();
                    let mut cur_argv = if req.argv.is_empty() {
                        vec![req.virtual_path.clone()]
                    } else {
                        req.argv.clone()
                    };
                    let mut elf_bytes_opt = None;
                    let mut exec_err: Option<i32> = None;

                    let mut inline_first = req.inline_elf;
                    for depth in 0..=4 {
                        let bytes = match inline_first.take() {
                            Some(b) => b,
                            None => match std::fs::read(&cur_host_path) {
                                Ok(b) => b,
                                Err(_) => {
                                    exec_err = Some(ENOENT);
                                    break;
                                }
                            },
                        };
                        if let Some((interp_path, opt_arg)) = parse_shebang(&bytes) {
                            if depth == 4 {
                                exec_err = Some(hypercage_abi::errno::ELOOP);
                                break;
                            }
                            let (vp, hp, _) = match kernel.fs.resolve(AT_FDCWD, &interp_path) {
                                Ok(r) => r,
                                Err(e) => {
                                    exec_err = Some(e);
                                    break;
                                }
                            };
                            let mut next_argv = Vec::with_capacity(cur_argv.len() + 2);
                            next_argv.push(interp_path);
                            if let Some(arg) = opt_arg {
                                next_argv.push(arg);
                            }
                            next_argv.push(cur_virtual_path);
                            if cur_argv.len() > 1 {
                                next_argv.extend_from_slice(&cur_argv[1..]);
                            }
                            cur_argv = next_argv;
                            cur_virtual_path = vp.to_string_lossy().into_owned();
                            cur_host_path = hp;
                            continue;
                        }
                        elf_bytes_opt = Some(bytes);
                        break;
                    }

                    if let Some(err) = exec_err {
                        vm.complete_syscall(errno::neg(err))?;
                        continue;
                    }
                    let elf_bytes = elf_bytes_opt.unwrap();
                    let parsed = match ParsedElf::parse(&elf_bytes) {
                        Ok(p) => p,
                        Err(_) => {
                            vm.complete_syscall(errno::neg(ENOEXEC))?;
                            continue;
                        }
                    };
                    if parsed.load_segments().any(|s| {
                        (s.p_flags & hypercage_abi::elf::PF_W) != 0
                            && (s.p_flags & hypercage_abi::elf::PF_X) != 0
                    }) {
                        vm.complete_syscall(errno::neg(ENOEXEC))?;
                        continue;
                    }
                    let interp_bytes = if let Some(ref interp_path) = parsed.interp {
                        let resolved = match kernel.fs.resolve(AT_FDCWD, interp_path) {
                            Ok((_, hp, _)) => hp,
                            Err(e) => {
                                vm.complete_syscall(errno::neg(e))?;
                                continue;
                            }
                        };
                        let bytes = match read_cached_host_interp(&resolved, interp_path) {
                            Ok(b) => b,
                            Err(_) => {
                                vm.complete_syscall(errno::neg(ENOENT))?;
                                continue;
                            }
                        };
                        let interp_elf = match ParsedElf::parse(&bytes) {
                            Ok(p) => p,
                            Err(_) => {
                                vm.complete_syscall(errno::neg(ENOEXEC))?;
                                continue;
                            }
                        };
                        if interp_elf.load_segments().any(|s| {
                            (s.p_flags & hypercage_abi::elf::PF_W) != 0
                                && (s.p_flags & hypercage_abi::elf::PF_X) != 0
                        }) {
                            vm.complete_syscall(errno::neg(ENOEXEC))?;
                            continue;
                        }
                        Some(bytes)
                    } else {
                        None
                    };

                    kernel.flush_shared_mappings(vm);
                    kernel.fs.shutdown_all_io_urings();
                    vm.reset()?;
                    let mut interp_opt = interp_bytes;
                    let argv = cur_argv;
                    let loaded = load_elf64_with_interp(
                        vm,
                        &elf_bytes,
                        &argv,
                        &req.envp,
                        kernel.config.uid,
                        kernel.config.gid,
                        |p| {
                            interp_opt.take().ok_or_else(|| LoadError::InterpreterReadFailed {
                                path: p.to_string(),
                                detail: "interpreter bytes missing".to_string(),
                            })
                        },
                    )?;
                    vvar_addr = loaded.vvar_addr;
                    kernel.apply_execve_image(&loaded, cur_virtual_path, argv);
                    let mono_anchor = Instant::now();
                    let vvar = vm.populate_vvar(vvar_addr, kernel.config.pid, kernel.config.pid)?;
                    kernel.set_monotonic_base_at(
                        Duration::new(
                            vvar.mono_sec.max(0) as u64,
                            vvar.mono_nsec.max(0) as u32,
                        ),
                        mono_anchor,
                    );
                    vm.enter_ring3(loaded.entry_rip, loaded.initial_rsp)?;
                }
                SyscallOutcome::Wait4(req) => {
                    let ret = handle_wait4_outcome(vm, kernel, &shared_children, req);
                    match kernel.try_deliver_pending_signal(vm, &regs, ret) {
                        Ok(Some(SignalDelivery::InvokeHandler { handler_regs, .. })) => {
                            vm.enter_ring3_with_regs(&handler_regs)?;
                        }
                        Ok(Some(SignalDelivery::Terminate(code))) => {
                            let sig = code - 128;
                            return Ok(finish_exit(
                                code,
                                (sig > 0 && sig <= 64).then_some(sig),
                                vm,
                                kernel,
                                &mut parent_status_writer,
                                &mut sig_rx_handle,
                                &shared_children,
                                &worker_handles,
                            ));
                        }
                        _ => vm.complete_syscall(ret)?,
                    }
                }
                SyscallOutcome::WaitId(req) => {
                    let ret = handle_waitid_outcome(vm, kernel, &shared_children, req);
                    match kernel.try_deliver_pending_signal(vm, &regs, ret) {
                        Ok(Some(SignalDelivery::InvokeHandler { handler_regs, .. })) => {
                            vm.enter_ring3_with_regs(&handler_regs)?;
                        }
                        Ok(Some(SignalDelivery::Terminate(code))) => {
                            let sig = code - 128;
                            return Ok(finish_exit(
                                code,
                                (sig > 0 && sig <= 64).then_some(sig),
                                vm,
                                kernel,
                                &mut parent_status_writer,
                                &mut sig_rx_handle,
                                &shared_children,
                                &worker_handles,
                            ));
                        }
                        _ => vm.complete_syscall(ret)?,
                    }
                }
                SyscallOutcome::Kill(req) => {
                    let ret = handle_kill_outcome(
                        kernel,
                        &shared_children,
                        parent_sig_tx.as_ref(),
                        req,
                    );
                    match kernel.try_deliver_pending_signal(vm, &regs, ret) {
                        Ok(Some(SignalDelivery::InvokeHandler { handler_regs, .. })) => {
                            vm.enter_ring3_with_regs(&handler_regs)?;
                        }
                        Ok(Some(SignalDelivery::Terminate(code))) => {
                            let sig = code - 128;
                            return Ok(finish_exit(
                                code,
                                (sig > 0 && sig <= 64).then_some(sig),
                                vm,
                                kernel,
                                &mut parent_status_writer,
                                &mut sig_rx_handle,
                                &shared_children,
                                &worker_handles,
                            ));
                        }
                        _ => vm.complete_syscall(ret)?,
                    }
                }
                SyscallOutcome::PidFdOpen(req) => {
                    let ret = handle_pidfd_open_outcome(kernel, &shared_children, req);
                    vm.complete_syscall(ret)?;
                }
                SyscallOutcome::CreateFifo(req) => {
                    let ret = match hypercage_host_security::create_fifo(&req.host_path, req.mode) {
                        Ok(()) => 0,
                        Err(e) => hypercage_abi::errno::neg(e),
                    };
                    vm.complete_syscall(ret)?;
                }
                SyscallOutcome::SigReturnAarch64(_) => {
                    vm.complete_syscall(errno::neg(ENOSYS))?;
                }
            },
            VmExit::GuestFault {
                vector,
                name,
                rip,
                cr2,
                error_code,
                regs,
            } => {
                if vector == 14 && kernel.vma.handle_wx_page_fault(vm, cr2, error_code) {
                    vm.resume_from_sigreturn(&regs)?;
                    continue;
                }
                if let Ok(Some(SignalDelivery::InvokeHandler { handler_regs, .. })) =
                    kernel.try_deliver_fault_signal(vm, vector, cr2, error_code, &regs)
                {
                    vm.enter_ring3_with_regs(&handler_regs)?;
                    continue;
                }
                if let Some(writer) = parent_status_writer.take() {
                    writer.notify_exit_and_close(kernel.parent_ns_pid, 11); // SIGSEGV
                    exit_child_process_now(1);
                }
                return Err(SandboxError::GuestFault {
                    vector,
                    name,
                    rip,
                    cr2,
                    error_code,
                });
            }
            VmExit::Halted => {
                if let Some(writer) = parent_status_writer.take() {
                    writer.notify_exit_and_close(kernel.parent_ns_pid, 9);
                    exit_child_process_now(1);
                }
                return Err(SandboxError::UnexpectedHalt);
            }
        }
    }
}

/// Run an unmodified Linux x86_64 ELF64 binary inside `/dev/kvm` Ring 3 using a
/// caller-supplied `PrivilegeRatchet`.
pub fn run_elf_with_ratchet<R: PrivilegeRatchet + Send + 'static>(
    elf_bytes: &[u8],
    argv: &[String],
    envp: &[String],
    config: &SandboxConfig,
    ratchet: R,
) -> Result<RunReport, SandboxError> {
    let t_setup = Instant::now();

    let (resolved_bytes, resolved_argv, resolved_exe) =
        resolve_initial_shebang(elf_bytes, argv, config)?;
    let actual_elf = resolved_bytes.as_deref().unwrap_or(elf_bytes);

    let mut vm = KvmVm::new(KvmConfig {
        ram_size: config.ram_size,
        ro_shared_region: config.ro_shared_region.clone(),
    })?;

    let mut kcfg = build_kernel_config(config, &resolved_argv);
    if let Some(exe) = resolved_exe {
        kcfg.exe_path = exe;
    }
    let loaded = load_elf64_with_interp(
        &mut vm,
        actual_elf,
        &resolved_argv,
        envp,
        kcfg.uid,
        kcfg.gid,
        |interp| read_interp_for_config(config, interp),
    )?;
    let mut kernel = GuestKernel::new(kcfg, &loaded, config.stdio, ratchet)?;
    kernel.execution_deadline = config.timeout.map(|d| Instant::now() + d);
    let mono_anchor = Instant::now();
    let vvar = vm.populate_vvar(loaded.vvar_addr, kernel.config.pid, kernel.config.pid)?;
    kernel.set_monotonic_base_at(
        Duration::new(
            vvar.mono_sec.max(0) as u64,
            vvar.mono_nsec.max(0) as u32,
        ),
        mono_anchor,
    );

    if config.drop_caps {
        kernel
            .apply_initial_cap_drop()
            .map_err(SandboxError::HostSecurity)?;
    }
    if config.apply_initial_host_landlock {
        kernel
            .apply_initial_host_jail()
            .map_err(SandboxError::HostSecurity)?;
    }
    if config.no_net && config.seccomp_vmm {
        kernel
            .ratchet
            .tighten_seccomp(OuterSeccompTightening::DenyNetwork)
            .map_err(SandboxError::HostSecurity)?;
    }

    vm.enter_ring3(loaded.entry_rip, loaded.initial_rsp)?;
    let setup_duration = t_setup.elapsed();

    let t_exec = Instant::now();
    let exit_code = execute_vm_loop(&mut vm, &mut kernel, loaded.vvar_addr)?;
    let exec_duration = t_exec.elapsed();
    if config.leak_vm_for_fast_exit {
        std::mem::forget(vm);
    }

    Ok(RunReport {
        exit_code,
        setup_duration,
        exec_duration,
        stats: kernel.stats,
        ratchet: kernel.ratchet.snapshot(),
        captured_stdout: kernel.fs.take_captured_stdout(),
        captured_stderr: kernel.fs.take_captured_stderr(),
        vvar_addr: loaded.vvar_addr,
        vdso_addr: loaded.vdso_addr,
        transparent_root: config.transparent_root,
        allow_vulkan_unsafe: config.allow_vulkan_unsafe,
    })
}

/// Run an ELF64 binary with full live host co-permission dropping (`HostPrivilegeRatchet`)
/// and optional `--seccomp-vmm` outer VMM allowlist hardening.
///
/// Selects Linux `/dev/kvm` (`KvmVm`) on Linux and macOS `Hypervisor.framework`
/// (`HvfVm` on Apple Silicon, `HvfX86Vm` on Intel Mac) on macOS.
pub fn run_elf_live(
    elf_bytes: &[u8],
    argv: &[String],
    envp: &[String],
    config: &SandboxConfig,
) -> Result<RunReport, SandboxError> {
    #[cfg(target_os = "macos")]
    {
        return run_guest_hvf(elf_bytes, argv, envp, config, HostPrivilegeRatchet::new());
    }

    #[cfg(not(target_os = "macos"))]
    {
    let ratchet = HostPrivilegeRatchet::new();
    let t_setup = Instant::now();

    let (resolved_bytes, resolved_argv, resolved_exe) =
        resolve_initial_shebang(elf_bytes, argv, config)?;
    let actual_elf = resolved_bytes.as_deref().unwrap_or(elf_bytes);

    let mut vm = KvmVm::new(KvmConfig {
        ram_size: config.ram_size,
        ro_shared_region: config.ro_shared_region.clone(),
    })?;

    let mut kcfg = build_kernel_config(config, &resolved_argv);
    if let Some(exe) = resolved_exe {
        kcfg.exe_path = exe;
    }
    let mut manager_ipc: Option<(hypercage_container::ManagerClient, i32)> = None;
    if let Some(ref sock_path) = config.container_socket {
        if let Ok(mut client) = hypercage_container::ManagerClient::connect(sock_path, None) {
            let comm = std::path::Path::new(&kcfg.exe_path)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("guest");
            if let Ok(vpid) = client.register_process(
                std::process::id() as i32,
                None,
                0,
                comm,
                &kcfg.exe_path,
                &resolved_argv,
            ) {
                if vpid > 0 {
                    kcfg.pid = vpid as u32;
                    kcfg.pgid = vpid as u32;
                    kcfg.sid = vpid as u32;
                }
                manager_ipc = Some((client, vpid));
            }
        }
    }
    sync_initial_host_caps(&mut kcfg);
    let loaded = load_elf64_with_interp(
        &mut vm,
        actual_elf,
        &resolved_argv,
        envp,
        kcfg.uid,
        kcfg.gid,
        |interp| read_interp_for_config(config, interp),
    )?;
    let mut kernel = GuestKernel::new(kcfg, &loaded, config.stdio, ratchet)?;
    for b in &config.rw_binds {
        let _ = kernel.fs.mount_rw_bind(&b.host_path, &b.guest_path);
    }
    kernel.execution_deadline = config.timeout.map(|d| Instant::now() + d);
    let mono_anchor = Instant::now();
    let vvar = vm.populate_vvar(loaded.vvar_addr, kernel.config.pid, kernel.config.pid)?;
    kernel.set_monotonic_base_at(
        Duration::new(
            vvar.mono_sec.max(0) as u64,
            vvar.mono_nsec.max(0) as u32,
        ),
        mono_anchor,
    );
    if config.drop_caps {
        kernel
            .apply_initial_cap_drop()
            .map_err(SandboxError::HostSecurity)?;
    }
    if config.apply_initial_host_landlock {
        kernel
            .apply_initial_host_jail()
            .map_err(SandboxError::HostSecurity)?;
    }
    if config.seccomp_vmm {
        let allow_unix_portals = config.allow_vulkan_unsafe
            || config.allow_audio
            || config.allow_wayland
            || config.allow_dbus;
        kernel
            .ratchet
            .harden_vmm_baseline_with_portals(allow_unix_portals)
            .map_err(SandboxError::HostSecurity)?;
    }

    vm.enter_ring3(loaded.entry_rip, loaded.initial_rsp)?;
    let setup_duration = t_setup.elapsed();

    let t_exec = Instant::now();
    let exit_code = execute_vm_loop(&mut vm, &mut kernel, loaded.vvar_addr)?;
    if let Some((mut client, vpid)) = manager_ipc {
        let _ = client.process_exit(vpid, (exit_code & 0xFF) << 8);
    }
    let exec_duration = t_exec.elapsed();
    if config.leak_vm_for_fast_exit {
        std::mem::forget(vm);
    }

    Ok(RunReport {
        exit_code,
        setup_duration,
        exec_duration,
        stats: kernel.stats,
        ratchet: kernel.ratchet.snapshot(),
        captured_stdout: kernel.fs.take_captured_stdout(),
        captured_stderr: kernel.fs.take_captured_stderr(),
        vvar_addr: loaded.vvar_addr,
        vdso_addr: loaded.vdso_addr,
        transparent_root: config.transparent_root,
        allow_vulkan_unsafe: config.allow_vulkan_unsafe,
    })
    }
}

/// Reusable warm KVM VM handle for daemon / container-runtime mode.
/// Amortizes KVM VM/vCPU creation and eliminates per-invocation `kvm_destroy_vm`
/// (`synchronize_srcu`) teardown latency via `KvmVm::reset()`.
pub struct WarmVm {
    vm: KvmVm,
    needs_reset: bool,
}

impl WarmVm {
    pub fn new(ram_size: u64, ro_shared_region: Option<Vec<u8>>) -> Result<Self, SandboxError> {
        let vm = KvmVm::new(KvmConfig {
            ram_size,
            ro_shared_region,
        })?;
        Ok(Self {
            vm,
            needs_reset: false,
        })
    }

    pub fn sync_regs_enabled(&self) -> bool {
        self.vm.sync_regs_enabled()
    }

    /// Explicitly reset the underlying `KvmVm` in place so the next `run_elf` has zero reset cost.
    pub fn reset_now(&mut self) -> Result<(), SandboxError> {
        if self.needs_reset {
            self.vm.reset()?;
            self.needs_reset = false;
        }
        Ok(())
    }

    /// Reset user state in place, load `elf_bytes`, and execute natively in Ring 3.
    pub fn run_elf<R: PrivilegeRatchet + Send + 'static>(
        &mut self,
        elf_bytes: &[u8],
        argv: &[String],
        envp: &[String],
        config: &SandboxConfig,
        ratchet: R,
    ) -> Result<RunReport, SandboxError> {
        let t_setup = Instant::now();
        if self.needs_reset {
            self.vm.reset()?;
        }
        self.needs_reset = true;

        let (resolved_bytes, resolved_argv, resolved_exe) =
            resolve_initial_shebang(elf_bytes, argv, config)?;
        let actual_elf = resolved_bytes.as_deref().unwrap_or(elf_bytes);

        let mut kcfg = build_kernel_config(config, &resolved_argv);
        if let Some(exe) = resolved_exe {
            kcfg.exe_path = exe;
        }
        sync_initial_host_caps(&mut kcfg);
        let loaded = load_elf64_with_interp(
            &mut self.vm,
            actual_elf,
            &resolved_argv,
            envp,
            kcfg.uid,
            kcfg.gid,
            |interp| read_interp_for_config(config, interp),
        )?;
        let mut kernel = GuestKernel::new(kcfg, &loaded, config.stdio, ratchet)?;
        kernel.execution_deadline = config.timeout.map(|d| Instant::now() + d);
        let mono_anchor = Instant::now();
        let vvar = self
            .vm
            .populate_vvar(loaded.vvar_addr, kernel.config.pid, kernel.config.pid)?;
        kernel.set_monotonic_base_at(
            Duration::new(
                vvar.mono_sec.max(0) as u64,
                vvar.mono_nsec.max(0) as u32,
            ),
            mono_anchor,
        );

        if config.drop_caps {
            kernel
                .apply_initial_cap_drop()
                .map_err(SandboxError::HostSecurity)?;
        }
        if config.apply_initial_host_landlock {
            kernel
                .apply_initial_host_jail()
                .map_err(SandboxError::HostSecurity)?;
        }

        self.vm.enter_ring3(loaded.entry_rip, loaded.initial_rsp)?;
        let setup_duration = t_setup.elapsed();

        let t_exec = Instant::now();
        let exit_code = execute_vm_loop(&mut self.vm, &mut kernel, loaded.vvar_addr)?;
        let exec_duration = t_exec.elapsed();

        Ok(RunReport {
            exit_code,
            setup_duration,
            exec_duration,
            stats: kernel.stats,
            ratchet: kernel.ratchet.snapshot(),
            captured_stdout: kernel.fs.take_captured_stdout(),
            captured_stderr: kernel.fs.take_captured_stderr(),
            vvar_addr: loaded.vvar_addr,
            vdso_addr: loaded.vdso_addr,
            transparent_root: config.transparent_root,
            allow_vulkan_unsafe: config.allow_vulkan_unsafe,
        })
    }
}
