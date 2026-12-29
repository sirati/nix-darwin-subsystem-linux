#![forbid(unsafe_code)]

//! High-level HyperCage sandbox runner wiring `hypercage-kvm`, `hypercage-kernel`,
//! and `hypercage-host-security` into a single `#![forbid(unsafe_code)]` orchestrator.

pub mod backend;
pub mod daemon;
pub mod hl_cli;
pub mod hvf_fork;

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use hypercage_abi::elf::ParsedElf;
use hypercage_abi::errno::{self, ECHILD, EFAULT, EINVAL, EIO, ENOENT, ENOEXEC, ENOSYS, EPERM, ESRCH};
use hypercage_abi::memory::GuestMemory;
use hypercage_abi::ratchet::{OuterSeccompTightening, PrivilegeRatchet, RatchetSnapshot};
use hypercage_abi::structs::LinuxSigInfo;
use hypercage_abi::syscall::{
    AT_FDCWD, CLD_CONTINUED, CLD_EXITED, CLD_KILLED, CLD_STOPPED, PTRACE_ATTACH, PTRACE_CONT,
    PTRACE_DETACH, PTRACE_GETEVENTMSG, PTRACE_GETSIGINFO, PTRACE_INTERRUPT, PTRACE_KILL,
    PTRACE_LISTEN, PTRACE_SEIZE, PTRACE_SETOPTIONS, PTRACE_SINGLESTEP, PTRACE_SYSCALL, P_ALL,
    P_PGID, P_PID, P_PIDFD, SIGCHLD, SIGCONT, SIGKILL, SIGSTOP, SIGTRAP, SI_USER, WCONTINUED,
    WEXITED, WNOHANG, WNOWAIT, WUNTRACED,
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
    parse_tcp_unix_proxy_spec, CapabilityPolicy, HostExecPolicy, KernelHostGateway, MachOKind,
    PortalClass, TcpUnixProxySpec, UnixBridgeHostGateway, VirtNetContext,
};
use hypercage_kernel::{
    load_elf64_with_interp, AuditStats, CloneThreadRequest, EventBus, FutexTable, GuestKernel,
    JailedFs, KernelConfig, KillRequest, LoadError, MountSpec, PendingSignal, PidFdOpenRequest,
    ProcessControlHooks, SignalDelivery, SignalState, StdioMode, SyscallOutcome,
    VirtualDeviceFactory, Wait4Request, WaitIdRequest,
};
pub use hypercage_net;
pub use hypercage_uring;
use hypercage_kvm::process::{
    exit_child_process_now, fork_child_process, reap_host_pids_nonblocking,
    ChildSignalReceiver, ChildStatusReader, ChildStatusWriter, ForkOutcome,
    LinuxHostFileLockBackend, ParentSignalSender,
};
use hypercage_kvm::{KvmConfig, KvmError, KvmVcpu, KvmVcpuKicker, KvmVm, VmExit};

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
    /// Writable host directory bind mounts (`--rw-bind host:guest` / `--bind host:guest` / `HL_VFS_MOUNTS`).
    pub rw_binds: Vec<MountSpec>,
    /// Static guest-TCP to host-Unix-socket proxy routes (`--tcp-unix-proxy <guest-ip:port=host-unix-path>`).
    pub tcp_unix_proxies: Vec<TcpUnixProxySpec>,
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
            .field("rw_binds", &self.rw_binds)
            .field("tcp_unix_proxies", &self.tcp_unix_proxies)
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
            tcp_unix_proxies: Vec::new(),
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
            tcp_unix_proxies: Vec::new(),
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
    kcfg.rw_binds = config.rw_binds.clone();
    kcfg.tcp_unix_proxies = config.tcp_unix_proxies.clone();
    kcfg.tmpfs_mounts = config.tmpfs_mounts.clone();
    kcfg.no_net = if !config.tcp_unix_proxies.is_empty() {
        false
    } else {
        config.no_net
    };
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
    kcfg.virt_net = config.virt_net.clone().or_else(|| {
        if config.tcp_unix_proxies.is_empty() {
            None
        } else {
            Some(VirtNetContext::isolated_with_tcp_unix_proxies(
                &config.tcp_unix_proxies,
            ))
        }
    });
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

// Encoded control commands sent over the existing 4-byte parent->child signal pipe.
const KVM_CCTRL_MASK: u32 = 0xFF00_0000;
const KVM_CCTRL_PTRACE_ATTACH: u32 = 0x0100_0000;
const KVM_CCTRL_PTRACE_CONT: u32 = 0x0200_0000;
const KVM_CCTRL_PTRACE_DETACH: u32 = 0x0300_0000;
const KVM_CCTRL_EPOLL_REPLY: u32 = 0x0400_0000;
const KVM_CCTRL_PGID: u32 = 0x0500_0000;
const KVM_CCTRL_KILL_OWN_PGID: u32 = 0x0600_0000;
const KVM_CCTRL_REPARENT: u32 = 0x0700_0000;

// Encoded control events sent over the existing 24-byte child->parent signal pipe.
const KVM_PCTRL_MASK: u32 = 0xFF00_0000;
const KVM_PCTRL_TRACEME: u32 = 0x0100_0000;
const KVM_PCTRL_STOP: u32 = 0x0200_0000;
const KVM_PCTRL_CONT: u32 = 0x0300_0000;
const KVM_PCTRL_ASYNC: u32 = 0x0400_0000;
const KVM_PCTRL_PIPE_WRITE: u32 = 0x0500_0000;
const KVM_PCTRL_EPOLL_CLAIM: u32 = 0x0600_0000;
const KVM_PCTRL_PGID: u32 = 0x0700_0000;
const KVM_PCTRL_EXECED: u32 = 0x0800_0000;
const KVM_PCTRL_STATE: u32 = 0x0900_0000;
const KVM_PCTRL_SHM_NATTCH: u32 = 0x0A00_0000;
const KVM_PCTRL_TIMES: u32 = 0x0B00_0000;
const KVM_PCTRL_KILL_PGID: u32 = 0x0C00_0000;
const KVM_PCTRL_ADOPT_RUNNING: u32 = 0x0D00_0000;
const KVM_PCTRL_ADOPT_EXITED: u32 = 0x0E00_0000;

struct RunningKvmChild {
    reader: ChildStatusReader,
    pgid: u32,
    execed: bool,
    proc_state: char,
    utime_ticks: u64,
    stime_ticks: u64,
    ptraced: bool,
    stopped_sig: Option<i32>,
    is_currently_stopped: bool,
    last_stop_sig: u32,
    continued: bool,
    ptrace_options: u64,
    ptrace_event_msg: u64,
    adopted_by_parent: bool,
}

struct ChildrenInner {
    running: Vec<RunningKvmChild>,
    inproc_running: Vec<(i32, u32)>,               // (guest_pid, pgid) for CLONE_VM|CLONE_FS children
    adopted_running: Vec<(i32, u32)>,              // (guest_pid, pgid) for subreaper / CLONE_PARENT children
    adopted_exited_pending: Vec<(i32, i32)>,       // (guest_pid, wstatus) for CLONE_PARENT children that exited before sibling
    relay_readers: Vec<ChildStatusReader>,         // exited intermediate children still relaying adopted grandchildren
    exited: Vec<(i32, i32, i32, u32, u64, u64)>,   // (guest_pid, host_pid, wstatus, pgid, utime, stime)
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
    known_child_wstatus: Arc<Mutex<BTreeMap<i32, i32>>>,
    sysvipc: Arc<hypercage_kernel::sysvipc::SysvIpcState>,
    child_utime_ticks: Arc<AtomicU64>,
    child_stime_ticks: Arc<AtomicU64>,
    self_pgid: Arc<AtomicU32>,
    kicker: KvmVcpuKicker,
    uid: u32,
    pipe_epoll_gen: Mutex<HashMap<u64, (u64, u64)>>,
}

impl SharedChildrenState {
    #[allow(clippy::too_many_arguments)]
    fn new(
        signals: Arc<SignalState>,
        futex: Arc<FutexTable>,
        event_bus: Arc<EventBus>,
        known_children: Arc<Mutex<BTreeMap<i32, Arc<AtomicBool>>>>,
        known_child_host_pids: Arc<Mutex<BTreeMap<i32, i32>>>,
        known_child_wstatus: Arc<Mutex<BTreeMap<i32, i32>>>,
        sysvipc: Arc<hypercage_kernel::sysvipc::SysvIpcState>,
        child_utime_ticks: Arc<AtomicU64>,
        child_stime_ticks: Arc<AtomicU64>,
        self_pgid: Arc<AtomicU32>,
        kicker: KvmVcpuKicker,
        uid: u32,
    ) -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(ChildrenInner {
                running: Vec::new(),
                inproc_running: Vec::new(),
                adopted_running: Vec::new(),
                adopted_exited_pending: Vec::new(),
                relay_readers: Vec::new(),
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
            known_child_wstatus,
            sysvipc,
            child_utime_ticks,
            child_stime_ticks,
            self_pgid,
            kicker,
            uid,
            pipe_epoll_gen: Mutex::new(HashMap::new()),
        })
    }

    fn mark_child_exited(&self, gpid: i32, wstatus: i32) {
        self.known_child_wstatus
            .lock()
            .unwrap()
            .insert(gpid, wstatus);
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

    fn remove_inproc_child(&self, gpid: i32) {
        let mut g = self.inner.lock().unwrap();
        if let Some(pos) = g.inproc_running.iter().position(|&(p, _)| p == gpid) {
            g.inproc_running.remove(pos);
        }
        self.cvar.notify_all();
    }

    fn finish_inproc_child(&self, gpid: i32, wstatus: i32) {
        let pgid = {
            let mut g = self.inner.lock().unwrap();
            let pg = if let Some(pos) = g.inproc_running.iter().position(|&(p, _)| p == gpid) {
                g.inproc_running.remove(pos).1
            } else {
                0
            };
            g.exited.push((gpid, 0, wstatus, pg, 0, 0));
            pg
        };
        let _ = pgid;
        self.mark_child_exited(gpid, wstatus);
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
        self.kicker.kick();
        self.cvar.notify_all();
    }

    fn push_child(self: &Arc<Self>, reader: ChildStatusReader, pgid: u32) {
        self.push_child_ex(reader, pgid, false);
    }

    fn push_child_ex(
        self: &Arc<Self>,
        reader: ChildStatusReader,
        pgid: u32,
        adopted_by_parent: bool,
    ) {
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
            g.running.push(RunningKvmChild {
                reader,
                pgid,
                execed: false,
                proc_state: 'R',
                utime_ticks: 0,
                stime_ticks: 0,
                ptraced: false,
                stopped_sig: None,
                is_currently_stopped: false,
                last_stop_sig: 0,
                continued: false,
                ptrace_options: 0,
                ptrace_event_msg: 0,
                adopted_by_parent,
            });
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

    /// Take running children that must be relayed to our parent (either `CLONE_PARENT`
    /// children or orphaned descendants under an ancestor subreaper).
    fn prepare_exit_adoptions(
        &self,
        ancestor_subreaper_pid: u32,
        parent_sig_tx: Option<&Arc<ParentSignalSender>>,
    ) -> Vec<ChildStatusReader> {
        let mut relay = Vec::new();
        let mut g = self.inner.lock().unwrap();
        if let Some(tx) = parent_sig_tx {
            for (gpid, ws) in g.adopted_exited_pending.drain(..) {
                let _ = tx.send_signal(KVM_PCTRL_ADOPT_EXITED, ws, gpid, None);
            }
        }
        let mut i = 0usize;
        while i < g.running.len() {
            if g.running[i].adopted_by_parent || ancestor_subreaper_pid != 0 {
                let ch = g.running.remove(i);
                if !ch.adopted_by_parent && ancestor_subreaper_pid != 0 {
                    let _ = ch
                        .reader
                        .send_signal(KVM_CCTRL_REPARENT | (ancestor_subreaper_pid & 0x00FF_FFFF));
                    if let Some(tx) = parent_sig_tx {
                        let _ = tx.send_signal(
                            KVM_PCTRL_ADOPT_RUNNING,
                            ch.pgid as i32,
                            ch.reader.guest_pid,
                            None,
                        );
                    }
                }
                relay.push(ch.reader);
            } else {
                i += 1;
            }
        }
        relay
    }

    /// Drain pending packets on a child's `psig` pipe, updating ptrace/stop/cont state in place
    /// and collecting any normal signals, async-IO forwards, or adoption events for delivery.
    fn drain_child_ctrl_packets(
        &self,
        child: &mut RunningKvmChild,
        parent_signals: &mut Vec<(u32, i32, i32, Option<u64>)>,
        async_forwards: &mut Vec<(i32, i32, u32)>,
        pgid_kills: &mut Vec<(u32, u32, i32)>, // (target_pgid, signum, sender_pid)
        notify_sigchld: &mut Vec<(i32, i32)>,  // (gpid, si_code)
        adopted_events: &mut Vec<(bool, i32, i32)>, // (is_running, gpid, pgid_or_wstatus)
    ) -> bool {
        let mut changed = false;
        while let Some(pkt) = child.reader.try_read_parent_signal() {
            let (word, si_code, si_pid, si_value) = pkt;
            let tag = word & KVM_PCTRL_MASK;
            if tag == 0 {
                parent_signals.push(pkt);
                continue;
            }
            changed = true;
            match tag {
                KVM_PCTRL_TRACEME => {
                    child.ptraced = true;
                }
                KVM_PCTRL_STOP => {
                    let stop_sig = (word & 0xFF) as i32;
                    child.stopped_sig = Some(stop_sig);
                    child.is_currently_stopped = true;
                    child.last_stop_sig = stop_sig as u32;
                    child.continued = false;
                    child.proc_state = 'T';
                    notify_sigchld.push((child.reader.guest_pid, CLD_STOPPED));
                }
                KVM_PCTRL_CONT => {
                    child.stopped_sig = None;
                    child.is_currently_stopped = false;
                    child.continued = true;
                    child.proc_state = 'R';
                    notify_sigchld.push((child.reader.guest_pid, CLD_CONTINUED));
                }
                KVM_PCTRL_ASYNC => {
                    let sig = word & 0xFF;
                    async_forwards.push((si_pid, si_code, sig));
                }
                KVM_PCTRL_PIPE_WRITE => {
                    if let Some(ino) = si_value {
                        self.record_pipe_write(ino);
                    }
                }
                KVM_PCTRL_EPOLL_CLAIM => {
                    let won = si_value
                        .map(|ino| self.try_claim_epoll_exclusive(ino))
                        .unwrap_or(false);
                    let _ = child
                        .reader
                        .send_signal(KVM_CCTRL_EPOLL_REPLY | u32::from(won));
                }
                KVM_PCTRL_PGID => {
                    if si_code > 0 {
                        child.pgid = si_code as u32;
                    }
                }
                KVM_PCTRL_EXECED => {
                    child.execed = true;
                }
                KVM_PCTRL_STATE => {
                    let ch = (word & 0xFF) as u8 as char;
                    if matches!(ch, 'R' | 'S' | 'T' | 'Z') {
                        child.proc_state = ch;
                    }
                }
                KVM_PCTRL_SHM_NATTCH => {
                    let shmid = si_pid;
                    let delta = i64::from(si_code);
                    self.sysvipc
                        .shm_adjust_nattch(shmid, delta, child.reader.guest_pid);
                }
                KVM_PCTRL_TIMES => {
                    child.utime_ticks = child.utime_ticks.saturating_add(si_pid.max(0) as u64);
                    child.stime_ticks = child.stime_ticks.saturating_add(si_code.max(0) as u64);
                }
                KVM_PCTRL_KILL_PGID => {
                    let sig = word & 0xFF;
                    if si_code > 0 {
                        pgid_kills.push((si_code as u32, sig, si_pid));
                    }
                }
                KVM_PCTRL_ADOPT_RUNNING => {
                    if si_pid > 0 {
                        adopted_events.push((true, si_pid, si_code));
                    }
                }
                KVM_PCTRL_ADOPT_EXITED => {
                    if si_pid > 0 {
                        adopted_events.push((false, si_pid, si_code));
                    }
                }
                _ => {}
            }
        }
        changed
    }

    fn apply_adopted_events(
        &self,
        g: &mut ChildrenInner,
        adopted_events: &mut Vec<(bool, i32, i32)>,
        newly_exited: &mut Vec<(i32, i32, i32, u32, u64, u64)>,
    ) -> bool {
        let mut changed = false;
        for (is_running, gpid, arg) in adopted_events.drain(..) {
            changed = true;
            if is_running {
                let pgid = arg.max(0) as u32;
                if !g.adopted_running.iter().any(|&(p, _)| p == gpid) {
                    g.adopted_running.push((gpid, pgid));
                    self.known_children
                        .lock()
                        .unwrap()
                        .insert(gpid, Arc::new(AtomicBool::new(false)));
                }
            } else {
                let pgid = if let Some(pos) = g.adopted_running.iter().position(|&(p, _)| p == gpid)
                {
                    g.adopted_running.remove(pos).1
                } else {
                    0
                };
                newly_exited.push((gpid, 0, arg, pgid, 0, 0));
            }
        }
        changed
    }

    fn drain_relay_readers(
        &self,
        g: &mut ChildrenInner,
        adopted_events: &mut Vec<(bool, i32, i32)>,
    ) -> bool {
        let mut changed = false;
        for reader in &g.relay_readers {
            while let Some((word, si_code, si_pid, _)) = reader.try_read_parent_signal() {
                match word & KVM_PCTRL_MASK {
                    KVM_PCTRL_ADOPT_RUNNING if si_pid > 0 => {
                        adopted_events.push((true, si_pid, si_code));
                        changed = true;
                    }
                    KVM_PCTRL_ADOPT_EXITED if si_pid > 0 => {
                        adopted_events.push((false, si_pid, si_code));
                        changed = true;
                    }
                    _ => {}
                }
            }
        }
        if g.adopted_running.is_empty() && !g.relay_readers.is_empty() && !changed {
            for r in g.relay_readers.drain(..) {
                if r.host_pid > 0 {
                    g.pending_reap_pids.push(r.host_pid);
                }
            }
            reap_host_pids_nonblocking(&mut g.pending_reap_pids);
        }
        changed
    }

    fn watcher_loop(&self) {
        loop {
            let mut newly_exited: Vec<(i32, i32, i32, u32, u64, u64)> = Vec::new();
            let mut parent_signals: Vec<(u32, i32, i32, Option<u64>)> = Vec::new();
            let mut async_forwards: Vec<(i32, i32, u32)> = Vec::new();
            let mut pgid_kills: Vec<(u32, u32, i32)> = Vec::new();
            let mut stop_cont_sigchld: Vec<(i32, i32)> = Vec::new();
            let mut adopted_events: Vec<(bool, i32, i32)> = Vec::new();
            let mut ctrl_changed = false;
            {
                let mut g = self.inner.lock().unwrap();
                while g.running.is_empty() && g.adopted_running.is_empty() && !g.shutdown {
                    g = self.cvar.wait(g).unwrap();
                }
                if g.shutdown {
                    return;
                }
                let mut i = 0usize;
                while i < g.running.len() {
                    if self.drain_child_ctrl_packets(
                        &mut g.running[i],
                        &mut parent_signals,
                        &mut async_forwards,
                        &mut pgid_kills,
                        &mut stop_cont_sigchld,
                        &mut adopted_events,
                    ) {
                        ctrl_changed = true;
                    }
                    match g.running[i].reader.try_read_status() {
                        Ok(Some((gpid, wstatus))) => {
                            if self.drain_child_ctrl_packets(
                                &mut g.running[i],
                                &mut parent_signals,
                                &mut async_forwards,
                                &mut pgid_kills,
                                &mut stop_cont_sigchld,
                                &mut adopted_events,
                            ) {
                                ctrl_changed = true;
                            }
                            let actual_gpid = if gpid == 0 {
                                g.running[i].reader.guest_pid
                            } else {
                                gpid
                            };
                            let removed = g.running.remove(i);
                            if removed.adopted_by_parent {
                                g.adopted_exited_pending.push((actual_gpid, wstatus));
                                if removed.reader.host_pid > 0 {
                                    g.pending_reap_pids.push(removed.reader.host_pid);
                                }
                                continue;
                            }
                            let had_adopts = !adopted_events.is_empty() || !g.adopted_running.is_empty();
                            let host_pid = if had_adopts { 0 } else { removed.reader.host_pid };
                            if had_adopts {
                                g.relay_readers.push(removed.reader);
                            }
                            newly_exited.push((
                                actual_gpid,
                                host_pid,
                                wstatus,
                                removed.pgid,
                                removed.utime_ticks,
                                removed.stime_ticks,
                            ));
                        }
                        Ok(None) => {
                            i += 1;
                        }
                        Err(_) => {
                            let removed = g.running.remove(i);
                            newly_exited.push((
                                removed.reader.guest_pid,
                                removed.reader.host_pid,
                                9,
                                removed.pgid,
                                removed.utime_ticks,
                                removed.stime_ticks,
                            ));
                        }
                    }
                }
                if self.apply_adopted_events(&mut g, &mut adopted_events, &mut newly_exited) {
                    ctrl_changed = true;
                }
                if self.drain_relay_readers(&mut g, &mut adopted_events) {
                    ctrl_changed = true;
                }
                if self.apply_adopted_events(&mut g, &mut adopted_events, &mut newly_exited) {
                    ctrl_changed = true;
                }
                // Queue child->parent signals BEFORE publishing into `g.exited`, AND push
                // `g.exited` while still holding `g` so `wait_for_child` never sees a child
                // absent from both `g.running` and `g.exited` (prevents spurious `ECHILD`).
                for (signum, si_code, si_pid, si_value) in parent_signals.drain(..) {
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
                    self.kicker.kick();
                }
                for &(gpid, host_pid, wstatus, pgid, ut, st) in &newly_exited {
                    g.exited.push((gpid, host_pid, wstatus, pgid, ut, st));
                }
            }
            let had_activity = !newly_exited.is_empty()
                || !async_forwards.is_empty()
                || !pgid_kills.is_empty()
                || !stop_cont_sigchld.is_empty()
                || ctrl_changed;
            for (target_pgid, signum, sender_pid) in pgid_kills {
                let _ = self.send_signal_to_pgid_except(target_pgid, signum, sender_pid);
                if self.self_pgid.load(Ordering::Acquire) == target_pgid && signum != 0 {
                    self.signals.queue_to_process(PendingSignal {
                        signum,
                        si_code: SI_USER,
                        si_pid: sender_pid,
                        si_uid: self.uid,
                        si_value: None,
                        si_sigsys: None,
                    });
                    self.futex.notify_signals();
                    self.event_bus.notify();
                    self.kicker.kick();
                }
            }
            for (owner_pid, owner_type, signum) in async_forwards {
                if owner_type == 2 || owner_pid < 0 {
                    let pgrp = owner_pid.unsigned_abs();
                    let _ = self.send_signal_to_pgid(pgrp, signum);
                    self.signals.queue_to_process(PendingSignal {
                        signum,
                        si_code: 1, // POLL_IN
                        si_pid: owner_pid,
                        si_uid: self.uid,
                        si_value: None,
                        si_sigsys: None,
                    });
                    self.futex.notify_signals();
                    self.event_bus.notify();
                    self.kicker.kick();
                } else if owner_pid > 0 && self.send_signal_to_child(owner_pid, signum) != 0 {
                    self.signals.queue_to_process(PendingSignal {
                        signum,
                        si_code: 1, // POLL_IN
                        si_pid: owner_pid,
                        si_uid: self.uid,
                        si_value: None,
                        si_sigsys: None,
                    });
                    self.futex.notify_signals();
                    self.event_bus.notify();
                    self.kicker.kick();
                }
            }
            if !stop_cont_sigchld.is_empty() || ctrl_changed {
                for (gpid, si_code) in stop_cont_sigchld {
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
                self.kicker.kick();
                self.cvar.notify_all();
            }
            if !newly_exited.is_empty() {
                for (gpid, _host_pid, wstatus, _pgid, _ut, _st) in newly_exited {
                    self.mark_child_exited(gpid, wstatus);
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
                self.kicker.kick();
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

    fn with_locked<T>(&self, f: impl FnOnce() -> T) -> T {
        let _g = self.inner.lock().unwrap();
        f()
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
        if let Some(child) = g.running.iter().find(|c| c.reader.guest_pid == target_pid) {
            if signum == 0 {
                return 0;
            }
            return match child.reader.send_signal(signum) {
                Ok(()) => 0,
                Err(e) => errno::neg(e),
            };
        }
        // An unreaped zombie child still exists in Linux (kill(zombie, 0/sig) returns 0).
        if g.exited.iter().any(|&(gp, _, _, _, _, _)| gp == target_pid) {
            return 0;
        }
        errno::neg(ESRCH)
    }

    fn send_signal_to_pgid(&self, target_pgid: u32, signum: u32) -> i64 {
        self.send_signal_to_pgid_except(target_pgid, signum, -1)
    }

    fn send_signal_to_pgid_except(&self, target_pgid: u32, signum: u32, skip_pid: i32) -> i64 {
        let g = self.inner.lock().unwrap();
        let mut matched = false;
        for child in &g.running {
            if child.pgid == target_pgid {
                matched = true;
                if signum != 0 && child.reader.guest_pid != skip_pid {
                    // Use `KVM_CCTRL_KILL_OWN_PGID` so children forward process-group
                    // signals recursively to grandchildren in the same process group (`kill02`).
                    let _ = child
                        .reader
                        .send_signal(KVM_CCTRL_KILL_OWN_PGID | (signum & 0xFF));
                }
            }
        }
        if matched || g.exited.iter().any(|&(_, _, _, pg, _, _)| pg == target_pgid) {
            0
        } else {
            errno::neg(ESRCH)
        }
    }

    fn set_child_pgid(&self, target_pid: i32, new_pgid: u32) {
        let mut g = self.inner.lock().unwrap();
        for ch in &mut g.running {
            if ch.reader.guest_pid == target_pid {
                ch.pgid = new_pgid;
                let _ = ch
                    .reader
                    .send_signal(KVM_CCTRL_PGID | (new_pgid & 0x00FF_FFFF));
                break;
            }
        }
        for (gp, pg) in &mut g.inproc_running {
            if *gp == target_pid {
                *pg = new_pgid;
            }
        }
    }

    fn has_child_pgid(&self, pgid: u32) -> bool {
        let mut g = self.inner.lock().unwrap();
        let mut ps = Vec::new();
        let mut af = Vec::new();
        let mut pk = Vec::new();
        let mut sc = Vec::new();
        let mut ae = Vec::new();
        for ch in &mut g.running {
            let _ = self.drain_child_ctrl_packets(ch, &mut ps, &mut af, &mut pk, &mut sc, &mut ae);
        }
        g.running.iter().any(|c| c.pgid == pgid)
            || g.inproc_running.iter().any(|&(_, pg)| pg == pgid)
            || g.exited.iter().any(|&(_, _, _, pg, _, _)| pg == pgid)
    }

    fn has_child_execed(&self, pid: i32) -> bool {
        let mut g = self.inner.lock().unwrap();
        let mut ps = Vec::new();
        let mut af = Vec::new();
        let mut pk = Vec::new();
        let mut sc = Vec::new();
        let mut ae = Vec::new();
        for ch in &mut g.running {
            if ch.reader.guest_pid == pid {
                let _ = self.drain_child_ctrl_packets(ch, &mut ps, &mut af, &mut pk, &mut sc, &mut ae);
                return ch.execed;
            }
        }
        false
    }

    fn child_proc_state(&self, pid: i32) -> Option<char> {
        let mut g = self.inner.lock().unwrap();
        let mut ps = Vec::new();
        let mut af = Vec::new();
        let mut pk = Vec::new();
        let mut sc = Vec::new();
        let mut ae = Vec::new();
        for ch in &mut g.running {
            if ch.reader.guest_pid == pid {
                let _ = self.drain_child_ctrl_packets(ch, &mut ps, &mut af, &mut pk, &mut sc, &mut ae);
                return Some(ch.proc_state);
            }
        }
        if g.exited.iter().any(|&(gp, _, _, _, _, _)| gp == pid) {
            return Some('Z');
        }
        None
    }

    fn record_pipe_write(&self, pipe_ino: u64) {
        let mut g = self.pipe_epoll_gen.lock().unwrap();
        let entry = g.entry(pipe_ino).or_insert((0, 0));
        entry.0 = entry.0.saturating_add(1);
    }

    fn try_claim_epoll_exclusive(&self, pipe_ino: u64) -> bool {
        let mut g = self.pipe_epoll_gen.lock().unwrap();
        let entry = g.entry(pipe_ino).or_insert((0, 0));
        if entry.0 == 0 {
            return false;
        }
        if entry.1 < entry.0 {
            entry.1 = entry.1.saturating_add(1);
            true
        } else {
            false
        }
    }

    fn ptrace_child(&self, request: u64, pid: i32, data: u64) -> Result<i64, i32> {
        let mut g = self.inner.lock().unwrap();
        let Some(ch) = g.running.iter_mut().find(|c| c.reader.guest_pid == pid) else {
            return Err(ESRCH);
        };
        match request {
            PTRACE_ATTACH | PTRACE_SEIZE => {
                if ch.ptraced {
                    return Err(EPERM);
                }
                ch.ptraced = true;
                let send_stop = u32::from(request == PTRACE_ATTACH);
                ch.reader
                    .send_signal(KVM_CCTRL_PTRACE_ATTACH | send_stop)?;
                Ok(0)
            }
            PTRACE_CONT | PTRACE_SYSCALL | PTRACE_SINGLESTEP => {
                if !ch.ptraced || !ch.is_currently_stopped {
                    return Err(ESRCH);
                }
                ch.stopped_sig = None;
                ch.is_currently_stopped = false;
                ch.reader
                    .send_signal(KVM_CCTRL_PTRACE_CONT | (data as u32 & 0xFF))?;
                Ok(0)
            }
            PTRACE_DETACH => {
                if !ch.ptraced {
                    return Err(ESRCH);
                }
                ch.ptraced = false;
                ch.stopped_sig = None;
                ch.is_currently_stopped = false;
                ch.reader
                    .send_signal(KVM_CCTRL_PTRACE_DETACH | (data as u32 & 0xFF))?;
                Ok(0)
            }
            PTRACE_KILL => {
                if !ch.ptraced {
                    return Err(ESRCH);
                }
                ch.stopped_sig = None;
                ch.is_currently_stopped = false;
                ch.reader.send_signal(SIGKILL)?;
                Ok(0)
            }
            PTRACE_SETOPTIONS => {
                if !ch.ptraced || !ch.is_currently_stopped {
                    return Err(ESRCH);
                }
                if (data & !0x001F_FFFF) != 0 {
                    return Err(EINVAL);
                }
                ch.ptrace_options = data;
                Ok(0)
            }
            PTRACE_INTERRUPT => {
                if !ch.ptraced {
                    return Err(ESRCH);
                }
                ch.reader.send_signal(SIGTRAP)?;
                Ok(0)
            }
            PTRACE_LISTEN => {
                if !ch.ptraced {
                    return Err(ESRCH);
                }
                Ok(0)
            }
            _ => Err(EIO),
        }
    }

    fn ptrace_read(&self, request: u64, pid: i32) -> Result<Vec<u8>, i32> {
        let g = self.inner.lock().unwrap();
        let Some(ch) = g.running.iter().find(|c| c.reader.guest_pid == pid) else {
            return Err(ESRCH);
        };
        if !ch.ptraced || !ch.is_currently_stopped {
            return Err(ESRCH);
        }
        match request {
            PTRACE_GETEVENTMSG => Ok(ch.ptrace_event_msg.to_le_bytes().to_vec()),
            PTRACE_GETSIGINFO => {
                let si = LinuxSigInfo {
                    si_signo: ch.last_stop_sig as i32,
                    si_errno: 0,
                    si_code: SI_USER,
                    si_pid: 0,
                    si_uid: 0,
                    si_status: 0,
                    si_addr: None,
                    si_value: None,
                    si_sigsys: None,
                };
                Ok(si.to_bytes().to_vec())
            }
            _ => Err(EIO),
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
        want_stopped: bool,
        want_continued: bool,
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
                .position(|&(gp, _, _, pg, _, _)| filter.matches(gp, pg))
            {
                if nowait {
                    let (gpid, _, wstatus, _, _, _) = g.exited[pos];
                    self.mark_child_exited(gpid, wstatus);
                    return Ok(Some((gpid, wstatus)));
                }
                let (gpid, host_pid, wstatus, _, ut, st) = g.exited.remove(pos);
                self.child_utime_ticks.fetch_add(ut, Ordering::AcqRel);
                self.child_stime_ticks.fetch_add(st, Ordering::AcqRel);
                self.mark_child_exited(gpid, wstatus);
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
                .any(|c| filter.matches(c.reader.guest_pid, c.pgid))
                || g.inproc_running
                    .iter()
                    .any(|&(gp, pg)| filter.matches(gp, pg))
                || g.adopted_running
                    .iter()
                    .any(|&(gp, pg)| filter.matches(gp, pg));
            if !has_matching_running {
                return Err(ECHILD);
            }

            // 2. Drain any pending control packets (PTRACE_TRACEME / STOP / CONT / ADOPT) on matching children
            // before checking stop/continued/exited status so stop notifications never race.
            let mut parent_sigs = Vec::new();
            let mut async_fwds = Vec::new();
            let mut pgid_kills = Vec::new();
            let mut sc_sigchld = Vec::new();
            let mut ae = Vec::new();
            for ch in &mut g.running {
                if filter.matches(ch.reader.guest_pid, ch.pgid) {
                    let _ = self.drain_child_ctrl_packets(
                        ch,
                        &mut parent_sigs,
                        &mut async_fwds,
                        &mut pgid_kills,
                        &mut sc_sigchld,
                        &mut ae,
                    );
                }
            }
            let _ = self.drain_relay_readers(&mut g, &mut ae);
            let mut adopted_exited = Vec::new();
            let _ = self.apply_adopted_events(&mut g, &mut ae, &mut adopted_exited);
            for item in adopted_exited {
                self.mark_child_exited(item.0, item.2);
                let sig = item.2 & 0x7F;
                let si_code = if sig == 0 { CLD_EXITED } else { CLD_KILLED };
                self.signals.queue_to_process(PendingSignal {
                    signum: SIGCHLD,
                    si_code,
                    si_pid: item.0,
                    si_uid: self.uid,
                    si_value: None,
                    si_sigsys: None,
                });
                g.exited.push(item);
            }
            if g.exited
                .iter()
                .any(|&(gp, _, _, pg, _, _)| filter.matches(gp, pg))
            {
                continue;
            }
            for (signum, si_code, si_pid, si_value) in parent_sigs {
                self.signals.queue_to_process(PendingSignal {
                    signum,
                    si_code,
                    si_pid,
                    si_uid: self.uid,
                    si_value,
                    si_sigsys: None,
                });
            }

            if let Some(ch) = g.running.iter_mut().find(|c| {
                c.stopped_sig.is_some()
                    && (want_stopped || c.ptraced)
                    && filter.matches(c.reader.guest_pid, c.pgid)
            }) {
                let sig = ch.stopped_sig.unwrap();
                if !nowait {
                    ch.stopped_sig = None;
                }
                return Ok(Some((ch.reader.guest_pid, ((sig & 0xFF) << 8) | 0x7F)));
            }
            if want_continued {
                if let Some(ch) = g
                    .running
                    .iter_mut()
                    .find(|c| c.continued && filter.matches(c.reader.guest_pid, c.pgid))
                {
                    if !nowait {
                        ch.continued = false;
                    }
                    return Ok(Some((ch.reader.guest_pid, 0xFFFF)));
                }
            }

            // 3. Poll matching running children directly in case one exited before the watcher ticked.
            let mut idx = 0usize;
            while idx < g.running.len() {
                if !filter.matches(g.running[idx].reader.guest_pid, g.running[idx].pgid) {
                    idx += 1;
                    continue;
                }
                match g.running[idx].reader.try_read_status() {
                    Ok(Some((gpid, wstatus))) => {
                        let mut ps2 = Vec::new();
                        let mut af2 = Vec::new();
                        let mut pk2 = Vec::new();
                        let mut sc2 = Vec::new();
                        let mut ae2 = Vec::new();
                        let _ = self.drain_child_ctrl_packets(
                            &mut g.running[idx],
                            &mut ps2,
                            &mut af2,
                            &mut pk2,
                            &mut sc2,
                            &mut ae2,
                        );
                        let actual_gpid = if gpid == 0 {
                            g.running[idx].reader.guest_pid
                        } else {
                            gpid
                        };
                        let removed = g.running.remove(idx);
                        let mut adopt_ex = Vec::new();
                        let _ = self.apply_adopted_events(&mut g, &mut ae2, &mut adopt_ex);
                        for item in adopt_ex {
                            self.mark_child_exited(item.0, item.2);
                            g.exited.push(item);
                        }
                        let keep_relay = !g.adopted_running.is_empty();
                        let host_pid = if keep_relay {
                            0
                        } else {
                            removed.reader.host_pid
                        };
                        if keep_relay {
                            g.relay_readers.push(removed.reader);
                        }
                        self.mark_child_exited(actual_gpid, wstatus);
                        if nowait {
                            g.exited.push((
                                actual_gpid,
                                host_pid,
                                wstatus,
                                removed.pgid,
                                removed.utime_ticks,
                                removed.stime_ticks,
                            ));
                            return Ok(Some((actual_gpid, wstatus)));
                        }
                        self.child_utime_ticks
                            .fetch_add(removed.utime_ticks, Ordering::AcqRel);
                        self.child_stime_ticks
                            .fetch_add(removed.stime_ticks, Ordering::AcqRel);
                        self.known_children.lock().unwrap().remove(&actual_gpid);
                        self.known_child_host_pids
                            .lock()
                            .unwrap()
                            .remove(&actual_gpid);
                        if host_pid > 0 {
                            g.pending_reap_pids.push(host_pid);
                            reap_host_pids_nonblocking(&mut g.pending_reap_pids);
                        }
                        return Ok(Some((actual_gpid, wstatus)));
                    }
                    Ok(None) => {
                        idx += 1;
                    }
                    Err(_) => {
                        let removed = g.running.remove(idx);
                        let gpid = removed.reader.guest_pid;
                        self.mark_child_exited(gpid, 9);
                        if nowait {
                            g.exited.push((
                                gpid,
                                removed.reader.host_pid,
                                9,
                                removed.pgid,
                                removed.utime_ticks,
                                removed.stime_ticks,
                            ));
                            return Ok(Some((gpid, 9)));
                        }
                        self.child_utime_ticks
                            .fetch_add(removed.utime_ticks, Ordering::AcqRel);
                        self.child_stime_ticks
                            .fetch_add(removed.stime_ticks, Ordering::AcqRel);
                        self.known_children.lock().unwrap().remove(&gpid);
                        self.known_child_host_pids.lock().unwrap().remove(&gpid);
                        g.pending_reap_pids.push(removed.reader.host_pid);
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

struct KvmProcessHooks {
    children: Arc<SharedChildrenState>,
    parent_sig_tx: Option<Arc<ParentSignalSender>>,
    self_pid: i32,
    self_ppid: Arc<AtomicU32>,
    self_pgid: Arc<AtomicU32>,
    parent_ns_pid: i32,
    epoll_claim_ack: Arc<(Mutex<Option<bool>>, Condvar)>,
}

impl ProcessControlHooks for KvmProcessHooks {
    fn on_setpgid(&self, target_pid: i32, new_pgid: u32) {
        if target_pid == self.self_pid || target_pid == 0 {
            self.self_pgid.store(new_pgid, Ordering::Release);
            if let Some(ref tx) = self.parent_sig_tx {
                let _ = tx.send_signal(KVM_PCTRL_PGID, new_pgid as i32, self.parent_ns_pid, None);
            }
        } else {
            self.children.set_child_pgid(target_pid, new_pgid);
        }
    }

    fn effective_ppid(&self) -> Option<u32> {
        Some(self.self_ppid.load(Ordering::Acquire))
    }

    fn effective_pgid(&self) -> Option<u32> {
        Some(self.self_pgid.load(Ordering::Acquire))
    }

    fn has_child_pgid(&self, pgid: u32) -> bool {
        self.children.has_child_pgid(pgid)
    }

    fn has_child_execed(&self, pid: i32) -> bool {
        self.children.has_child_execed(pid)
    }

    fn on_proc_state(&self, state: char) {
        if let Some(ref tx) = self.parent_sig_tx {
            let _ = tx.send_signal(
                KVM_PCTRL_STATE | (state as u32 & 0xFF),
                0,
                self.parent_ns_pid,
                None,
            );
        }
    }

    fn child_proc_state(&self, pid: i32) -> Option<char> {
        self.children.child_proc_state(pid)
    }

    fn on_shm_nattch_change(&self, shmid: i32, delta: i32) {
        if let Some(ref tx) = self.parent_sig_tx {
            let _ = tx.send_signal(KVM_PCTRL_SHM_NATTCH, delta, shmid, None);
        }
    }

    fn on_ptrace_traceme(&self) {
        if let Some(ref tx) = self.parent_sig_tx {
            let _ = tx.send_signal(KVM_PCTRL_TRACEME, 0, self.parent_ns_pid, None);
        }
    }

    fn on_ptrace_child(
        &self,
        request: u64,
        pid: i32,
        _addr: u64,
        data: u64,
    ) -> Result<i64, i32> {
        self.children.ptrace_child(request, pid, data)
    }

    fn on_ptrace_read(
        &self,
        request: u64,
        pid: i32,
        _addr: u64,
        _len: usize,
    ) -> Result<Vec<u8>, i32> {
        self.children.ptrace_read(request, pid)
    }

    fn on_async_io_signal(&self, owner_pid: i32, owner_type: i32, signum: u32) {
        if owner_type == 2 || owner_pid < 0 {
            let pgrp = owner_pid.unsigned_abs();
            let _ = self.children.send_signal_to_pgid(pgrp, signum);
            if let Some(ref tx) = self.parent_sig_tx {
                let _ = tx.send_signal(KVM_PCTRL_ASYNC | (signum & 0xFF), owner_type, owner_pid, None);
            }
        } else if owner_pid > 0 && self.children.send_signal_to_child(owner_pid, signum) != 0 {
            if let Some(ref tx) = self.parent_sig_tx {
                let _ = tx.send_signal(KVM_PCTRL_ASYNC | (signum & 0xFF), owner_type, owner_pid, None);
            }
        }
    }

    fn on_pipe_write(&self, pipe_ino: u64) {
        self.children.record_pipe_write(pipe_ino);
        if let Some(ref tx) = self.parent_sig_tx {
            let _ = tx.send_signal(KVM_PCTRL_PIPE_WRITE, 0, self.parent_ns_pid, Some(pipe_ino));
        }
    }

    fn try_claim_epoll_exclusive(&self, pipe_ino: u64) -> Option<bool> {
        if let Some(ref tx) = self.parent_sig_tx {
            let (lock, cv) = &*self.epoll_claim_ack;
            {
                let mut g = lock.lock().unwrap();
                *g = None;
            }
            if tx
                .send_signal(KVM_PCTRL_EPOLL_CLAIM, 0, self.parent_ns_pid, Some(pipe_ino))
                .is_err()
            {
                return None;
            }
            let mut g = lock.lock().unwrap();
            let deadline = Instant::now() + Duration::from_millis(80);
            while g.is_none() {
                let now = Instant::now();
                if now >= deadline {
                    break;
                }
                let (ng, _) = cv.wait_timeout(g, deadline - now).unwrap();
                g = ng;
            }
            return g.take();
        }
        Some(self.children.try_claim_epoll_exclusive(pipe_ino))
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
    let want_stopped = (req.options & WUNTRACED) != 0;
    let want_continued = (req.options & WCONTINUED) != 0;
    let filter = if req.pid > 0 {
        WaitFilter::Pid(req.pid)
    } else if req.pid == 0 {
        WaitFilter::Pgid(kernel.config.pgid)
    } else if req.pid == -1 {
        WaitFilter::Any
    } else {
        WaitFilter::Pgid((-req.pid) as u32)
    };
    match shared_children.wait_for_child(
        filter,
        want_stopped,
        want_continued,
        nonblocking,
        false,
        || kernel.futex.is_exiting(),
    ) {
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
    let want_stopped = (req.options & hypercage_abi::syscall::WSTOPPED) != 0;
    let want_continued = (req.options & WCONTINUED) != 0;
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
    match shared_children.wait_for_child(
        filter,
        want_stopped,
        want_continued,
        nonblocking,
        nowait,
        || kernel.futex.is_exiting(),
    ) {
        Ok(Some((gpid, wstatus))) => {
            if req.infop != 0 {
                let sig = wstatus & 0x7F;
                let (si_code, si_status) = if wstatus == 0xFFFF {
                    (CLD_CONTINUED, SIGCONT as i32)
                } else if (wstatus & 0xFF) == 0x7F {
                    (CLD_STOPPED, (wstatus >> 8) & 0xFF)
                } else if sig == 0 {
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
    is_inproc_waitable_child: bool,
    req: KillRequest,
) -> i64 {
    if req.pid == i32::MIN {
        return errno::neg(ESRCH);
    }
    if req.pid == 1 && kernel.config.pid != 1 {
        return errno::neg(EPERM);
    }
    let live_pgid = kernel
        .process_hooks
        .as_ref()
        .and_then(|h| h.effective_pgid())
        .unwrap_or(kernel.config.pgid);
    if req.pid > 0 {
        if req.pid == kernel.config.ppid as i32 {
            if is_inproc_waitable_child {
                if req.signum != 0 {
                    // Target the parent thread directly so a CLONE_VM|CLONE_SIGHAND child
                    // signalling its parent (`clone02`) never steals its own signal.
                    let sig = PendingSignal {
                        signum: req.signum,
                        si_code: req.si_code,
                        si_pid: kernel.config.pid as i32,
                        si_uid: kernel.config.uid,
                        si_value: req.si_value,
                        si_sigsys: None,
                    };
                    if shared_children
                        .signals
                        .queue_to_thread(kernel.config.ppid, sig)
                        .is_err()
                    {
                        shared_children.signals.queue_to_process(sig);
                    }
                    shared_children.futex.notify_signals();
                    shared_children.event_bus.notify();
                    shared_children.kicker.kick();
                }
                return 0;
            }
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
            live_pgid
        } else {
            (-req.pid) as u32
        };
        let mut delivered = false;
        let sender_pid = if kernel.parent_ns_pid > 0 {
            kernel.parent_ns_pid
        } else {
            kernel.config.pid as i32
        };
        if target_pgid == live_pgid {
            delivered = true;
            if req.signum != 0 {
                kernel.signals.queue_to_process(PendingSignal {
                    signum: req.signum,
                    si_code: req.si_code,
                    si_pid: kernel.config.pid as i32,
                    si_uid: kernel.config.uid,
                    si_value: req.si_value,
                    si_sigsys: None,
                });
                kernel.futex.notify_signals();
                kernel.fs.event_bus().notify();
            }
        }
        if let Some(tx) = parent_sig_tx {
            let _ = tx.send_signal(
                KVM_PCTRL_KILL_PGID | (req.signum & 0xFF),
                target_pgid as i32,
                sender_pid,
                None,
            );
            if target_pgid != live_pgid {
                delivered = true;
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
    kicker: KvmVcpuKicker,
    epoll_claim_ack: Arc<(Mutex<Option<bool>>, Condvar)>,
    self_pgid: Arc<AtomicU32>,
    self_ppid: Arc<AtomicU32>,
    children: Arc<SharedChildrenState>,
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
                Ok(Some(word)) => {
                    let tag = word & KVM_CCTRL_MASK;
                    if tag != 0 {
                        let arg = word & 0xFF;
                        match tag {
                            KVM_CCTRL_PTRACE_ATTACH => {
                                signals.set_ptrace_traced(true);
                                if arg != 0 {
                                    signals.queue_to_process(PendingSignal {
                                        signum: SIGSTOP,
                                        si_code: SI_USER,
                                        si_pid: ppid,
                                        si_uid: uid,
                                        si_value: None,
                                        si_sigsys: None,
                                    });
                                    futex.notify_signals();
                                    bus.notify();
                                    kicker.kick();
                                }
                            }
                            KVM_CCTRL_PTRACE_CONT => {
                                signals.ptrace_continue(arg);
                                futex.notify_signals();
                                bus.notify();
                                kicker.kick();
                            }
                            KVM_CCTRL_PTRACE_DETACH => {
                                signals.set_ptrace_traced(false);
                                if arg != 0 {
                                    signals.queue_to_process(PendingSignal {
                                        signum: arg,
                                        si_code: SI_USER,
                                        si_pid: ppid,
                                        si_uid: uid,
                                        si_value: None,
                                        si_sigsys: None,
                                    });
                                }
                                futex.notify_signals();
                                bus.notify();
                                kicker.kick();
                            }
                            KVM_CCTRL_EPOLL_REPLY => {
                                let (lock, cv) = &*epoll_claim_ack;
                                *lock.lock().unwrap() = Some(arg != 0);
                                cv.notify_all();
                            }
                            KVM_CCTRL_PGID => {
                                let new_pgid = word & 0x00FF_FFFF;
                                if new_pgid > 0 {
                                    self_pgid.store(new_pgid, Ordering::Release);
                                }
                            }
                            KVM_CCTRL_REPARENT => {
                                let new_ppid = word & 0x00FF_FFFF;
                                if new_ppid > 0 {
                                    self_ppid.store(new_ppid, Ordering::Release);
                                }
                            }
                            KVM_CCTRL_KILL_OWN_PGID => {
                                let sig = word & 0xFF;
                                let cur_pgid = self_pgid.load(Ordering::Acquire);
                                let _ = children.send_signal_to_pgid(cur_pgid, sig);
                                if sig == SIGKILL {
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
                                    kicker.kick();
                                    return;
                                }
                                if sig != 0 {
                                    signals.queue_to_process(PendingSignal {
                                        signum: sig,
                                        si_code: SI_USER,
                                        si_pid: ppid,
                                        si_uid: uid,
                                        si_value: None,
                                        si_sigsys: None,
                                    });
                                    futex.notify_signals();
                                    bus.notify();
                                    kicker.kick();
                                }
                            }
                            _ => {}
                        }
                        continue;
                    }
                    let signum = word;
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
                        signals.queue_to_process(PendingSignal {
                            signum: SIGKILL,
                            si_code: SI_USER,
                            si_pid: ppid,
                            si_uid: uid,
                            si_value: None,
                            si_sigsys: None,
                        });
                        futex.wake_all_for_exit();
                        bus.notify();
                        kicker.kick();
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
                    kicker.kick();
                }
                Ok(None) => {}
                Err(_) => return,
            }
        })
        .ok()
}

enum KvmVforkOutcome {
    Exited,
    HandoffExec(
        hypercage_abi::structs::GuestRegs,
        hypercage_kernel::JailedFs,
        u64,
    ),
}

#[allow(clippy::too_many_arguments)]
fn spawn_guest_thread<R: PrivilegeRatchet + Send + 'static>(
    parent_vcpu: &KvmVcpu,
    parent_kernel: &GuestKernel<R>,
    req: &CloneThreadRequest,
    worker_handles: &Arc<Mutex<Vec<JoinHandle<()>>>>,
    shared_children: &Arc<SharedChildrenState>,
    parent_sig_tx: Option<Arc<ParentSignalSender>>,
    vvar_addr: u64,
    vfork_gate: Option<Arc<(Mutex<Option<KvmVforkOutcome>>, Condvar)>>,
) -> Result<Option<JoinHandle<()>>, i32> {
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
        parent_kernel.clone_for_waitable_vm_child(
            gpid,
            clear_ctid,
            req.clone_fs,
            req.clone_files,
            req.clone_sighand,
            child_ratchet,
        )
    } else {
        parent_kernel.clone_for_thread(req.child_tid, clear_ctid, child_ratchet)
    };
    child_vcpu
        .enter_ring3_with_regs(&req.child_regs)
        .map_err(|_| {
            if let Some(gpid) = waitable_pid {
                shared_children.finish_inproc_child(gpid, 1 << 8);
            }
            if let Some(ref gate) = vfork_gate {
                *gate.0.lock().unwrap() = Some(KvmVforkOutcome::Exited);
                gate.1.notify_all();
            }
            hypercage_abi::errno::EINVAL
        })?;

    let handles_bg = Arc::clone(worker_handles);
    let children_bg = Arc::clone(shared_children);
    let gate_bg = vfork_gate.clone();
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
                gate_bg,
            );
        })
        .map_err(|_| {
            if let Some(gpid) = waitable_pid {
                shared_children.finish_inproc_child(gpid, 1 << 8);
            }
            if let Some(ref gate) = vfork_gate {
                *gate.0.lock().unwrap() = Some(KvmVforkOutcome::Exited);
                gate.1.notify_all();
            }
            hypercage_abi::errno::EAGAIN
        })?;
    if vfork_gate.is_some() {
        Ok(Some(handle))
    } else {
        worker_handles.lock().unwrap().push(handle);
        Ok(None)
    }
}

#[allow(clippy::too_many_arguments)]
fn run_worker_vcpu_loop<R: PrivilegeRatchet + Send + 'static>(
    mut vcpu: KvmVcpu,
    mut kernel: GuestKernel<R>,
    worker_handles: Arc<Mutex<Vec<JoinHandle<()>>>>,
    shared_children: Arc<SharedChildrenState>,
    parent_sig_tx: Option<Arc<ParentSignalSender>>,
    vvar_addr: u64,
    waitable_pid: Option<i32>,
    vfork_gate: Option<Arc<(Mutex<Option<KvmVforkOutcome>>, Condvar)>>,
) {
    let finish_if_waitable = |kernel: &mut GuestKernel<R>, vcpu: &mut KvmVcpu, wstatus: i32| {
        // Unregister thread BEFORE waking parent's wait4 so `/proc/self/task` immediately
        // reflects single-threaded `st_nlink == 3` with zero race!
        kernel.handle_thread_exit(vcpu);
        if let Some(gpid) = waitable_pid {
            shared_children.finish_inproc_child(gpid, wstatus);
        }
        if let Some(ref gate) = vfork_gate {
            let mut g = gate.0.lock().unwrap();
            if g.is_none() {
                *g = Some(KvmVforkOutcome::Exited);
                gate.1.notify_all();
            }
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
                        if regs.rax == hypercage_abi::syscall::SYS_PRCTL {
                            let tsd = kernel.tsc_mode.load(Ordering::Acquire) == 2;
                            vcpu.set_tsc_sigsegv_mode(tsd);
                            vcpu.set_vvar_tsc_valid(vvar_addr, !tsd);
                        }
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
                        match kernel.try_deliver_async_interrupt_signal(&mut vcpu, &restored) {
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
                        let sub_vfork_gate = if req.clone_vfork {
                            Some(Arc::new((Mutex::new(None), Condvar::new())))
                        } else {
                            None
                        };
                        match spawn_guest_thread(
                            &vcpu,
                            &kernel,
                            &req,
                            &worker_handles,
                            &shared_children,
                            parent_sig_tx.clone(),
                            vvar_addr,
                            sub_vfork_gate.clone(),
                        ) {
                            Ok(vfork_handle) => {
                                let mut handoff_exec: Option<(
                                    hypercage_abi::structs::GuestRegs,
                                    hypercage_kernel::JailedFs,
                                    u64,
                                )> = None;
                                let mut vfork_finished = false;
                                if let Some(ref gate) = sub_vfork_gate {
                                    let deadline = Instant::now() + Duration::from_secs(10);
                                    let mut g = gate.0.lock().unwrap();
                                    while g.is_none()
                                        && !kernel.is_timed_out()
                                        && !kernel.futex.is_exiting()
                                    {
                                        let now = Instant::now();
                                        if now >= deadline {
                                            break;
                                        }
                                        let (ng, _) = gate
                                            .1
                                            .wait_timeout(
                                                g,
                                                (deadline - now).min(Duration::from_millis(20)),
                                            )
                                            .unwrap();
                                        g = ng;
                                    }
                                    match g.take() {
                                        Some(KvmVforkOutcome::HandoffExec(er, hfs, hfsb)) => {
                                            vfork_finished = true;
                                            handoff_exec = Some((er, hfs, hfsb));
                                        }
                                        Some(KvmVforkOutcome::Exited) => {
                                            vfork_finished = true;
                                        }
                                        None => {}
                                    }
                                }
                                // Wait for the vfork worker thread to completely exit and release
                                // all Rust mutexes / allocator locks BEFORE calling `fork()`!
                                if let Some(vh) = vfork_handle {
                                    if vfork_finished {
                                        let _ = vh.join();
                                    } else {
                                        worker_handles.lock().unwrap().push(vh);
                                    }
                                }
                                if let Some((exec_regs, handoff_fs, handoff_fs_base)) =
                                    handoff_exec
                                {
                                    let gpid =
                                        req.waitable_child_pid.unwrap_or(req.child_tid as i32);
                                    let fork_res = shared_children.with_locked(|| {
                                        kernel.fs.with_fork_quiesce(|| {
                                            kernel.vma.with_locked(|| {
                                                vcpu.with_pt_locked(|| {
                                                    kernel.signals.with_actions_locked(|| {
                                                        fork_child_process(gpid)
                                                    })
                                                })
                                            })
                                        })
                                    });
                                    match fork_res {
                                        Ok(ForkOutcome::Parent(reader)) => {
                                            drop(handoff_fs);
                                            shared_children.push_child(reader, kernel.config.pgid);
                                            if vcpu.complete_syscall(i64::from(gpid)).is_err() {
                                                kernel.handle_thread_exit(&mut vcpu);
                                                return;
                                            }
                                        }
                                        Ok(ForkOutcome::Child(
                                            writer,
                                            sig_rx,
                                            child_parent_sig_tx,
                                        )) => {
                                            kernel.fs = handoff_fs;
                                            let snap = vcpu.snapshot_user_memory();
                                            let ro_copy = vcpu.ro_shared_copy();
                                            let mut child_vm = match vcpu.fork_child_vm(KvmConfig {
                                                ram_size: snap.ram_size,
                                                ro_shared_region: ro_copy,
                                            }) {
                                                Ok(v) => v,
                                                Err(_) => {
                                                    writer.notify_exit_and_close(gpid, 9);
                                                    exit_child_process_now(1);
                                                }
                                            };
                                            if child_vm.restore_user_memory(&snap).is_err() {
                                                writer.notify_exit_and_close(gpid, 9);
                                                exit_child_process_now(1);
                                            }
                                            let _ = child_vm.set_fs_base(handoff_fs_base);
                                            kernel.vma.rebind_shared_mappings(&mut child_vm);
                                            std::mem::forget(worker_handles);
                                            std::mem::forget(shared_children);
                                            std::mem::forget(vcpu);
                                            let handoff_fork_req = hypercage_kernel::ForkRequest {
                                                child_guest_pid: gpid,
                                                child_regs: exec_regs,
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
                                            kernel.become_fork_child(&handoff_fork_req);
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
                                            if kernel.tsc_mode.load(Ordering::Acquire) == 2 {
                                                child_vm.set_tsc_sigsegv_mode(true);
                                                child_vm.set_vvar_tsc_valid(vvar_addr, false);
                                            }
                                            if child_vm.enter_ring3_with_regs(&exec_regs).is_err() {
                                                writer.notify_exit_and_close(
                                                    kernel.parent_ns_pid,
                                                    9,
                                                );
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
                                } else if vcpu.complete_syscall(i64::from(req.child_tid)).is_err() {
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
                            waitable_pid.is_some(),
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
                        let fork_res = shared_children.with_locked(|| {
                            kernel.fs.with_fork_quiesce(|| {
                                kernel.vma.with_locked(|| {
                                    vcpu.with_pt_locked(|| {
                                        kernel.signals.with_actions_locked(|| {
                                            fork_child_process(req.child_guest_pid)
                                        })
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
                                if req.pidfd_ptr != 0 {
                                    let flag = kernel
                                        .known_children
                                        .lock()
                                        .unwrap()
                                        .get(&req.child_guest_pid)
                                        .cloned()
                                        .unwrap_or_else(|| Arc::new(AtomicBool::new(false)));
                                    if let Ok(pfd) =
                                        kernel.fs.pidfd_open(req.child_guest_pid, 0, flag)
                                    {
                                        let _ = vcpu.write_u32(req.pidfd_ptr, pfd as u32);
                                    }
                                }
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
                    SyscallOutcome::Execve(exec_req) => {
                        if let (Some(gpid), Some(ref gate)) = (waitable_pid, &vfork_gate) {
                            if exec_req.inline_elf.is_none()
                                && std::fs::metadata(&exec_req.host_path).is_err()
                            {
                                if vcpu.complete_syscall(errno::neg(ENOENT)).is_err() {
                                    finish_if_waitable(&mut kernel, &mut vcpu, 1 << 8);
                                    return;
                                }
                                continue;
                            }
                            let mut handoff_regs = regs;
                            let syscall_rip = regs.rcx.saturating_sub(2);
                            handoff_regs.rip = syscall_rip;
                            handoff_regs.rcx = syscall_rip;
                            let handoff_fs = kernel.fs.clone();
                            let handoff_fs_base = vcpu.fs_base();
                            shared_children.remove_inproc_child(gpid);
                            kernel.handle_thread_exit(&mut vcpu);
                            *gate.0.lock().unwrap() = Some(KvmVforkOutcome::HandoffExec(
                                handoff_regs,
                                handoff_fs,
                                handoff_fs_base,
                            ));
                            gate.1.notify_all();
                            return;
                        }
                        if vcpu.complete_syscall(errno::neg(ENOSYS)).is_err() {
                            finish_if_waitable(&mut kernel, &mut vcpu, 1 << 8);
                            return;
                        }
                    }
                    SyscallOutcome::SigReturnAarch64(_) => {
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
                if vector == 14 && kernel.vma.handle_shared_file_fault(&mut vcpu, cr2, error_code) {
                    if vcpu.resume_from_sigreturn(&regs).is_err() {
                        kernel.handle_thread_exit(&mut vcpu);
                        return;
                    }
                    continue;
                }
                let rlim_stack = kernel.rlimits.lock().unwrap()
                    [hypercage_abi::syscall::RLIMIT_STACK as usize]
                    .rlim_cur;
                if vector == 14
                    && kernel
                        .vma
                        .handle_growsdown_fault(&mut vcpu, cr2, rlim_stack)
                {
                    if vcpu.resume_from_sigreturn(&regs).is_err() {
                        kernel.handle_thread_exit(&mut vcpu);
                        return;
                    }
                    continue;
                }
                let fault_cr2 = if vector == 13 { 0 } else { cr2 };
                if let Ok(Some(SignalDelivery::InvokeHandler { handler_regs, .. })) =
                    kernel.try_deliver_fault_signal(&mut vcpu, vector, fault_cr2, error_code, &regs)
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
                if waitable_pid.is_some() {
                    finish_if_waitable(&mut kernel, &mut vcpu, fault_sig);
                    return;
                }
                kernel.signal_process_exit_signal(fault_sig);
                kernel.handle_thread_exit(&mut vcpu);
                return;
            }
            Ok(VmExit::Interrupt(regs)) => {
                match kernel.try_deliver_async_interrupt_signal(&mut vcpu, &regs) {
                    Ok(Some(SignalDelivery::InvokeHandler { handler_regs, .. })) => {
                        if vcpu.enter_ring3_with_regs(&handler_regs).is_err() {
                            finish_if_waitable(&mut kernel, &mut vcpu, 11);
                            return;
                        }
                    }
                    Ok(Some(SignalDelivery::Terminate(code))) => {
                        let sig = code - 128;
                        if waitable_pid.is_some() {
                            finish_if_waitable(
                                &mut kernel,
                                &mut vcpu,
                                if sig > 0 && sig <= 64 { sig } else { (code & 0xFF) << 8 },
                            );
                            return;
                        }
                        if sig > 0 && sig <= 64 {
                            kernel.signal_process_exit_signal(sig);
                        } else {
                            kernel.signal_process_exit(code);
                        }
                        kernel.handle_thread_exit(&mut vcpu);
                        return;
                    }
                    _ => {
                        if vcpu.resume_from_sigreturn(&regs).is_err() {
                            finish_if_waitable(&mut kernel, &mut vcpu, 11);
                            return;
                        }
                    }
                }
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
    let mut self_pgid = Arc::new(AtomicU32::new(kernel.config.pgid));
    let mut self_ppid = Arc::new(AtomicU32::new(kernel.config.ppid));
    let mut shared_children = SharedChildrenState::new(
        Arc::clone(&kernel.signals),
        Arc::clone(&kernel.futex),
        kernel.fs.event_bus(),
        Arc::clone(&kernel.known_children),
        Arc::clone(&kernel.known_child_host_pids),
        Arc::clone(&kernel.known_child_wstatus),
        Arc::clone(&kernel.sysvipc),
        Arc::clone(&kernel.child_utime_ticks),
        Arc::clone(&kernel.child_stime_ticks),
        Arc::clone(&self_pgid),
        vm.kicker(),
        kernel.config.uid,
    );
    let mut epoll_claim_ack: Arc<(Mutex<Option<bool>>, Condvar)> =
        Arc::new((Mutex::new(None), Condvar::new()));
    kernel.process_hooks = Some(Arc::new(KvmProcessHooks {
        children: Arc::clone(&shared_children),
        parent_sig_tx: parent_sig_tx.clone(),
        self_pid: kernel.config.pid as i32,
        self_ppid: Arc::clone(&self_ppid),
        self_pgid: Arc::clone(&self_pgid),
        parent_ns_pid: kernel.parent_ns_pid,
        epoll_claim_ack: Arc::clone(&epoll_claim_ack),
    }));
    {
        let k = vm.kicker();
        kernel.alarm.set_kicker(Arc::new(move || k.kick()));
    }
    let mut worker_handles: Arc<Mutex<Vec<JoinHandle<()>>>> = Arc::new(Mutex::new(Vec::new()));
    let mut sig_rx_handle: Option<JoinHandle<()>> = initial_signal_rx.and_then(|rx| {
        spawn_child_signal_receiver(
            rx,
            kernel,
            vm.kicker(),
            Arc::clone(&epoll_claim_ack),
            Arc::clone(&self_pgid),
            Arc::clone(&self_ppid),
            Arc::clone(&shared_children),
        )
    });

    let exit_parent_sig_tx: std::cell::RefCell<Option<Arc<ParentSignalSender>>> =
        std::cell::RefCell::new(parent_sig_tx.clone());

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
        let relay_children = if parent_status_writer.is_some() {
            let ptx = exit_parent_sig_tx.borrow();
            shared_children.prepare_exit_adoptions(kernel.ancestor_subreaper_pid, ptx.as_ref())
        } else {
            Vec::new()
        };
        shared_children.shutdown();
        kernel.flush_shared_mappings(vm);
        kernel.fs.flush_stdio();
        kernel.fs.shutdown_all_io_urings();
        if let Some(writer) = parent_status_writer.take() {
            // Report remaining SysV SHM detaches and accumulated CPU ticks to parent before exit.
            if let Some(ref hooks) = kernel.process_hooks {
                for shmid in kernel.sysvipc.shm_attached_ids() {
                    hooks.on_shm_nattch_change(shmid, -1);
                }
            }
            if let Some(ref tx) = *exit_parent_sig_tx.borrow() {
                let ticks = (kernel.start_instant.elapsed().as_millis() / 10) as u64;
                let stime = (kernel.stats.total_syscalls / 500).min(ticks);
                let utime = ticks.saturating_sub(stime).max(u64::from(ticks > 0));
                let tot_u = utime
                    .saturating_add(kernel.child_utime_ticks.load(Ordering::Acquire))
                    .min(i32::MAX as u64) as i32;
                let tot_s = stime
                    .saturating_add(kernel.child_stime_ticks.load(Ordering::Acquire))
                    .min(i32::MAX as u64) as i32;
                let _ = tx.send_signal(KVM_PCTRL_TIMES, tot_s, tot_u, None);
            }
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
            if !relay_children.is_empty() {
                // Allow reparented grandchildren to process `KVM_CCTRL_REPARENT` before
                // the subreaper parent wakes them upon observing our exit.
                std::thread::sleep(Duration::from_millis(10));
            }
            writer.notify_exit_and_close(kernel.parent_ns_pid, wstatus);
            // If we have `CLONE_PARENT` or subreaper-adopted grandchildren still running,
            // relay their exit status up to the parent before terminating this host process.
            if !relay_children.is_empty() {
                if let Some(ref tx) = *exit_parent_sig_tx.borrow() {
                    let mut pending = relay_children;
                    let deadline = Instant::now() + Duration::from_secs(10);
                    while !pending.is_empty() && Instant::now() < deadline {
                        if tx.send_signal(0, 0, 0, None).is_err() {
                            break;
                        }
                        let mut idx = 0usize;
                        while idx < pending.len() {
                            match pending[idx].try_read_status() {
                                Ok(Some((gpid, child_ws))) => {
                                    let r = pending.remove(idx);
                                    let actual = if gpid == 0 { r.guest_pid } else { gpid };
                                    let _ = tx.send_signal(
                                        KVM_PCTRL_ADOPT_EXITED,
                                        child_ws,
                                        actual,
                                        None,
                                    );
                                }
                                Ok(None) => idx += 1,
                                Err(_) => {
                                    let r = pending.remove(idx);
                                    let _ = tx.send_signal(
                                        KVM_PCTRL_ADOPT_EXITED,
                                        9,
                                        r.guest_pid,
                                        None,
                                    );
                                }
                            }
                        }
                        if !pending.is_empty() {
                            std::thread::sleep(Duration::from_millis(2));
                        }
                    }
                }
            }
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
                    if regs.rax == hypercage_abi::syscall::SYS_PRCTL {
                        let tsd = kernel.tsc_mode.load(Ordering::Acquire) == 2;
                        vm.set_tsc_sigsegv_mode(tsd);
                        vm.set_vvar_tsc_valid(vvar_addr, !tsd);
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
                    match kernel.try_deliver_pending_signal(vm, &regs, ret) {
                        Ok(Some(SignalDelivery::InvokeHandler { handler_regs, .. })) => {
                            vm.enter_ring3_with_regs(&handler_regs)?;
                        }
                        Ok(Some(SignalDelivery::Stop(stop_sig))) => {
                            if let Some(ref tx) = *exit_parent_sig_tx.borrow() {
                                let _ = tx.send_signal(
                                    KVM_PCTRL_STOP | (stop_sig & 0xFF),
                                    0,
                                    kernel.parent_ns_pid,
                                    None,
                                );
                            }
                            match kernel.signals.wait_for_continue(kernel.tid, || {
                                kernel.is_timed_out() || kernel.futex.is_exiting()
                            }) {
                                Ok(()) => {
                                    if !kernel.signals.is_ptrace_traced() {
                                        if let Some(ref tx) = *exit_parent_sig_tx.borrow() {
                                            let _ = tx.send_signal(
                                                KVM_PCTRL_CONT,
                                                0,
                                                kernel.parent_ns_pid,
                                                None,
                                            );
                                        }
                                    }
                                    match kernel.try_deliver_pending_signal(vm, &regs, ret) {
                                        Ok(Some(SignalDelivery::InvokeHandler {
                                            handler_regs,
                                            ..
                                        })) => {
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
                                Err(code) => {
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
                            }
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
                    match kernel.try_deliver_async_interrupt_signal(vm, &restored) {
                        Ok(Some(SignalDelivery::InvokeHandler { handler_regs, .. })) => {
                            vm.enter_ring3_with_regs(&handler_regs)?;
                        }
                        Ok(Some(SignalDelivery::Stop(stop_sig))) => {
                            if let Some(ref tx) = *exit_parent_sig_tx.borrow() {
                                let _ = tx.send_signal(
                                    KVM_PCTRL_STOP | (stop_sig & 0xFF),
                                    0,
                                    kernel.parent_ns_pid,
                                    None,
                                );
                            }
                            match kernel.signals.wait_for_continue(kernel.tid, || {
                                kernel.is_timed_out() || kernel.futex.is_exiting()
                            }) {
                                Ok(()) => {
                                    if !kernel.signals.is_ptrace_traced() {
                                        if let Some(ref tx) = *exit_parent_sig_tx.borrow() {
                                            let _ = tx.send_signal(
                                                KVM_PCTRL_CONT,
                                                0,
                                                kernel.parent_ns_pid,
                                                None,
                                            );
                                        }
                                    }
                                    match kernel.try_deliver_async_interrupt_signal(vm, &restored) {
                                        Ok(Some(SignalDelivery::InvokeHandler {
                                            handler_regs,
                                            ..
                                        })) => {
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
                                Err(code) => {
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
                            }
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
                    let vfork_gate = if req.clone_vfork {
                        Some(Arc::new((Mutex::new(None), Condvar::new())))
                    } else {
                        None
                    };
                    match spawn_guest_thread(
                        vm.vcpu0(),
                        kernel,
                        &req,
                        &worker_handles,
                        &shared_children,
                        parent_sig_tx.clone(),
                        vvar_addr,
                        vfork_gate.clone(),
                    ) {
                        Ok(vfork_handle) => {
                            let mut handoff_exec: Option<(
                                hypercage_abi::structs::GuestRegs,
                                hypercage_kernel::JailedFs,
                                u64,
                            )> = None;
                            let mut vfork_finished = false;
                            if let Some(ref gate) = vfork_gate {
                                let deadline = Instant::now() + Duration::from_secs(10);
                                let mut g = gate.0.lock().unwrap();
                                while g.is_none()
                                    && !kernel.is_timed_out()
                                    && !kernel.futex.is_exiting()
                                {
                                    let now = Instant::now();
                                    if now >= deadline {
                                        break;
                                    }
                                    let (ng, _) = gate
                                        .1
                                        .wait_timeout(g, (deadline - now).min(Duration::from_millis(20)))
                                        .unwrap();
                                    g = ng;
                                }
                                match g.take() {
                                    Some(KvmVforkOutcome::HandoffExec(er, hfs, hfsb)) => {
                                        vfork_finished = true;
                                        handoff_exec = Some((er, hfs, hfsb));
                                    }
                                    Some(KvmVforkOutcome::Exited) => {
                                        vfork_finished = true;
                                    }
                                    None => {}
                                }
                            }
                            // Wait for the vfork worker thread to completely exit and release all
                            // Rust mutexes / glibc heap locks BEFORE calling `fork()`!
                            if let Some(vh) = vfork_handle {
                                if vfork_finished {
                                    let _ = vh.join();
                                } else {
                                    worker_handles.lock().unwrap().push(vh);
                                }
                            }
                            if let Some((exec_regs, handoff_fs, handoff_fs_base)) = handoff_exec {
                                let gpid = req.waitable_child_pid.unwrap_or(req.child_tid as i32);
                                let fork_res = shared_children.with_locked(|| {
                                    kernel.fs.with_fork_quiesce(|| {
                                        kernel.vma.with_locked(|| {
                                            vm.with_pt_locked(|| {
                                                kernel.signals.with_actions_locked(|| {
                                                    fork_child_process(gpid)
                                                })
                                            })
                                        })
                                    })
                                });
                                match fork_res {
                                    Ok(ForkOutcome::Parent(reader)) => {
                                        drop(handoff_fs);
                                        shared_children.push_child(reader, kernel.config.pgid);
                                        vm.complete_syscall(i64::from(gpid))?;
                                    }
                                    Ok(ForkOutcome::Child(writer, sig_rx, child_parent_sig_tx)) => {
                                        kernel.fs = handoff_fs;
                                        let snap = vm.snapshot_user_memory();
                                        let ro_copy = vm.ro_shared_copy();
                                        let mut child_vm = match vm.fork_child_vm(KvmConfig {
                                            ram_size: snap.ram_size,
                                            ro_shared_region: ro_copy,
                                        }) {
                                            Ok(v) => v,
                                            Err(_) => {
                                                writer.notify_exit_and_close(gpid, 9);
                                                exit_child_process_now(1);
                                            }
                                        };
                                        if child_vm.restore_user_memory(&snap).is_err() {
                                            writer.notify_exit_and_close(gpid, 9);
                                            exit_child_process_now(1);
                                        }
                                        let _ = child_vm.set_fs_base(handoff_fs_base);
                                        kernel.vma.rebind_shared_mappings(&mut child_vm);
                                        *vm = child_vm;
                                        let old_workers = std::mem::replace(
                                            &mut worker_handles,
                                            Arc::new(Mutex::new(Vec::new())),
                                        );
                                        std::mem::forget(old_workers);
                                        if let Some(old_sig_h) = sig_rx_handle.take() {
                                            std::mem::forget(old_sig_h);
                                        }
                                        let handoff_fork_req = hypercage_kernel::ForkRequest {
                                            child_guest_pid: gpid,
                                            child_regs: exec_regs,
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
                                        kernel.become_fork_child(&handoff_fork_req);
                                        self_pgid = Arc::new(AtomicU32::new(kernel.config.pgid));
                                        self_ppid = Arc::new(AtomicU32::new(kernel.config.ppid));
                                        let old_children = std::mem::replace(
                                            &mut shared_children,
                                            SharedChildrenState::new(
                                                Arc::clone(&kernel.signals),
                                                Arc::clone(&kernel.futex),
                                                kernel.fs.event_bus(),
                                                Arc::clone(&kernel.known_children),
                                                Arc::clone(&kernel.known_child_host_pids),
                                                Arc::clone(&kernel.known_child_wstatus),
                                                Arc::clone(&kernel.sysvipc),
                                                Arc::clone(&kernel.child_utime_ticks),
                                                Arc::clone(&kernel.child_stime_ticks),
                                                Arc::clone(&self_pgid),
                                                vm.kicker(),
                                                kernel.config.uid,
                                            ),
                                        );
                                        std::mem::forget(old_children);
                                        if let Some(old_ptx) =
                                            parent_sig_tx.replace(Arc::new(child_parent_sig_tx))
                                        {
                                            std::mem::forget(old_ptx);
                                        }
                                        *exit_parent_sig_tx.borrow_mut() = parent_sig_tx.clone();
                                        let mono_anchor = Instant::now();
                                        if let Ok(vvar) = vm.populate_vvar(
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
                                        if kernel.tsc_mode.load(Ordering::Acquire) == 2 {
                                            vm.set_tsc_sigsegv_mode(true);
                                            vm.set_vvar_tsc_valid(vvar_addr, false);
                                        }
                                        epoll_claim_ack =
                                            Arc::new((Mutex::new(None), Condvar::new()));
                                        kernel.process_hooks = Some(Arc::new(KvmProcessHooks {
                                            children: Arc::clone(&shared_children),
                                            parent_sig_tx: parent_sig_tx.clone(),
                                            self_pid: kernel.config.pid as i32,
                                            self_ppid: Arc::clone(&self_ppid),
                                            self_pgid: Arc::clone(&self_pgid),
                                            parent_ns_pid: kernel.parent_ns_pid,
                                            epoll_claim_ack: Arc::clone(&epoll_claim_ack),
                                        }));
                                        {
                                            let k = vm.kicker();
                                            kernel.alarm.set_kicker(Arc::new(move || k.kick()));
                                        }
                                        if vm.enter_ring3_with_regs(&exec_regs).is_err() {
                                            writer.notify_exit_and_close(kernel.parent_ns_pid, 9);
                                            exit_child_process_now(1);
                                        }
                                        sig_rx_handle = spawn_child_signal_receiver(
                                            sig_rx,
                                            kernel,
                                            vm.kicker(),
                                            Arc::clone(&epoll_claim_ack),
                                            Arc::clone(&self_pgid),
                                            Arc::clone(&self_ppid),
                                            Arc::clone(&shared_children),
                                        );
                                        parent_status_writer = Some(writer);
                                    }
                                    Err(e) => {
                                        vm.complete_syscall(errno::neg(e))?;
                                    }
                                }
                            } else {
                                vm.complete_syscall(i64::from(req.child_tid))?;
                            }
                        }
                        Err(e) => vm.complete_syscall(errno::neg(e))?,
                    }
                }
                SyscallOutcome::Fork(req) => {
                    let fork_res = shared_children.with_locked(|| {
                        kernel.fs.with_fork_quiesce(|| {
                            kernel.vma.with_locked(|| {
                                vm.with_pt_locked(|| {
                                    kernel.signals.with_actions_locked(|| {
                                        fork_child_process(req.child_guest_pid)
                                    })
                                })
                            })
                        })
                    });
                    match fork_res {
                    Ok(ForkOutcome::Parent(reader)) => {
                        if req.parent_tid_ptr != 0 {
                            let _ = vm.write_u32(req.parent_tid_ptr, req.child_guest_pid as u32);
                        }
                        let parent_pgid = self_pgid.load(Ordering::Acquire);
                        let adopted_parent = req.clone_parent && parent_sig_tx.is_some();
                        if adopted_parent {
                            if let Some(ref tx) = parent_sig_tx {
                                let _ = tx.send_signal(
                                    KVM_PCTRL_ADOPT_RUNNING,
                                    parent_pgid as i32,
                                    req.child_guest_pid,
                                    None,
                                );
                            }
                        }
                        shared_children.push_child_ex(reader, parent_pgid, adopted_parent);
                        for shmid in kernel.sysvipc.shm_attached_ids() {
                            kernel.sysvipc.shm_adjust_nattch(shmid, 1, req.child_guest_pid);
                        }
                        if req.pidfd_ptr != 0 {
                            let flag = kernel
                                .known_children
                                .lock()
                                .unwrap()
                                .get(&req.child_guest_pid)
                                .cloned()
                                .unwrap_or_else(|| Arc::new(AtomicBool::new(false)));
                            if let Ok(pfd) = kernel.fs.pidfd_open(req.child_guest_pid, 0, flag) {
                                let _ = vm.write_u32(req.pidfd_ptr, pfd as u32);
                            }
                        }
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
                        self_pgid = Arc::new(AtomicU32::new(kernel.config.pgid));
                        self_ppid = Arc::new(AtomicU32::new(kernel.config.ppid));
                        let old_children = std::mem::replace(
                            &mut shared_children,
                            SharedChildrenState::new(
                                Arc::clone(&kernel.signals),
                                Arc::clone(&kernel.futex),
                                kernel.fs.event_bus(),
                                Arc::clone(&kernel.known_children),
                                Arc::clone(&kernel.known_child_host_pids),
                                Arc::clone(&kernel.known_child_wstatus),
                                Arc::clone(&kernel.sysvipc),
                                Arc::clone(&kernel.child_utime_ticks),
                                Arc::clone(&kernel.child_stime_ticks),
                                Arc::clone(&self_pgid),
                                vm.kicker(),
                                kernel.config.uid,
                            ),
                        );
                        std::mem::forget(old_children);
                        if let Some(old_ptx) = parent_sig_tx.replace(Arc::new(child_parent_sig_tx)) {
                            std::mem::forget(old_ptx);
                        }
                        *exit_parent_sig_tx.borrow_mut() = parent_sig_tx.clone();
                        if req.parent_tid_ptr != 0 {
                            let _ = vm.write_u32(req.parent_tid_ptr, kernel.config.pid);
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
                        if kernel.tsc_mode.load(Ordering::Acquire) == 2 {
                            vm.set_tsc_sigsegv_mode(true);
                            vm.set_vvar_tsc_valid(vvar_addr, false);
                        }
                        epoll_claim_ack = Arc::new((Mutex::new(None), Condvar::new()));
                        kernel.process_hooks = Some(Arc::new(KvmProcessHooks {
                            children: Arc::clone(&shared_children),
                            parent_sig_tx: parent_sig_tx.clone(),
                            self_pid: kernel.config.pid as i32,
                            self_ppid: Arc::clone(&self_ppid),
                            self_pgid: Arc::clone(&self_pgid),
                            parent_ns_pid: kernel.parent_ns_pid,
                            epoll_claim_ack: Arc::clone(&epoll_claim_ack),
                        }));
                        {
                            let k = vm.kicker();
                            kernel.alarm.set_kicker(Arc::new(move || k.kick()));
                        }
                        if vm.enter_ring3_with_regs(&req.child_regs).is_err() {
                            writer.notify_exit_and_close(kernel.parent_ns_pid, 9);
                            exit_child_process_now(1);
                        }
                        sig_rx_handle = spawn_child_signal_receiver(
                            sig_rx,
                            kernel,
                            vm.kicker(),
                            Arc::clone(&epoll_claim_ack),
                            Arc::clone(&self_pgid),
                            Arc::clone(&self_ppid),
                            Arc::clone(&shared_children),
                        );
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
                    if let Some(ref tx) = *exit_parent_sig_tx.borrow() {
                        let _ = tx.send_signal(KVM_PCTRL_EXECED, 0, kernel.parent_ns_pid, None);
                    }
                    if kernel.signals.is_ptrace_traced() {
                        let _ = kernel.signals.queue_to_thread(
                            kernel.tid,
                            PendingSignal {
                                signum: SIGTRAP,
                                si_code: 0,
                                si_pid: kernel.config.pid as i32,
                                si_uid: kernel.config.uid,
                                si_value: None,
                                si_sigsys: None,
                            },
                        );
                    }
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
                        false,
                        req,
                    );
                    match kernel.try_deliver_pending_signal(vm, &regs, ret) {
                        Ok(Some(SignalDelivery::InvokeHandler { handler_regs, .. })) => {
                            vm.enter_ring3_with_regs(&handler_regs)?;
                        }
                        Ok(Some(SignalDelivery::Stop(stop_sig))) => {
                            if let Some(ref tx) = *exit_parent_sig_tx.borrow() {
                                let _ = tx.send_signal(
                                    KVM_PCTRL_STOP | (stop_sig & 0xFF),
                                    0,
                                    kernel.parent_ns_pid,
                                    None,
                                );
                            }
                            match kernel.signals.wait_for_continue(kernel.tid, || {
                                kernel.is_timed_out() || kernel.futex.is_exiting()
                            }) {
                                Ok(()) => {
                                    if !kernel.signals.is_ptrace_traced() {
                                        if let Some(ref tx) = *exit_parent_sig_tx.borrow() {
                                            let _ = tx.send_signal(
                                                KVM_PCTRL_CONT,
                                                0,
                                                kernel.parent_ns_pid,
                                                None,
                                            );
                                        }
                                    }
                                    match kernel.try_deliver_pending_signal(vm, &regs, ret) {
                                        Ok(Some(SignalDelivery::InvokeHandler {
                                            handler_regs,
                                            ..
                                        })) => {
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
                                Err(code) => {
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
                            }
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
                if vector == 14 && kernel.vma.handle_shared_file_fault(vm, cr2, error_code) {
                    vm.resume_from_sigreturn(&regs)?;
                    continue;
                }
                let rlim_stack = kernel.rlimits.lock().unwrap()
                    [hypercage_abi::syscall::RLIMIT_STACK as usize]
                    .rlim_cur;
                if vector == 14 && kernel.vma.handle_growsdown_fault(vm, cr2, rlim_stack) {
                    vm.resume_from_sigreturn(&regs)?;
                    continue;
                }
                let fault_cr2 = if vector == 13 { 0 } else { cr2 };
                if let Ok(Some(SignalDelivery::InvokeHandler { handler_regs, .. })) =
                    kernel.try_deliver_fault_signal(vm, vector, fault_cr2, error_code, &regs)
                {
                    vm.enter_ring3_with_regs(&handler_regs)?;
                    continue;
                }
                if let Some(writer) = parent_status_writer.take() {
                    let sig = match vector {
                        0 => 8,  // SIGFPE
                        3 => 5,  // SIGTRAP
                        6 => 4,  // SIGILL
                        14 if kernel.vma.is_shared_file_past_eof(cr2, 1)
                            || kernel.vma.is_poisoned_page(cr2) =>
                        {
                            7 // SIGBUS
                        }
                        _ => 11, // SIGSEGV
                    };
                    writer.notify_exit_and_close(kernel.parent_ns_pid, sig);
                    exit_child_process_now(1);
                }
                return Err(SandboxError::GuestFault {
                    vector,
                    name,
                    rip,
                    cr2: fault_cr2,
                    error_code,
                });
            }
            VmExit::Interrupt(regs) => {
                match kernel.try_deliver_async_interrupt_signal(vm, &regs) {
                    Ok(Some(SignalDelivery::InvokeHandler { handler_regs, .. })) => {
                        vm.enter_ring3_with_regs(&handler_regs)?;
                    }
                    Ok(Some(SignalDelivery::Stop(stop_sig))) => {
                        if let Some(ref tx) = *exit_parent_sig_tx.borrow() {
                            let _ = tx.send_signal(
                                KVM_PCTRL_STOP | (stop_sig & 0xFF),
                                0,
                                kernel.parent_ns_pid,
                                None,
                            );
                        }
                        match kernel.signals.wait_for_continue(kernel.tid, || {
                            kernel.is_timed_out() || kernel.futex.is_exiting()
                        }) {
                            Ok(()) => {
                                if !kernel.signals.is_ptrace_traced() {
                                    if let Some(ref tx) = *exit_parent_sig_tx.borrow() {
                                        let _ = tx.send_signal(
                                            KVM_PCTRL_CONT,
                                            0,
                                            kernel.parent_ns_pid,
                                            None,
                                        );
                                    }
                                }
                                match kernel.try_deliver_async_interrupt_signal(vm, &regs) {
                                    Ok(Some(SignalDelivery::InvokeHandler {
                                        handler_regs,
                                        ..
                                    })) => {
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
                                    _ => vm.resume_from_sigreturn(&regs)?,
                                }
                            }
                            Err(code) => {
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
                        }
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
                    _ => vm.resume_from_sigreturn(&regs)?,
                }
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
            || config.allow_dbus
            || !config.tcp_unix_proxies.is_empty();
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
