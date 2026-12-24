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

pub mod dispatch;
pub mod fuse_dev;
pub mod loader;
pub mod net;
pub mod uring;
pub mod vfs;
pub mod virtfs;
pub mod vma;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use hypercage_abi::ratchet::PrivilegeRatchet;
use hypercage_abi::structs::GuestRegs;
use hypercage_abi::syscall::{
    LANDLOCK_ACCESS_FS_ALL_READ, LANDLOCK_ACCESS_FS_ALL_WRITE, LANDLOCK_ACCESS_FS_EXECUTE,
    LANDLOCK_ACCESS_FS_REFER,
};
use hypercage_abi::GuestMemory;

pub use fuse_dev::{FuseCharDevice, FuseDeviceFactory, IoUringInstance};
pub use hypercage_fuse::{FuseBroker, FuseVfs};
pub use hypercage_net::{
    DenyHostGateway, FirewallPolicy, FirewallRule, HostForwardDecision, NetNsId,
    RecordingHostGateway, StdHostNetGateway, VirtNetNs, VirtSocketRouter, VirtSwitch,
    INITIAL_NET_NS_ID,
};
pub use hypercage_uring;
pub use loader::{load_elf64, load_elf64_with_interp, InitialMapping, LoadError, LoadedImage};
pub use net::{KernelHostGateway, VirtNetContext};
pub use uring::{KernelUringBackend, SharedGuestRingMemory};
pub use vfs::{JailedFs, MountSpec, StdioMode};
pub use virtfs::{ProcSnapshot, VirtualCharDevice, VirtualDeviceFactory, VirtualFsState};
pub use vma::MemoryManager;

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
    /// Deny all networking syscalls with `-EPERM` (default: true).
    pub no_net: bool,
    /// Opt-in non-security-boundary Vulkan forwarding capability (`--allow-vulkan-unsafe`).
    pub allow_vulkan_unsafe: bool,
    /// Enable general-purpose `io_uring` syscalls (`io_uring_setup` / `enter` / `register`).
    /// Also enabled automatically whenever `fuse_broker` is configured for `FUSE_OVER_IO_URING`.
    pub allow_io_uring: bool,
    /// Virtual PID/PPID/UID/GID reported to the guest.
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub gid: u32,
    /// Initial executable path (reported by `/proc/self/exe`).
    pub exe_path: String,
    /// Initial argv (reported by `/proc/self/cmdline`).
    pub argv: Vec<String>,
    /// Pluggable character device factories (e.g. `/dev/fuse`).
    pub custom_devices: Vec<(PathBuf, Arc<dyn VirtualDeviceFactory>)>,
    /// Shared FUSE 7.45-7.48 mount broker enabling `/dev/fuse`, `mount("fuse")`,
    /// `FUSE_PASSTHROUGH`, `FUSE_OVER_IO_URING`, and multi-process FUSE VFS routing.
    pub fuse_broker: Option<Arc<FuseBroker>>,
    /// Virtual network namespace + userspace socket router + monotonic firewall policy.
    pub virt_net: Option<VirtNetContext>,
}

impl std::fmt::Debug for KernelConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KernelConfig")
            .field("root_dir", &self.root_dir)
            .field("transparent_root", &self.transparent_root)
            .field("initial_cwd", &self.initial_cwd)
            .field("root_writable", &self.root_writable)
            .field("ro_binds", &self.ro_binds)
            .field("no_net", &self.no_net)
            .field("allow_vulkan_unsafe", &self.allow_vulkan_unsafe)
            .field("allow_io_uring", &self.allow_io_uring)
            .field("pid", &self.pid)
            .field("ppid", &self.ppid)
            .field("uid", &self.uid)
            .field("gid", &self.gid)
            .field("exe_path", &self.exe_path)
            .field("custom_devices_count", &self.custom_devices.len())
            .field("has_fuse_broker", &self.fuse_broker.is_some())
            .field("virt_net", &self.virt_net)
            .finish()
    }
}

impl KernelConfig {
    pub fn new(root_dir: PathBuf) -> Self {
        Self {
            root_dir,
            transparent_root: false,
            initial_cwd: PathBuf::from("/"),
            root_writable: true,
            ro_binds: Vec::new(),
            no_net: true,
            allow_vulkan_unsafe: false,
            allow_io_uring: false,
            pid: 1000,
            ppid: 1,
            uid: 1000,
            gid: 1000,
            exe_path: "/bin/guest".to_string(),
            argv: vec!["guest".to_string()],
            custom_devices: Vec::new(),
            fuse_broker: None,
            virt_net: None,
        }
    }

    /// Transparent-by-default mode matching HyperLinux: host `/` accessible through
    /// safe-Rust syscall interpretation with co-permission dropping ready on demand.
    pub fn transparent() -> Self {
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
        Self {
            root_dir: PathBuf::from("/"),
            transparent_root: true,
            initial_cwd: cwd,
            root_writable: true,
            ro_binds: Vec::new(),
            no_net: true,
            allow_vulkan_unsafe: false,
            allow_io_uring: false,
            pid: 1000,
            ppid: 1,
            uid: 1000,
            gid: 1000,
            exe_path: "/bin/guest".to_string(),
            argv: vec!["guest".to_string()],
            custom_devices: Vec::new(),
            fuse_broker: None,
            virt_net: None,
        }
    }
}

/// Request returned by `GuestKernel` when the guest invokes `fork`/`vfork`/`clone`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForkRequest {
    pub child_guest_pid: i32,
    pub child_regs: GuestRegs,
    pub parent_tid_ptr: u64,
    pub child_tid_ptr: u64,
    pub set_child_tid: bool,
    pub clear_child_tid: bool,
}

/// Request returned by `GuestKernel` when the guest invokes `execve`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecveRequest {
    pub virtual_path: String,
    pub host_path: PathBuf,
    pub argv: Vec<String>,
    pub envp: Vec<String>,
}

/// Request returned by `GuestKernel` when the guest invokes `wait4`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Wait4Request {
    pub pid: i32,
    pub wstatus_ptr: u64,
    pub options: i32,
    pub rusage_ptr: u64,
}

/// Result of dispatching a single Ring-3 guest syscall.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyscallOutcome {
    /// Resume Ring-3 guest execution with `RAX = ret`.
    Continue(i64),
    /// Terminate the sandbox cleanly with process exit status `code`.
    Exit(i32),
    /// Fork a new HyperCage child host process + fresh KVM VM.
    Fork(ForkRequest),
    /// Replace the current guest image in place (`execve`).
    Execve(ExecveRequest),
    /// Wait for a forked HyperCage child process (`wait4`).
    Wait4(Wait4Request),
}

/// Security and performance telemetry collected by the host-side translator.
#[derive(Debug, Default, Clone)]
pub struct AuditStats {
    pub total_syscalls: u64,
    pub syscall_counts: BTreeMap<u64, u64>,
    pub denied_syscalls: BTreeMap<u64, u64>,
}

impl AuditStats {
    pub fn record_syscall(&mut self, nr: u64) {
        self.total_syscalls += 1;
        *self.syscall_counts.entry(nr).or_insert(0) += 1;
    }

    pub fn record_denied(&mut self, nr: u64) {
        *self.denied_syscalls.entry(nr).or_insert(0) += 1;
    }

    pub fn total_denied(&self) -> u64 {
        self.denied_syscalls.values().sum()
    }
}

/// Host-side userspace syscall translator for a single Ring-3 guest process.
pub struct GuestKernel<R: PrivilegeRatchet> {
    pub config: KernelConfig,
    pub fs: JailedFs,
    pub vma: MemoryManager,
    pub ratchet: R,
    pub stats: AuditStats,
    pub guest_no_new_privs: bool,
    pub guest_seccomp_mode: u32,
    pub guest_seccomp_filters: usize,
    pub cap_effective: u64,
    pub cap_permitted: u64,
    pub cap_inheritable: u64,
    pub cap_bounding: u64,
    pub clear_child_tid: u64,
    pub robust_list_head: u64,
    pub umask: u32,
    pub sigmask: u64,
    pub sigactions: BTreeMap<u32, [u8; 32]>,
    pub next_child_pid: i32,
    pub start_instant: Instant,
    rng_state: u64,
}

impl<R: PrivilegeRatchet> GuestKernel<R> {
    pub fn new(
        config: KernelConfig,
        loaded: &LoadedImage,
        stdio: StdioMode,
        ratchet: R,
    ) -> Result<Self, std::io::Error> {
        let mut fs = JailedFs::new_with_cwd(
            &config.root_dir,
            config.root_writable,
            &config.ro_binds,
            config.initial_cwd.clone(),
            stdio,
        )?;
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
        for (path, factory) in &config.custom_devices {
            fs.register_char_device(path.clone(), Arc::clone(factory));
        }
        let vma = MemoryManager::with_initial_mappings(
            loaded.brk_start,
            loaded.mmap_top,
            &loaded.initial_mappings,
        );
        let seed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x9E37_79B9_7F4A_7C15);
        let next_child_pid = (config.pid as i32).saturating_add(1);

        Ok(Self {
            config,
            fs,
            vma,
            ratchet,
            stats: AuditStats::default(),
            guest_no_new_privs: false,
            guest_seccomp_mode: 0,
            guest_seccomp_filters: 0,
            cap_effective: 0,
            cap_permitted: 0,
            cap_inheritable: 0,
            cap_bounding: (1u64 << 41) - 1,
            clear_child_tid: 0,
            robust_list_head: 0,
            umask: 0o022,
            sigmask: 0,
            sigactions: BTreeMap::new(),
            next_child_pid,
            start_instant: Instant::now(),
            rng_state: seed ^ 0xA076_1D64_78BD_642F,
        })
    }

    /// Update kernel identity and VMA state in place after `execve` loads a new ELF.
    pub fn apply_execve_image(&mut self, loaded: &LoadedImage, exe_path: String, argv: Vec<String>) {
        self.vma = MemoryManager::with_initial_mappings(
            loaded.brk_start,
            loaded.mmap_top,
            &loaded.initial_mappings,
        );
        self.fs.close_cloexec_fds();
        self.config.exe_path = exe_path;
        self.config.argv = argv;
        self.clear_child_tid = 0;
        self.robust_list_head = 0;
        self.sigactions.clear();
    }

    /// Update kernel PID/PPID/TID state inside a newly forked child process.
    pub fn become_fork_child(&mut self, req: &ForkRequest) {
        self.config.ppid = self.config.pid;
        self.config.pid = req.child_guest_pid as u32;
        self.next_child_pid = req.child_guest_pid.saturating_add(100);
        if req.clear_child_tid {
            self.clear_child_tid = req.child_tid_ptr;
        }
    }

    /// Build a live `ProcSnapshot` for synthesizing `/proc/self/*`.
    pub fn proc_snapshot(&self) -> ProcSnapshot {
        let comm = Path::new(&self.config.exe_path)
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "guest".to_string());
        ProcSnapshot {
            pid: self.config.pid,
            ppid: self.config.ppid,
            uid: self.config.uid,
            gid: self.config.gid,
            umask: self.umask,
            exe_path: self.config.exe_path.clone(),
            comm,
            cmdline: self.config.argv.clone(),
            cap_effective: self.cap_effective,
            cap_permitted: self.cap_permitted,
            cap_inheritable: self.cap_inheritable,
            cap_bounding: self.cap_bounding,
            no_new_privs: self.guest_no_new_privs,
            seccomp_mode: self.guest_seccomp_mode,
            seccomp_filters: self.guest_seccomp_filters,
            fd_count: self.fs.fd_count(),
            maps_text: self.vma.render_proc_maps(),
            vm_size_kb: self.vma.total_mapped_kb(),
        }
    }

    /// Apply initial host-side Landlock confinement matching the configured jail
    /// root and read-only binds before starting the guest.
    pub fn apply_initial_host_jail(&mut self) -> Result<(), i32> {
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

    pub(crate) fn next_random_u64(&mut self) -> u64 {
        // SplitMix64 seeded from OS entropy / clock for deterministic safe fallback.
        self.rng_state = self.rng_state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.rng_state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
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
}
