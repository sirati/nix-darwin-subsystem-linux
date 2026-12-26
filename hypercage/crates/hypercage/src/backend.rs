//! Pure-safe (`#![forbid(unsafe_code)]`) multi-backend hypervisor abstraction
//! (`KvmVm` on Linux, `HvfVm`/`HvfX86Vm` on macOS, `InMemoryVm` everywhere),
//! Mach-O Seatbelt passthrough builder, and parallel child VM teardown helper.

use std::path::{Path, PathBuf};
#[cfg(target_os = "macos")]
use std::process::Command;

use hypercage_abi::hypervisor::{Arch, HypervisorBackend, HypervisorExit, HypervisorVcpu};
use hypercage_abi::ratchet::{FsPathRule, OuterSeccompTightening, PrivilegeRatchet};
use hypercage_abi::syscall::{
    LANDLOCK_ACCESS_FS_EXECUTE, LANDLOCK_ACCESS_FS_READ_FILE, LANDLOCK_ACCESS_FS_WRITE_FILE,
};
use hypercage_host_security::{SeatbeltPolicy, SeatbeltProfile};
use hypercage_hvf::{HvfConfig, HvfVcpu, HvfVm, HvfX86Vcpu, HvfX86Vm, InMemoryVcpu, InMemoryVm};
use hypercage_kernel::{GuestKernel, SyscallOutcome};
use hypercage_kvm::{KvmConfig, KvmVcpu, KvmVm};
use hypercage_sys::ChildStatusWriter;

use crate::{SandboxConfig, SandboxError};

/// Selector for the active hypervisor backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmBackendKind {
    /// Linux `/dev/kvm` x86_64 backend.
    Kvm,
    /// macOS Apple Silicon `Hypervisor.framework` AArch64 backend.
    HvfAarch64,
    /// macOS Intel `Hypervisor.framework` `hv_vmx_*` x86_64 backend.
    HvfX86Vmx,
    /// Cross-platform pure-safe in-memory backend (works on Linux and inside Darwin `macvm`).
    InMemory(Arch),
}

impl VmBackendKind {
    /// Default hypervisor backend for the compiled host target.
    pub const fn host_default() -> Self {
        #[cfg(target_os = "linux")]
        {
            Self::Kvm
        }
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        {
            Self::HvfAarch64
        }
        #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
        {
            Self::HvfX86Vmx
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            Self::InMemory(Arch::X86_64)
        }
    }
}

/// Unified multi-platform VM backend enum allowing `hypercage` to construct and
/// drive Linux KVM, macOS Apple Silicon HVF, macOS Intel VMX, or `InMemoryVm`.
pub enum VmBackend {
    Kvm(KvmVm),
    HvfAarch64(HvfVm),
    HvfX86Vmx(HvfX86Vm),
    InMemory(InMemoryVm),
}

/// Unified vCPU handle spawned from [`VmBackend`].
pub enum BackendVcpu {
    Kvm(KvmVcpu),
    HvfAarch64(HvfVcpu),
    HvfX86Vmx(HvfX86Vcpu),
    InMemory(InMemoryVcpu),
}

impl VmBackend {
    /// Create a VM using the selected backend kind and RAM size.
    pub fn new(
        kind: VmBackendKind,
        ram_size: u64,
        ro_shared_region: Option<Vec<u8>>,
    ) -> Result<Self, SandboxError> {
        match kind {
            VmBackendKind::Kvm => Ok(Self::Kvm(KvmVm::new(KvmConfig {
                ram_size,
                ro_shared_region,
            })?)),
            VmBackendKind::HvfAarch64 => Ok(Self::HvfAarch64(
                HvfVm::new(HvfConfig {
                    ram_size,
                    ..HvfConfig::default()
                })
                .map_err(|e| SandboxError::Backend(e.to_string()))?,
            )),
            VmBackendKind::HvfX86Vmx => Ok(Self::HvfX86Vmx(
                HvfX86Vm::new(ram_size).map_err(|e| SandboxError::Backend(e.to_string()))?,
            )),
            VmBackendKind::InMemory(arch) => Ok(Self::InMemory(
                InMemoryVm::new(arch, ram_size)
                    .map_err(|e| SandboxError::Backend(e.to_string()))?,
            )),
        }
    }

    pub fn arch(&self) -> Arch {
        match self {
            Self::Kvm(vm) => HypervisorBackend::arch(vm),
            Self::HvfAarch64(vm) => HypervisorBackend::arch(vm),
            Self::HvfX86Vmx(vm) => HypervisorBackend::arch(vm),
            Self::InMemory(vm) => HypervisorBackend::arch(vm),
        }
    }

    pub fn create_vcpu(&self) -> Result<BackendVcpu, SandboxError> {
        match self {
            Self::Kvm(vm) => vm
                .create_vcpu()
                .map(BackendVcpu::Kvm)
                .map_err(SandboxError::Backend),
            Self::HvfAarch64(vm) => vm
                .create_vcpu()
                .map(BackendVcpu::HvfAarch64)
                .map_err(SandboxError::Backend),
            Self::HvfX86Vmx(vm) => vm
                .create_vcpu()
                .map(BackendVcpu::HvfX86Vmx)
                .map_err(SandboxError::Backend),
            Self::InMemory(vm) => vm
                .create_vcpu()
                .map(BackendVcpu::InMemory)
                .map_err(SandboxError::Backend),
        }
    }
}

/// Generic multi-arch syscall execution loop driving ANY [`HypervisorVcpu`]
/// (`KvmVcpu`, `HvfVcpu`, `HvfX86Vcpu`, `InMemoryVcpu`) through the shared
/// `#![forbid(unsafe_code)]` [`GuestKernel`].
pub fn run_vcpu_loop<V, R>(vcpu: &mut V, kernel: &mut GuestKernel<R>) -> Result<i32, SandboxError>
where
    V: HypervisorVcpu,
    R: PrivilegeRatchet,
{
    loop {
        match vcpu.run_until_exit().map_err(SandboxError::Backend)? {
            HypervisorExit::Syscall(vregs) => match kernel.handle_vcpu_syscall(vcpu, &vregs) {
                SyscallOutcome::Continue(ret) => {
                    vcpu.complete_syscall(ret).map_err(SandboxError::Backend)?;
                }
                SyscallOutcome::Exit(code) | SyscallOutcome::ThreadExit(code) => {
                    return Ok(code);
                }
                SyscallOutcome::SigReturn(regs) => {
                    vcpu.enter_user_with_regs(&hypercage_abi::hypervisor::VcpuRegs::X86_64(regs))
                        .map_err(SandboxError::Backend)?;
                }
                _ => {
                    vcpu.complete_syscall(hypercage_abi::errno::neg(
                        hypercage_abi::errno::ENOSYS,
                    ))
                    .map_err(SandboxError::Backend)?;
                }
            },
            HypervisorExit::GuestFault {
                vector,
                name,
                pc,
                fault_addr,
                error_code,
            } => {
                return Err(SandboxError::Backend(format!(
                    "unhandled guest fault {name} (vec={vector}) at pc={pc:#x} addr={fault_addr:#x} err={error_code:#x}"
                )));
            }
            HypervisorExit::Halted => return Ok(0),
        }
    }
}

/// Build a monotonic macOS Seatbelt SBPL v1 policy mirroring the container's
/// dropped permissions, allowed rootfs/bind paths, and portal settings for
/// safe host Mach-O binary execution.
pub fn build_seatbelt_policy_for_sandbox(
    config: &SandboxConfig,
    target_macho: &Path,
) -> Result<(SeatbeltPolicy, SeatbeltProfile), i32> {
    let allow_unix_portals = config.allow_vulkan_unsafe
        || config.allow_audio
        || config.allow_wayland
        || config.allow_dbus;
    let mut pol = SeatbeltPolicy::vmm_baseline(allow_unix_portals);
    // Mach-O passthrough needs to exec the target host binary itself.
    pol.allow_exec = true;
    if config.no_net && !allow_unix_portals {
        pol.tighten(OuterSeccompTightening::DenyNetwork);
    }
    if !config.root_writable {
        pol.tighten(OuterSeccompTightening::DenyFsWrites);
    }
    if !config.transparent_root {
        let mut rules = Vec::new();
        let root_access = if config.root_writable {
            LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_EXECUTE
        } else {
            LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_EXECUTE
        };
        rules.push(FsPathRule {
            host_path: config.root_dir.clone(),
            allowed_access: root_access,
        });
        for bind in &config.ro_binds {
            rules.push(FsPathRule {
                host_path: bind.host_path.clone(),
                allowed_access: LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_EXECUTE,
            });
        }
        if let Some(parent) = target_macho.parent() {
            rules.push(FsPathRule {
                host_path: parent.to_path_buf(),
                allowed_access: LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_EXECUTE,
            });
        }
        // Standard macOS dynamic linker / dyld shared cache read-only system paths.
        for sys_ro in ["/usr/lib", "/System/Library"] {
            rules.push(FsPathRule {
                host_path: PathBuf::from(sys_ro),
                allowed_access: LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_EXECUTE,
            });
        }
        pol.restrict_filesystem(&rules);
    }
    let profile = pol.build_profile()?;
    Ok((pol, profile))
}

/// Execute a host Mach-O binary on macOS wrapped inside its generated Seatbelt
/// SBPL profile (`sandbox-exec -p <sbpl>`) when `sandboxed == true`.
///
/// On non-macOS hosts (such as Linux), validates the Seatbelt profile and returns
/// `-ENOEXEC` cleanly since Linux cannot execute Mach-O binaries.
pub fn run_macho_host_passthrough(
    config: &SandboxConfig,
    host_path: &Path,
    argv: &[String],
    envp: &[String],
    sandboxed: bool,
) -> Result<i32, i32> {
    let (_pol, profile) = build_seatbelt_policy_for_sandbox(config, host_path)?;
    #[cfg(target_os = "macos")]
    {
        let mut cmd = if sandboxed {
            let mut c = Command::new("/usr/bin/sandbox-exec");
            c.arg("-p").arg(profile.as_sbpl()).arg(host_path);
            c
        } else {
            Command::new(host_path)
        };
        if argv.len() > 1 {
            cmd.args(&argv[1..]);
        }
        cmd.env_clear();
        for entry in envp {
            if let Some((k, v)) = entry.split_once('=') {
                cmd.env(k, v);
            }
        }
        let status = cmd
            .status()
            .map_err(|e| hypercage_abi::errno::from_io_error(&e))?;
        Ok(status.code().unwrap_or(1))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (profile, argv, envp, sandboxed);
        Err(hypercage_abi::errno::ENOEXEC)
    }
}

/// Notify the parent process of a forked child's exit status *immediately*, then
/// drop the VM/resources in parallel so `hv_vm_destroy` / `close(vm_fd)` stays
/// completely off the parent's `wait4` critical path!
pub fn notify_parent_then_teardown_parallel<T: Send + 'static>(
    status_writer: &mut Option<ChildStatusWriter>,
    guest_pid: i32,
    wstatus: i32,
    vm_resource: T,
) {
    if let Some(writer) = status_writer.take() {
        writer.notify_exit_and_close(guest_pid, wstatus);
    }
    // Tear down VM asynchronously on a detached thread; if spawn fails, the moved
    // closure drops `vm_resource` immediately when `spawn` returns `Err`.
    let _ = std::thread::Builder::new()
        .name("hypercage-vm-teardown".to_string())
        .spawn(move || drop(vm_resource));
}

#[cfg(test)]
mod tests {
    use super::*;
    use hypercage_abi::hypervisor::{Aarch64Regs, VcpuRegs};
    use hypercage_abi::ratchet::NoopPrivilegeRatchet;
    use hypercage_kernel::{load_elf64_for_arch, KernelConfig};

    #[test]
    fn in_memory_backend_runs_aarch64_guest_loop_to_exit() {
        let vm = VmBackend::new(VmBackendKind::InMemory(Arch::Aarch64), 16 * 1024 * 1024, None)
            .expect("in-memory AArch64 VM");
        assert_eq!(vm.arch(), Arch::Aarch64);
        let BackendVcpu::InMemory(mut vcpu) = vm.create_vcpu().unwrap() else {
            unreachable!()
        };
        let code: [u8; 12] = [
            0xC8, 0x0B, 0x80, 0xD2, // mov x8, #94 (exit_group)
            0x40, 0x05, 0x80, 0xD2, // mov x0, #42
            0x01, 0x00, 0x00, 0xD4, // svc #0
        ];
        let elf = hypercage_abi::elf::build_minimal_elf64_aarch64(&code, 0x0040_0000);
        let loaded = load_elf64_for_arch(
            &mut vcpu,
            Arch::Aarch64,
            &elf,
            &["/bin/arm64".into()],
            &[],
            1000,
            1000,
        )
        .unwrap();
        let mut kcfg = KernelConfig::new(PathBuf::from("/tmp"));
        kcfg.guest_arch = Arch::Aarch64;
        let mut kernel = GuestKernel::new(
            kcfg,
            &loaded,
            hypercage_kernel::StdioMode::Capture,
            NoopPrivilegeRatchet::default(),
        )
        .unwrap();

        // Queue AArch64 `getpid` (172) followed by `exit_group(42)` (94).
        let mut r_pid = Aarch64Regs::default();
        r_pid.x[8] = 172;
        vcpu.push_exit(HypervisorExit::Syscall(VcpuRegs::Aarch64(r_pid)));
        let mut r_exit = Aarch64Regs::default();
        r_exit.x[8] = 94;
        r_exit.x[0] = 42;
        vcpu.push_exit(HypervisorExit::Syscall(VcpuRegs::Aarch64(r_exit)));

        let code = run_vcpu_loop(&mut vcpu, &mut kernel).unwrap();
        assert_eq!(code, 42);
        assert_eq!(vcpu.last_syscall_ret(), 1000);
    }

    #[test]
    fn seatbelt_profile_for_macho_passthrough_honors_ro_root_and_no_net() {
        let mut cfg = SandboxConfig::sandbox(PathBuf::from("/sandbox/rootfs"));
        cfg.root_writable = false;
        cfg.no_net = true;
        let (_pol, prof) =
            build_seatbelt_policy_for_sandbox(&cfg, Path::new("/usr/bin/true")).unwrap();
        let sbpl = prof.as_sbpl();
        assert!(sbpl.contains("(version 1)"));
        assert!(sbpl.contains("(deny default)"));
        assert!(sbpl.contains("(deny network*)"));
        assert!(sbpl.contains("(deny file-write*)"));
        assert!(sbpl.contains("(allow file-read* (subpath \"/sandbox/rootfs\"))"));
    }
}
