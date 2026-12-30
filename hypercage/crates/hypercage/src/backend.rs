//! Pure-safe (`#![forbid(unsafe_code)]`) multi-backend hypervisor abstraction
//! (`KvmVm` on Linux, `HvfVm`/`HvfX86Vm` on macOS, `InMemoryVm` everywhere),
//! Mach-O Seatbelt passthrough builder, and parallel child VM teardown helper.

use std::path::{Path, PathBuf};
#[cfg(target_os = "macos")]
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use hypercage_abi::hypervisor::{Arch, HypervisorBackend, HypervisorExit, HypervisorVcpu};
use hypercage_abi::memory::GuestMemory;
use hypercage_abi::ratchet::{FsPathRule, OuterSeccompTightening, PrivilegeRatchet};
use hypercage_abi::syscall::{
    LANDLOCK_ACCESS_FS_EXECUTE, LANDLOCK_ACCESS_FS_READ_FILE, LANDLOCK_ACCESS_FS_WRITE_FILE,
};
use hypercage_abi::vdso::VvarData;
use hypercage_host_security::{SeatbeltPolicy, SeatbeltProfile};
use hypercage_hvf::{
    DarwinUserX86Vcpu, DarwinUserX86Vm, HvfConfig, HvfError, HvfVcpu, HvfVm, HvfX86Vcpu, HvfX86Vm,
    InMemoryVcpu, InMemoryVm,
};
use hypercage_kernel::{
    load_elf64_for_arch_with_interp, min_low_ram_for_elf, GuestKernel, LoadError, SignalDelivery,
    SyscallOutcome,
};
use hypercage_kvm::{KvmConfig, KvmVcpu, KvmVm};
use hypercage_safety::{
    PagePerms, ShareMode, Stage2MapRequest, Stage2Verdict, VmRegionInfo, VM_PROT_READ,
    VM_PROT_WRITE,
};
use hypercage_sys::{validate_stage2_region, ChildStatusWriter};

use crate::hvf_fork::{
    handle_hvf_kill, handle_hvf_wait4, handle_hvf_waitid, spawn_hvf_fork_child, HvfChildrenState,
    HvfLocalRuntime, HvfProcessHooks, ParentCtrlLink,
};
use crate::{
    build_kernel_config, read_cached_host_interp, read_interp_for_config, resolve_initial_shebang,
    RunReport, SandboxConfig, SandboxError,
};

struct PreparedExecve {
    elf_bytes: Vec<u8>,
    interp_bytes: Option<Vec<u8>>,
    argv: Vec<String>,
    envp: Vec<String>,
    virtual_path: String,
    exec_memfd_seals: Option<u32>,
}

/// Resolve up to 4 `#!` shebangs and validate BOTH the target ELF and any `PT_INTERP`
/// dynamic linker BEFORE resetting the guest vCPU / address space. If anything fails
/// (missing binary, missing interpreter, corrupt/wrong-arch ELF, or W^X violation),
/// returns `Err(errno)` while leaving the caller's guest memory 100% intact!
fn prepare_execve_elf<R: PrivilegeRatchet>(
    kernel: &GuestKernel<R>,
    config: Option<&SandboxConfig>,
    arch: Arch,
    req: hypercage_kernel::ExecveRequest,
) -> Result<PreparedExecve, i32> {
    use hypercage_abi::elf::{ParsedElf, PF_W, PF_X};
    use hypercage_abi::errno::{ELOOP, ENOENT, ENOEXEC};
    use hypercage_abi::syscall::AT_FDCWD;

    let mut cur_host_path = req.host_path;
    let mut cur_virtual_path = req.virtual_path;
    let mut cur_argv = if req.argv.is_empty() {
        vec![cur_virtual_path.clone()]
    } else {
        req.argv
    };
    let mut inline_first = req.inline_elf;
    let mut elf_bytes = Vec::new();
    for depth in 0..=4 {
        let bytes = match inline_first.take() {
            Some(b) => b,
            None => std::fs::read(&cur_host_path).map_err(|_| ENOENT)?,
        };
        if let Some((interp_path, opt_arg)) = crate::parse_shebang(&bytes) {
            if depth == 4 {
                return Err(ELOOP);
            }
            let (vp, hp, _) = kernel.fs.resolve(AT_FDCWD, &interp_path)?;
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
        elf_bytes = bytes;
        break;
    }

    let parsed = ParsedElf::parse_for_machine(&elf_bytes, Some(arch.elf_machine()))
        .map_err(|_| ENOEXEC)?;
    if parsed
        .load_segments()
        .any(|s| (s.p_flags & PF_W) != 0 && (s.p_flags & PF_X) != 0)
    {
        return Err(ENOEXEC);
    }

    let interp_bytes = if let Some(ref interp_path) = parsed.interp {
        // Resolve PT_INTERP through the live `kernel.fs` first so `--bind`, dynamic
        // `mount(MS_BIND)`, `chroot`, and `pivot_root` are always honored even across
        // `fork()`, falling back to `SandboxConfig` if needed.
        let bytes = match kernel.fs.resolve(AT_FDCWD, interp_path) {
            Ok((_, hp, _)) => read_cached_host_interp(&hp, interp_path).map_err(|_| ENOENT)?,
            Err(fs_err) => {
                if let Some(c) = config {
                    read_interp_for_config(c, interp_path).map_err(|_| {
                        if fs_err == ENOENT {
                            ENOENT
                        } else {
                            fs_err
                        }
                    })?
                } else {
                    return Err(fs_err);
                }
            }
        };
        let interp_elf = ParsedElf::parse_for_machine(&bytes, Some(arch.elf_machine()))
            .map_err(|_| ENOEXEC)?;
        if interp_elf
            .load_segments()
            .any(|s| (s.p_flags & PF_W) != 0 && (s.p_flags & PF_X) != 0)
        {
            return Err(ENOEXEC);
        }
        Some(bytes)
    } else {
        None
    };

    Ok(PreparedExecve {
        elf_bytes,
        interp_bytes,
        argv: cur_argv,
        envp: req.envp,
        virtual_path: cur_virtual_path,
        exec_memfd_seals: req.exec_memfd_seals,
    })
}

/// Selector for the active hypervisor backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmBackendKind {
    /// Linux `/dev/kvm` x86_64 backend.
    Kvm,
    /// macOS Apple Silicon `Hypervisor.framework` AArch64 backend.
    HvfAarch64,
    /// macOS Intel `Hypervisor.framework` `hv_vmx_*` x86_64 backend.
    HvfX86Vmx,
    /// Non-HVF `x86_64-apple-darwin` native execution backend using XNU `SIGSYS` syscall trapping
    /// (automatic fallback when `sysctl kern.hv_support == 0`, e.g. AMD-hosted macOS Sonoma VMs).
    DarwinUserX86,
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
    DarwinUserX86(DarwinUserX86Vm),
    InMemory(InMemoryVm),
}

/// Unified vCPU handle spawned from [`VmBackend`].
pub enum BackendVcpu {
    Kvm(KvmVcpu),
    HvfAarch64(HvfVcpu),
    HvfX86Vmx(HvfX86Vcpu),
    DarwinUserX86(DarwinUserX86Vcpu),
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
            VmBackendKind::HvfX86Vmx => match HvfX86Vm::new(ram_size) {
                Ok(vm) => Ok(Self::HvfX86Vmx(vm)),
                Err(HvfError::HypervisorUnavailable(_)) => Ok(Self::DarwinUserX86(
                    DarwinUserX86Vm::new(ram_size)
                        .map_err(|e| SandboxError::Backend(e.to_string()))?,
                )),
                Err(e) => Err(SandboxError::Backend(e.to_string())),
            },
            VmBackendKind::DarwinUserX86 => Ok(Self::DarwinUserX86(
                DarwinUserX86Vm::new(ram_size)
                    .map_err(|e| SandboxError::Backend(e.to_string()))?,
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
            Self::DarwinUserX86(vm) => HypervisorBackend::arch(vm),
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
            Self::DarwinUserX86(vm) => vm
                .create_vcpu()
                .map(BackendVcpu::DarwinUserX86)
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
    run_vcpu_loop_with_config(vcpu, kernel, None)
}

/// Full multi-arch execution loop supporting `execve` (in-place Linux ELF reload
/// and Mach-O `HostExecPolicy` Seatbelt passthrough), pending signal delivery,
/// `rt_sigreturn`, `CreateFifo`, vDSO `vvar` refresh, and timeout enforcement.
pub fn run_vcpu_loop_with_config<V, R>(
    vcpu: &mut V,
    kernel: &mut GuestKernel<R>,
    config: Option<&SandboxConfig>,
) -> Result<i32, SandboxError>
where
    V: HypervisorVcpu,
    R: PrivilegeRatchet,
{
    let arch = kernel.config.guest_arch;
    loop {
        if kernel.is_timed_out() {
            return Ok(124);
        }
        match vcpu.run_until_exit().map_err(SandboxError::Backend)? {
            HypervisorExit::Syscall(vregs) => match kernel.handle_vcpu_syscall(vcpu, &vregs) {
                SyscallOutcome::Continue(ret) => {
                    match vregs {
                        hypercage_abi::hypervisor::VcpuRegs::X86_64(ref xregs) => {
                            match kernel.try_deliver_pending_signal(vcpu, xregs, ret) {
                                Ok(Some(SignalDelivery::InvokeHandler { handler_regs, .. })) => {
                                    vcpu.enter_user_with_regs(
                                        &hypercage_abi::hypervisor::VcpuRegs::X86_64(handler_regs),
                                    )
                                    .map_err(SandboxError::Backend)?;
                                    continue;
                                }
                                Ok(Some(SignalDelivery::Terminate(code))) => {
                                    return Ok(code);
                                }
                                _ => {}
                            }
                        }
                        hypercage_abi::hypervisor::VcpuRegs::Aarch64(ref aregs) => {
                            match kernel.try_deliver_pending_signal_aarch64(vcpu, aregs, ret) {
                                Ok(Some(SignalDelivery::InvokeAarch64Handler {
                                    handler_regs,
                                    ..
                                })) => {
                                    vcpu.enter_user_with_regs(
                                        &hypercage_abi::hypervisor::VcpuRegs::Aarch64(handler_regs),
                                    )
                                    .map_err(SandboxError::Backend)?;
                                    continue;
                                }
                                Ok(Some(SignalDelivery::Terminate(code))) => {
                                    return Ok(code);
                                }
                                _ => {}
                            }
                        }
                    }
                    vcpu.complete_syscall(ret).map_err(SandboxError::Backend)?;
                }
                SyscallOutcome::Exit(code) | SyscallOutcome::ThreadExit(code) => {
                    return Ok(code);
                }
                SyscallOutcome::SigReturn(regs) => {
                    vcpu.enter_user_with_regs(&hypercage_abi::hypervisor::VcpuRegs::X86_64(regs))
                        .map_err(SandboxError::Backend)?;
                }
                SyscallOutcome::SigReturnAarch64(regs) => {
                    vcpu.enter_user_with_regs(&hypercage_abi::hypervisor::VcpuRegs::Aarch64(regs))
                        .map_err(SandboxError::Backend)?;
                }
                SyscallOutcome::PidFdOpen(req) => {
                    let ret = match kernel
                        .known_children
                        .lock()
                        .unwrap()
                        .get(&req.pid)
                        .cloned()
                    {
                        Some(flag) => match kernel.fs.pidfd_open(req.pid, req.flags, flag) {
                            Ok(fd) => i64::from(fd),
                            Err(e) => hypercage_abi::errno::neg(e),
                        },
                        None if req.pid == kernel.config.pid as i32 => {
                            let flag = Arc::new(AtomicBool::new(false));
                            match kernel.fs.pidfd_open(req.pid, req.flags, flag) {
                                Ok(fd) => i64::from(fd),
                                Err(e) => hypercage_abi::errno::neg(e),
                            }
                        }
                        None => hypercage_abi::errno::neg(hypercage_abi::errno::ESRCH),
                    };
                    vcpu.complete_syscall(ret).map_err(SandboxError::Backend)?;
                }
                SyscallOutcome::CreateFifo(req) => {
                    let ret = match hypercage_sys::create_fifo(&req.host_path, req.mode) {
                        Ok(()) => 0,
                        Err(e) => hypercage_abi::errno::neg(e),
                    };
                    vcpu.complete_syscall(ret).map_err(SandboxError::Backend)?;
                }
                SyscallOutcome::Execve(req) => {
                    if req.macho.is_some() {
                        if let Some(cfg) = config {
                            let host_cwd = kernel
                                .fs
                                .resolve(hypercage_abi::syscall::AT_FDCWD, ".")
                                .ok()
                                .map(|(_, hp, _)| hp);
                            match run_macho_host_passthrough(
                                cfg,
                                &req.host_path,
                                &req.argv,
                                &req.envp,
                                req.host_exec_sandboxed,
                                host_cwd.as_deref(),
                            ) {
                                Ok(code) => return Ok(code),
                                Err(e) => {
                                    vcpu.complete_syscall(hypercage_abi::errno::neg(e))
                                        .map_err(SandboxError::Backend)?;
                                    continue;
                                }
                            }
                        } else {
                            vcpu.complete_syscall(hypercage_abi::errno::neg(
                                hypercage_abi::errno::ENOEXEC,
                            ))
                            .map_err(SandboxError::Backend)?;
                            continue;
                        }
                    }
                    let mut prep = match prepare_execve_elf(kernel, config, arch, req) {
                        Ok(p) => p,
                        Err(e) => {
                            vcpu.complete_syscall(hypercage_abi::errno::neg(e))
                                .map_err(SandboxError::Backend)?;
                            continue;
                        }
                    };
                    let loaded = match load_elf64_for_arch_with_interp(
                        vcpu,
                        arch,
                        &prep.elf_bytes,
                        &prep.argv,
                        &prep.envp,
                        kernel.config.uid,
                        kernel.config.gid,
                        |interp| {
                            prep.interp_bytes.take().ok_or_else(|| {
                                LoadError::InterpreterReadFailed {
                                    path: interp.to_string(),
                                    detail: "preloaded interpreter missing".to_string(),
                                }
                            })
                        },
                    ) {
                        Ok(img) => img,
                        Err(_) => {
                            vcpu.complete_syscall(hypercage_abi::errno::neg(
                                hypercage_abi::errno::ENOEXEC,
                            ))
                            .map_err(SandboxError::Backend)?;
                            continue;
                        }
                    };
                    let _ = populate_vcpu_vvar(
                        vcpu,
                        loaded.vvar_addr,
                        kernel.config.pid,
                        kernel.config.pid,
                    );
                    kernel.fs.set_exec_memfd(
                        prep.exec_memfd_seals.map(|s| (s, prep.elf_bytes.clone())),
                    );
                    kernel.apply_execve_image(&loaded, prep.virtual_path, prep.argv);
                    if kernel.signals.is_ptrace_traced() {
                        let _ = kernel.signals.queue_to_thread(
                            kernel.tid,
                            hypercage_kernel::PendingSignal {
                                signum: hypercage_abi::syscall::SIGTRAP,
                                si_code: 0,
                                si_pid: kernel.config.pid as i32,
                                si_uid: kernel.config.uid,
                                si_value: None,
                                si_sigsys: None,
                            },
                        );
                    }
                    vcpu.enter_user(loaded.entry_rip, loaded.initial_rsp)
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
                let mut ibuf = [0u8; 15];
                let insn_hex = if vcpu.read_bytes(pc, &mut ibuf).is_ok() {
                    format!(" insn={ibuf:02x?}")
                } else {
                    String::new()
                };
                return Err(SandboxError::Backend(format!(
                    "unhandled guest fault {name} (vec={vector}) at pc={pc:#x} addr={fault_addr:#x} err={error_code:#x}{insn_hex}"
                )));
            }
            HypervisorExit::Interrupted(vregs) => {
                vcpu.enter_user_with_regs(&vregs)
                    .map_err(SandboxError::Backend)?;
            }
            HypervisorExit::Halted => {
                if kernel.is_timed_out() {
                    kernel.signal_process_exit(124);
                    kernel.handle_thread_exit(vcpu);
                    return Ok(124);
                }
                return Ok(0);
            }
        }
    }
}

pub(crate) fn populate_vcpu_vvar<V: HypervisorVcpu>(
    vcpu: &mut V,
    vvar_addr: u64,
    pid: u32,
    tid: u32,
) -> Result<VvarData, SandboxError> {
    if let Some(vvar) = vcpu.populate_vvar_page(vvar_addr, pid, tid) {
        return Ok(vvar);
    }
    let real = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let vvar = VvarData {
        seq: 2,
        pid,
        tid,
        cpu_id: 0,
        node_id: 0,
        tsc_shift: 0,
        tsc_mult: 0,
        flags: 0,
        base_tsc: 0,
        mono_sec: 0,
        mono_nsec: 0,
        real_sec: real.as_secs() as i64,
        real_nsec: i64::from(real.subsec_nanos()),
    };
    if vvar_addr != 0 {
        let _ = vcpu.map_pages(vvar_addr, 4096, hypercage_abi::memory::PagePerms::USER_RW);
        vcpu.write_bytes(vvar_addr, &vvar.to_page())
            .map_err(|e| SandboxError::Backend(format!("vvar write failed: {e}")))?;
        let _ = vcpu.map_pages(vvar_addr, 4096, hypercage_abi::memory::PagePerms::USER_RO);
    }
    Ok(vvar)
}

/// Validate guest RAM Stage-2 admission against `Stage2AdmissionPolicy::strict_sptm()`
/// before launching an HVF or cross-platform backend VM.
pub fn validate_guest_ram_stage2_admission(ram_size: u64) -> Result<(), SandboxError> {
    let req = Stage2MapRequest {
        ipa: 0x0040_0000,
        len: ram_size,
        granule: 16384,
        perms: PagePerms::USER_RW,
        is_private_file_cow: false,
    };
    let region = VmRegionInfo {
        base: 0x0040_0000,
        size: ram_size,
        external_pager: false,
        share_mode: ShareMode::Private,
        shadow_depth: 0,
        is_submap: false,
        protection: VM_PROT_READ | VM_PROT_WRITE,
        max_protection: VM_PROT_READ | VM_PROT_WRITE,
    };
    match validate_stage2_region(&req, &region) {
        Stage2Verdict::Allow => Ok(()),
        Stage2Verdict::Deny(reason) => Err(SandboxError::Backend(format!(
            "Stage-2 SPTM admission denied guest RAM mapping: {reason:?}"
        ))),
    }
}

/// Drive an already-created [`HypervisorVcpu`] (`HvfVcpu`, `HvfX86Vcpu`, or
/// `InMemoryVcpu`) through the full ELF loader, vDSO `vvar` setup, privilege
/// ratchet drop, and syscall execution loop.
pub fn run_elf_on_vcpu<V, R>(
    vcpu: &mut V,
    arch: Arch,
    elf_bytes: &[u8],
    argv: &[String],
    envp: &[String],
    config: &SandboxConfig,
    ratchet: R,
) -> Result<RunReport, SandboxError>
where
    V: HypervisorVcpu,
    R: PrivilegeRatchet,
{
    let t_setup = Instant::now();
    validate_guest_ram_stage2_admission(config.ram_size)?;
    let (resolved_bytes, resolved_argv, resolved_exe) =
        resolve_initial_shebang(elf_bytes, argv, config)?;
    let actual_elf = resolved_bytes.as_deref().unwrap_or(elf_bytes);
    let mut kcfg = build_kernel_config(config, &resolved_argv);
    kcfg.guest_arch = arch;
    if let Some(exe) = resolved_exe {
        kcfg.exe_path = exe;
    }
    let mut manager_ipc: Option<(hypercage_container::ManagerClient, i32)> = None;
    if let Some(ref sock_path) = config.container_socket {
        let host_euid = hypercage_sys::host_euid_egid().0;
        if let Ok(mut client) =
            hypercage_container::ManagerClient::connect(sock_path, Some(host_euid))
        {
            let comm = Path::new(&kcfg.exe_path)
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
    let loaded = load_elf64_for_arch_with_interp(
        vcpu,
        arch,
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
    if let Ok(vvar) = populate_vcpu_vvar(vcpu, loaded.vvar_addr, kernel.config.pid, kernel.config.pid) {
        kernel.set_monotonic_base_at(
            Duration::new(vvar.mono_sec.max(0) as u64, vvar.mono_nsec.max(0) as u32),
            mono_anchor,
        );
    }
    apply_staged_initial_confinement(&mut kernel, config)?;
    vcpu.enter_user(loaded.entry_rip, loaded.initial_rsp)
        .map_err(SandboxError::Backend)?;
    let setup_duration = t_setup.elapsed();
    let t_exec = Instant::now();
    let exit_code = run_vcpu_loop_with_config(vcpu, &mut kernel, Some(config))?;
    if let Some((mut client, vpid)) = manager_ipc {
        let _ = client.process_exit(vpid, (exit_code & 0xFF) << 8);
    }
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

/// Full Apple Silicon AArch64 HVF execution loop supporting:
/// - AArch64 POSIX signal delivery (`rt_sigframe` + `rt_sigreturn`)
/// - 1:1 multi-vCPU `clone(CLONE_VM | CLONE_THREAD)` sibling threads (`hv_vcpu_create` on worker thread)
/// - Cross-process `fork`/`vfork`/`clone` via `posix_spawn("--fork-child <fd>")` + `SCM_RIGHTS`
/// - `wait4`/`waitid`/`kill`/`execve` (ELF reload + Mach-O Seatbelt passthrough)/`CreateFifo`
pub(crate) fn run_hvf_aarch64_loop_internal<R: PrivilegeRatchet + Send + 'static>(
    vcpu: &mut HvfVcpu,
    kernel: &mut GuestKernel<R>,
    config: Option<&SandboxConfig>,
    mut vvar_addr: u64,
    existing_children: Option<Arc<HvfChildrenState>>,
    existing_runtime: Option<Arc<HvfLocalRuntime>>,
    parent_ctrl: Option<Arc<ParentCtrlLink>>,
) -> Result<i32, SandboxError> {
    let worker_handles: Arc<Mutex<Vec<JoinHandle<()>>>> = Arc::new(Mutex::new(Vec::new()));
    let children = existing_children.unwrap_or_else(HvfChildrenState::new);
    let runtime = existing_runtime.unwrap_or_else(|| {
        Arc::new(HvfLocalRuntime {
            pid: kernel.config.pid,
            ppid: Arc::new(AtomicU32::new(kernel.config.ppid)),
            subreaper_pid: kernel.ancestor_subreaper_pid,
            uid: kernel.config.uid,
            pgid: Arc::new(AtomicU32::new(kernel.config.pgid)),
            signals: Arc::clone(&kernel.signals),
            event_bus: kernel.fs.event_bus(),
            futex: Arc::clone(&kernel.futex),
            kicker: vcpu.kicker(),
            lock_backend: kernel.config.host_lock_backend.clone(),
            fs: Some(kernel.fs.clone()),
            child_wstatus: Some(Arc::clone(&kernel.known_child_wstatus)),
            sysvipc: Some(Arc::clone(&kernel.sysvipc)),
        })
    });
    if let Some(ref p) = parent_ctrl {
        let p_fwd = Arc::clone(p);
        kernel
            .fs
            .set_inotify_forward(Arc::new(move |vp, mask, cookie| {
                p_fwd.send_inotify(vp, mask, cookie);
            }));
    }
    {
        let k = runtime.kicker.clone();
        kernel.alarm.set_kicker(Arc::new(move || k.kick()));
    }
    children.attach_runtime(Arc::clone(&runtime), parent_ctrl.clone());
    kernel.process_hooks = Some(Arc::new(HvfProcessHooks {
        self_pid: kernel.config.pid as i32,
        local_pgid: Arc::clone(&runtime.pgid),
        local_ppid: Arc::clone(&runtime.ppid),
        children: Arc::clone(&children),
        parent_ctrl: parent_ctrl.clone(),
    }));
    let cfg_owned = config.cloned();
    let res = run_hvf_aarch64_vcpu_thread(
        vcpu,
        kernel,
        cfg_owned.as_ref(),
        &mut vvar_addr,
        &worker_handles,
        &children,
        &runtime,
        parent_ctrl.as_ref(),
        true,
        false,
        None,
    );
    // Signal peer threads to stop, kick any sibling vCPUs parked inside `hv_vcpu_run()`,
    // and join them cleanly before VM drops so `exit_group` can never deadlock.
    let exit_code = match &res {
        Ok(c) => *c,
        Err(_) => 1,
    };
    kernel.signal_process_exit(exit_code);
    vcpu.kick_all_vcpus();
    let handles: Vec<JoinHandle<()>> = std::mem::take(&mut *worker_handles.lock().unwrap());
    for h in handles {
        let _ = h.join();
    }
    res
}

#[allow(clippy::too_many_arguments)]
fn run_hvf_aarch64_vcpu_thread<R: PrivilegeRatchet + Send + 'static>(
    vcpu: &mut HvfVcpu,
    kernel: &mut GuestKernel<R>,
    config: Option<&SandboxConfig>,
    vvar_addr: &mut u64,
    worker_handles: &Arc<Mutex<Vec<JoinHandle<()>>>>,
    children: &Arc<HvfChildrenState>,
    runtime: &Arc<HvfLocalRuntime>,
    parent_ctrl: Option<&Arc<ParentCtrlLink>>,
    is_main_thread: bool,
    is_waitable_child: bool,
    vfork_handed_off: Option<&Arc<AtomicBool>>,
) -> Result<i32, SandboxError> {
    loop {
        if is_main_thread {
            let remote_pgid = runtime.pgid.load(Ordering::Acquire);
            if remote_pgid != kernel.config.pgid {
                kernel.config.pgid = remote_pgid;
            }
        }
        if kernel.is_timed_out() {
            let _ = children.kill_all(9, kernel.config.pid as i32);
            if !is_waitable_child {
                kernel.signal_process_exit(124);
                vcpu.kick_all_vcpus();
            }
            kernel.handle_thread_exit(vcpu);
            return Ok(124);
        }
        if !is_waitable_child && kernel.futex.is_exiting() {
            kernel.handle_thread_exit(vcpu);
            return Ok(kernel.exit_group_code.load(Ordering::Acquire).max(0));
        }
        match vcpu.run_until_exit().map_err(SandboxError::Backend)? {
            HypervisorExit::Syscall(vregs) => match kernel.handle_vcpu_syscall(vcpu, &vregs) {
                SyscallOutcome::Continue(ret) => {
                    if !is_waitable_child && kernel.futex.is_exiting() {
                        kernel.handle_thread_exit(vcpu);
                        return Ok(kernel.exit_group_code.load(Ordering::Acquire).max(0));
                    }
                    if let hypercage_abi::hypervisor::VcpuRegs::Aarch64(ref aregs) = vregs {
                        match kernel.try_deliver_pending_signal_aarch64(vcpu, aregs, ret) {
                            Ok(Some(SignalDelivery::InvokeAarch64Handler {
                                handler_regs,
                                ..
                            })) => {
                                vcpu.enter_user_with_regs(
                                    &hypercage_abi::hypervisor::VcpuRegs::Aarch64(handler_regs),
                                )
                                .map_err(SandboxError::Backend)?;
                                continue;
                            }
                            Ok(Some(SignalDelivery::Stop(stop_sig))) => {
                                if let Some(p) = parent_ctrl {
                                    p.send_stop(kernel.parent_ns_pid, stop_sig);
                                }
                                match kernel.signals.wait_for_continue(kernel.tid, || {
                                    kernel.is_timed_out() || kernel.futex.is_exiting()
                                }) {
                                    Ok(()) => {
                                        if let Some(p) = parent_ctrl {
                                            p.send_cont(
                                                kernel.parent_ns_pid,
                                                hypercage_abi::syscall::SIGCONT,
                                            );
                                        }
                                        match kernel.try_deliver_pending_signal_aarch64(
                                            vcpu, aregs, ret,
                                        ) {
                                            Ok(Some(SignalDelivery::InvokeAarch64Handler {
                                                handler_regs,
                                                ..
                                            })) => {
                                                vcpu.enter_user_with_regs(
                                                    &hypercage_abi::hypervisor::VcpuRegs::Aarch64(
                                                        handler_regs,
                                                    ),
                                                )
                                                .map_err(SandboxError::Backend)?;
                                                continue;
                                            }
                                            Ok(Some(SignalDelivery::Terminate(code))) => {
                                                if code > 128 {
                                                    kernel.signal_process_exit_signal(code - 128);
                                                } else if !is_waitable_child {
                                                    kernel.signal_process_exit(code);
                                                }
                                                kernel.handle_thread_exit(vcpu);
                                                return Ok(code);
                                            }
                                            _ => {}
                                        }
                                    }
                                    Err(code) => {
                                        if code > 128 {
                                            kernel.signal_process_exit_signal(code - 128);
                                        } else if !is_waitable_child {
                                            kernel.signal_process_exit(code);
                                        }
                                        kernel.handle_thread_exit(vcpu);
                                        return Ok(code);
                                    }
                                }
                            }
                            Ok(Some(SignalDelivery::Terminate(code))) => {
                                if code > 128 {
                                    kernel.signal_process_exit_signal(code - 128);
                                } else if !is_waitable_child {
                                    kernel.signal_process_exit(code);
                                }
                                kernel.handle_thread_exit(vcpu);
                                return Ok(code);
                            }
                            _ => {}
                        }
                    }
                    vcpu.complete_syscall(ret).map_err(SandboxError::Backend)?;
                }
                SyscallOutcome::Exit(code) => {
                    if !is_waitable_child {
                        kernel.signal_process_exit(code);
                        vcpu.kick_all_vcpus();
                    }
                    kernel.handle_thread_exit(vcpu);
                    return Ok(code);
                }
                SyscallOutcome::ThreadExit(code) => {
                    kernel.handle_thread_exit(vcpu);
                    return Ok(code);
                }
                SyscallOutcome::SigReturnAarch64(aregs) => {
                    match kernel.try_deliver_pending_signal_aarch64(
                        vcpu,
                        &aregs,
                        aregs.x[0] as i64,
                    ) {
                        Ok(Some(SignalDelivery::InvokeAarch64Handler { handler_regs, .. })) => {
                            vcpu.enter_user_with_regs(
                                &hypercage_abi::hypervisor::VcpuRegs::Aarch64(handler_regs),
                            )
                            .map_err(SandboxError::Backend)?;
                        }
                        Ok(Some(SignalDelivery::Terminate(code))) => {
                            if code > 128 {
                                kernel.signal_process_exit_signal(code - 128);
                            } else if !is_waitable_child {
                                kernel.signal_process_exit(code);
                            }
                            kernel.handle_thread_exit(vcpu);
                            return Ok(code);
                        }
                        _ => {
                            vcpu.enter_user_with_regs(
                                &hypercage_abi::hypervisor::VcpuRegs::Aarch64(aregs),
                            )
                            .map_err(SandboxError::Backend)?;
                        }
                    }
                }
                SyscallOutcome::SigReturn(regs) => {
                    vcpu.enter_user_with_regs(&hypercage_abi::hypervisor::VcpuRegs::X86_64(regs))
                        .map_err(SandboxError::Backend)?;
                }
                SyscallOutcome::CloneThread(req) => {
                    let Some(child_aregs) = req.child_aarch64_regs else {
                        vcpu.complete_syscall(hypercage_abi::errno::neg(
                            hypercage_abi::errno::ENOSYS,
                        ))
                        .map_err(SandboxError::Backend)?;
                        continue;
                    };
                    if req.parent_tid_ptr != 0 {
                        let _ = vcpu.write_u32(req.parent_tid_ptr, req.child_tid);
                    }
                    if req.set_child_tid && req.child_tid_ptr != 0 {
                        let _ = vcpu.write_u32(req.child_tid_ptr, req.child_tid);
                    }
                    if *vvar_addr != 0 {
                        vcpu.mark_vvar_multithreaded(*vvar_addr);
                    }
                    let clear_ctid = if req.clear_child_tid {
                        req.child_tid_ptr
                    } else {
                        0
                    };
                    let waitable_pid = req.waitable_child_pid;
                    let mut child_kernel = if let Some(gpid) = waitable_pid {
                        let exited_flag = Arc::new(AtomicBool::new(false));
                        kernel.known_children.lock().unwrap().insert(gpid, exited_flag);
                        children.push_inproc_child(gpid, kernel.config.pgid);
                        kernel.clone_for_waitable_vm_child(
                            gpid,
                            clear_ctid,
                            req.clone_fs,
                            req.clone_files,
                            req.clone_sighand,
                            req.clone_newnet,
                            kernel.ratchet.clone_for_thread(),
                        )
                    } else {
                        kernel.clone_for_thread(
                            req.child_tid,
                            clear_ctid,
                            kernel.ratchet.clone_for_thread(),
                        )
                    };
                    let vm_handle = vcpu.clone_vm_handle();
                    let child_cfg = config.cloned();
                    let child_handles = Arc::clone(worker_handles);
                    let child_children = Arc::clone(children);
                    let child_runtime = Arc::clone(runtime);
                    let child_parent_ctrl = parent_ctrl.cloned();
                    let mut child_vvar = *vvar_addr;
                    let vfork_gate: Option<Arc<(Mutex<bool>, std::sync::Condvar)>> =
                        if req.clone_vfork {
                            Some(Arc::new((Mutex::new(false), std::sync::Condvar::new())))
                        } else {
                            None
                        };
                    let child_vfork_gate = vfork_gate.clone();
                    let child_handed_off = Arc::new(AtomicBool::new(false));
                    let child_handed_off_clone = Arc::clone(&child_handed_off);
                    match std::thread::Builder::new()
                        .name(format!("hl-vcpu-{}", req.child_tid))
                        .spawn(move || {
                            let Ok(mut child_vcpu) = vm_handle.spawn_vcpu() else {
                                child_kernel.signals.unregister_thread(child_kernel.tid);
                                if let Some(gpid) = waitable_pid {
                                    child_children.finish_inproc_child(gpid, 1 << 8);
                                }
                                if let Some(ref gate) = child_vfork_gate {
                                    *gate.0.lock().unwrap() = true;
                                    gate.1.notify_all();
                                }
                                return;
                            };
                            let child_res = if child_vcpu
                                .enter_user_with_regs(
                                    &hypercage_abi::hypervisor::VcpuRegs::Aarch64(child_aregs),
                                )
                                .is_ok()
                            {
                                run_hvf_aarch64_vcpu_thread(
                                    &mut child_vcpu,
                                    &mut child_kernel,
                                    child_cfg.as_ref(),
                                    &mut child_vvar,
                                    &child_handles,
                                    &child_children,
                                    &child_runtime,
                                    child_parent_ctrl.as_ref(),
                                    false,
                                    waitable_pid.is_some(),
                                    Some(&child_handed_off_clone),
                                )
                            } else {
                                Ok(1)
                            };
                            if let Some(gpid) = waitable_pid {
                                if !child_handed_off_clone.load(Ordering::Acquire) {
                                    let code = child_res.unwrap_or(1);
                                    let term_sig = child_kernel
                                        .exit_group_signal
                                        .load(Ordering::Acquire);
                                    let wstatus = if term_sig > 0 {
                                        term_sig & 0x7F
                                    } else {
                                        (code & 0xFF) << 8
                                    };
                                    child_children.finish_inproc_child(gpid, wstatus);
                                }
                            }
                            if let Some(ref gate) = child_vfork_gate {
                                *gate.0.lock().unwrap() = true;
                                gate.1.notify_all();
                            }
                        }) {
                        Ok(handle) => {
                            worker_handles.lock().unwrap().push(handle);
                            if let Some(ref gate) = vfork_gate {
                                let deadline = Instant::now() + Duration::from_secs(10);
                                let mut done = gate.0.lock().unwrap();
                                while !*done && !kernel.is_timed_out() && !kernel.futex.is_exiting() {
                                    let now = Instant::now();
                                    if now >= deadline {
                                        break;
                                    }
                                    let (g, _) = gate
                                        .1
                                        .wait_timeout(done, (deadline - now).min(Duration::from_millis(20)))
                                        .unwrap();
                                    done = g;
                                }
                            }
                            vcpu.complete_syscall(i64::from(req.child_tid))
                                .map_err(SandboxError::Backend)?;
                        }
                        Err(_) => {
                            if let Some(gpid) = waitable_pid {
                                children.finish_inproc_child(gpid, 1 << 8);
                            }
                            vcpu.complete_syscall(hypercage_abi::errno::neg(
                                hypercage_abi::errno::EAGAIN,
                            ))
                            .map_err(SandboxError::Backend)?;
                        }
                    }
                }
                SyscallOutcome::Fork(req) => {
                    if req.parent_tid_ptr != 0 {
                        let _ = vcpu.write_u32(req.parent_tid_ptr, req.child_guest_pid as u32);
                    }
                    match spawn_hvf_fork_child(vcpu, kernel, &req, *vvar_addr, children) {
                        Ok(gpid) => {
                            if req.parent_tid_ptr != 0 && gpid != req.child_guest_pid {
                                let _ = vcpu.write_u32(req.parent_tid_ptr, gpid as u32);
                            }
                            if req.pidfd_ptr != 0 {
                                let flag = kernel
                                    .known_children
                                    .lock()
                                    .unwrap()
                                    .get(&gpid)
                                    .cloned()
                                    .unwrap_or_else(|| Arc::new(AtomicBool::new(false)));
                                if let Ok(pfd) = kernel.fs.pidfd_open(gpid, 0, flag) {
                                    let _ = vcpu.write_u32(req.pidfd_ptr, pfd as u32);
                                }
                            }
                            vcpu.complete_syscall(i64::from(gpid))
                                .map_err(SandboxError::Backend)?;
                        }
                        Err(e) => {
                            vcpu.complete_syscall(hypercage_abi::errno::neg(e))
                                .map_err(SandboxError::Backend)?;
                        }
                    }
                }
                SyscallOutcome::Wait4(req) => {
                    let ret = handle_hvf_wait4(vcpu, kernel, children, req);
                    if kernel.is_timed_out() {
                        let _ = children.kill_all(9, kernel.config.pid as i32);
                        kernel.signal_process_exit(124);
                        return Ok(124);
                    }
                    if let hypercage_abi::hypervisor::VcpuRegs::Aarch64(ref aregs) = vregs {
                        match kernel.try_deliver_pending_signal_aarch64(vcpu, aregs, ret) {
                            Ok(Some(SignalDelivery::InvokeAarch64Handler {
                                handler_regs,
                                ..
                            })) => {
                                vcpu.enter_user_with_regs(
                                    &hypercage_abi::hypervisor::VcpuRegs::Aarch64(handler_regs),
                                )
                                .map_err(SandboxError::Backend)?;
                                continue;
                            }
                            Ok(Some(SignalDelivery::Terminate(code))) => {
                                if code > 128 {
                                    kernel.signal_process_exit_signal(code - 128);
                                } else if !is_waitable_child {
                                    kernel.signal_process_exit(code);
                                }
                                kernel.handle_thread_exit(vcpu);
                                return Ok(code);
                            }
                            _ => {}
                        }
                    }
                    vcpu.complete_syscall(ret).map_err(SandboxError::Backend)?;
                }
                SyscallOutcome::WaitId(req) => {
                    let ret = handle_hvf_waitid(vcpu, kernel, children, req);
                    if kernel.is_timed_out() {
                        let _ = children.kill_all(9, kernel.config.pid as i32);
                        kernel.signal_process_exit(124);
                        return Ok(124);
                    }
                    if let hypercage_abi::hypervisor::VcpuRegs::Aarch64(ref aregs) = vregs {
                        match kernel.try_deliver_pending_signal_aarch64(vcpu, aregs, ret) {
                            Ok(Some(SignalDelivery::InvokeAarch64Handler {
                                handler_regs,
                                ..
                            })) => {
                                vcpu.enter_user_with_regs(
                                    &hypercage_abi::hypervisor::VcpuRegs::Aarch64(handler_regs),
                                )
                                .map_err(SandboxError::Backend)?;
                                continue;
                            }
                            Ok(Some(SignalDelivery::Terminate(code))) => {
                                if code > 128 {
                                    kernel.signal_process_exit_signal(code - 128);
                                } else if !is_waitable_child {
                                    kernel.signal_process_exit(code);
                                }
                                kernel.handle_thread_exit(vcpu);
                                return Ok(code);
                            }
                            _ => {}
                        }
                    }
                    vcpu.complete_syscall(ret).map_err(SandboxError::Backend)?;
                }
                SyscallOutcome::Kill(req) => {
                    let ret = handle_hvf_kill(
                        kernel,
                        children,
                        parent_ctrl,
                        is_waitable_child,
                        req,
                    );
                    if let hypercage_abi::hypervisor::VcpuRegs::Aarch64(ref aregs) = vregs {
                        match kernel.try_deliver_pending_signal_aarch64(vcpu, aregs, ret) {
                            Ok(Some(SignalDelivery::InvokeAarch64Handler {
                                handler_regs,
                                ..
                            })) => {
                                vcpu.enter_user_with_regs(
                                    &hypercage_abi::hypervisor::VcpuRegs::Aarch64(handler_regs),
                                )
                                .map_err(SandboxError::Backend)?;
                                continue;
                            }
                            Ok(Some(SignalDelivery::Terminate(code))) => {
                                if code > 128 {
                                    kernel.signal_process_exit_signal(code - 128);
                                } else if !is_waitable_child {
                                    kernel.signal_process_exit(code);
                                }
                                kernel.handle_thread_exit(vcpu);
                                return Ok(code);
                            }
                            _ => {}
                        }
                    }
                    vcpu.complete_syscall(ret).map_err(SandboxError::Backend)?;
                }
                SyscallOutcome::PidFdOpen(req) => {
                    let ret = match kernel
                        .known_children
                        .lock()
                        .unwrap()
                        .get(&req.pid)
                        .cloned()
                    {
                        Some(flag) => match kernel.fs.pidfd_open(req.pid, req.flags, flag) {
                            Ok(fd) => i64::from(fd),
                            Err(e) => hypercage_abi::errno::neg(e),
                        },
                        None if req.pid == kernel.config.pid as i32 => {
                            let flag = Arc::new(AtomicBool::new(false));
                            match kernel.fs.pidfd_open(req.pid, req.flags, flag) {
                                Ok(fd) => i64::from(fd),
                                Err(e) => hypercage_abi::errno::neg(e),
                            }
                        }
                        None => hypercage_abi::errno::neg(hypercage_abi::errno::ESRCH),
                    };
                    vcpu.complete_syscall(ret).map_err(SandboxError::Backend)?;
                }
                SyscallOutcome::CreateFifo(req) => {
                    let ret = match hypercage_sys::create_fifo(&req.host_path, req.mode) {
                        Ok(()) => 0,
                        Err(e) => hypercage_abi::errno::neg(e),
                    };
                    vcpu.complete_syscall(ret).map_err(SandboxError::Backend)?;
                }
                SyscallOutcome::Execve(req) => {
                    if is_waitable_child && req.macho.is_none() {
                        if let Err(e) = prepare_execve_elf(kernel, config, Arch::Aarch64, req.clone()) {
                            vcpu.complete_syscall(hypercage_abi::errno::neg(e))
                                .map_err(SandboxError::Backend)?;
                            continue;
                        }
                        if let hypercage_abi::hypervisor::VcpuRegs::Aarch64(aregs) = vregs {
                            let mut exec_aregs = aregs;
                            exec_aregs.pc = aregs.pc.saturating_sub(4);
                            let gpid = kernel.config.pid as i32;
                            let fork_req = hypercage_kernel::ForkRequest {
                                child_guest_pid: gpid,
                                child_regs: hypercage_abi::structs::GuestRegs::default(),
                                child_aarch64_regs: Some(exec_aregs),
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
                            children.remove_inproc_child(gpid);
                            match spawn_hvf_fork_child(vcpu, kernel, &fork_req, *vvar_addr, children)
                            {
                                Ok(_) => {
                                    if let Some(flag) = vfork_handed_off {
                                        flag.store(true, Ordering::Release);
                                    }
                                    kernel.handle_thread_exit(vcpu);
                                    return Ok(0);
                                }
                                Err(e) => {
                                    children.push_inproc_child(gpid, kernel.config.pgid);
                                    vcpu.complete_syscall(hypercage_abi::errno::neg(e))
                                        .map_err(SandboxError::Backend)?;
                                    continue;
                                }
                            }
                        }
                    }
                    if req.macho.is_some() {
                        if let Some(cfg) = config {
                            let host_cwd = kernel
                                .fs
                                .resolve(hypercage_abi::syscall::AT_FDCWD, ".")
                                .ok()
                                .map(|(_, hp, _)| hp);
                            match run_macho_host_passthrough(
                                cfg,
                                &req.host_path,
                                &req.argv,
                                &req.envp,
                                req.host_exec_sandboxed,
                                host_cwd.as_deref(),
                            ) {
                                Ok(code) => return Ok(code),
                                Err(e) => {
                                    vcpu.complete_syscall(hypercage_abi::errno::neg(e))
                                        .map_err(SandboxError::Backend)?;
                                    continue;
                                }
                            }
                        } else {
                            vcpu.complete_syscall(hypercage_abi::errno::neg(
                                hypercage_abi::errno::ENOEXEC,
                            ))
                            .map_err(SandboxError::Backend)?;
                            continue;
                        }
                    }
                    let mut prep = match prepare_execve_elf(kernel, config, Arch::Aarch64, req) {
                        Ok(p) => p,
                        Err(e) => {
                            vcpu.complete_syscall(hypercage_abi::errno::neg(e))
                                .map_err(SandboxError::Backend)?;
                            continue;
                        }
                    };
                    let _ = vcpu.reset();
                    let loaded = match load_elf64_for_arch_with_interp(
                        vcpu,
                        Arch::Aarch64,
                        &prep.elf_bytes,
                        &prep.argv,
                        &prep.envp,
                        kernel.config.uid,
                        kernel.config.gid,
                        |interp| {
                            prep.interp_bytes.take().ok_or_else(|| {
                                LoadError::InterpreterReadFailed {
                                    path: interp.to_string(),
                                    detail: "preloaded interpreter missing".to_string(),
                                }
                            })
                        },
                    ) {
                        Ok(img) => img,
                        Err(_) => {
                            vcpu.complete_syscall(hypercage_abi::errno::neg(
                                hypercage_abi::errno::ENOEXEC,
                            ))
                            .map_err(SandboxError::Backend)?;
                            continue;
                        }
                    };
                    *vvar_addr = loaded.vvar_addr;
                    let _ = vcpu.populate_vvar(
                        loaded.vvar_addr,
                        kernel.config.pid,
                        kernel.config.pid,
                    );
                    kernel.fs.set_exec_memfd(
                        prep.exec_memfd_seals.map(|s| (s, prep.elf_bytes.clone())),
                    );
                    kernel.apply_execve_image(&loaded, prep.virtual_path, prep.argv);
                    if kernel.signals.is_ptrace_traced() {
                        let _ = kernel.signals.queue_to_thread(
                            kernel.tid,
                            hypercage_kernel::PendingSignal {
                                signum: hypercage_abi::syscall::SIGTRAP,
                                si_code: 0,
                                si_pid: kernel.config.pid as i32,
                                si_uid: kernel.config.uid,
                                si_value: None,
                                si_sigsys: None,
                            },
                        );
                    }
                    vcpu.enter_user(loaded.entry_rip, loaded.initial_rsp)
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
                let rlim_stack = kernel.rlimits.lock().unwrap()
                    [hypercage_abi::syscall::RLIMIT_STACK as usize]
                    .rlim_cur;
                if let Some(fault_regs) = vcpu.read_fault_regs(pc) {
                    if matches!(vector, 0x24 | 0x25)
                        && kernel.vma.handle_growsdown_fault(vcpu, fault_addr, rlim_stack)
                    {
                        vcpu.enter_user_with_regs(
                            &hypercage_abi::hypervisor::VcpuRegs::Aarch64(fault_regs),
                        )
                        .map_err(SandboxError::Backend)?;
                        continue;
                    }
                    match kernel.try_deliver_fault_signal_aarch64(
                        vcpu,
                        vector,
                        fault_addr,
                        error_code,
                        &fault_regs,
                    ) {
                        Ok(Some(SignalDelivery::InvokeAarch64Handler { handler_regs, .. })) => {
                            vcpu.enter_user_with_regs(
                                &hypercage_abi::hypervisor::VcpuRegs::Aarch64(handler_regs),
                            )
                            .map_err(SandboxError::Backend)?;
                            continue;
                        }
                        Ok(Some(SignalDelivery::Terminate(code))) => {
                            if code > 128 {
                                kernel.signal_process_exit_signal(code - 128);
                            } else if !is_waitable_child {
                                kernel.signal_process_exit(code);
                            }
                            kernel.handle_thread_exit(vcpu);
                            return Ok(code);
                        }
                        Err(_) => {
                            let sig = hypercage_kernel::sync::aarch64_fault_vector_to_signal(vector)
                                .unwrap_or(hypercage_abi::syscall::SIGSEGV)
                                as i32;
                            kernel.signal_process_exit_signal(sig);
                            kernel.handle_thread_exit(vcpu);
                            return Ok(128 + sig);
                        }
                        _ => {}
                    }
                }
                if parent_ctrl.is_some() {
                    let sig = hypercage_kernel::sync::aarch64_fault_vector_to_signal(vector)
                        .unwrap_or(hypercage_abi::syscall::SIGSEGV)
                        as i32;
                    kernel.signal_process_exit_signal(sig);
                    kernel.handle_thread_exit(vcpu);
                    return Ok(128 + sig);
                }
                let mut ibuf = [0u8; 15];
                let insn_hex = if vcpu.read_bytes(pc, &mut ibuf).is_ok() {
                    format!(" insn={ibuf:02x?}")
                } else {
                    String::new()
                };
                return Err(SandboxError::Backend(format!(
                    "unhandled guest fault {name} (vec={vector}) at pc={pc:#x} addr={fault_addr:#x} err={error_code:#x}{insn_hex}"
                )));
            }
            HypervisorExit::Interrupted(vregs) => {
                if !is_waitable_child && kernel.futex.is_exiting() {
                    kernel.handle_thread_exit(vcpu);
                    return Ok(kernel.exit_group_code.load(Ordering::Acquire).max(0));
                }
                if let hypercage_abi::hypervisor::VcpuRegs::Aarch64(ref aregs) = vregs {
                    match kernel.try_deliver_pending_signal_aarch64(
                        vcpu,
                        aregs,
                        aregs.x[0] as i64,
                    ) {
                        Ok(Some(SignalDelivery::InvokeAarch64Handler { handler_regs, .. })) => {
                            vcpu.enter_user_with_regs(
                                &hypercage_abi::hypervisor::VcpuRegs::Aarch64(handler_regs),
                            )
                            .map_err(SandboxError::Backend)?;
                            continue;
                        }
                        Ok(Some(SignalDelivery::Terminate(code))) => {
                            if code > 128 {
                                kernel.signal_process_exit_signal(code - 128);
                            } else if !is_waitable_child {
                                kernel.signal_process_exit(code);
                            }
                            kernel.handle_thread_exit(vcpu);
                            return Ok(code);
                        }
                        _ => {}
                    }
                }
                vcpu.enter_user_with_regs(&vregs)
                    .map_err(SandboxError::Backend)?;
            }
            HypervisorExit::Halted => {
                if kernel.is_timed_out() {
                    kernel.signal_process_exit(124);
                    kernel.handle_thread_exit(vcpu);
                    return Ok(124);
                }
                return Ok(0);
            }
        }
    }
}

/// Full `DarwinUserX86` (`x86_64-apple-darwin` non-HVF `SIGSYS` backend) execution
/// loop supporting multi-threaded `clone(CLONE_THREAD)`, cross-process `fork()` via
/// `posix_spawn("--fork-child")`, `execve` with shebang + dynamic linker + Mach-O
/// Seatbelt passthrough, `wait4`/`waitid`/`kill`/`pidfd_open`, and x86_64 signal delivery.
pub(crate) fn run_darwin_x86_loop_internal<R: PrivilegeRatchet + Send + 'static>(
    vcpu: &mut DarwinUserX86Vcpu,
    kernel: &mut GuestKernel<R>,
    config: Option<&SandboxConfig>,
    mut vvar_addr: u64,
    existing_children: Option<Arc<HvfChildrenState>>,
    existing_runtime: Option<Arc<HvfLocalRuntime>>,
    parent_ctrl: Option<Arc<ParentCtrlLink>>,
) -> Result<i32, SandboxError> {
    let worker_handles: Arc<Mutex<Vec<JoinHandle<()>>>> = Arc::new(Mutex::new(Vec::new()));
    let children = existing_children.unwrap_or_else(HvfChildrenState::new);
    let runtime = existing_runtime.unwrap_or_else(|| {
        Arc::new(HvfLocalRuntime {
            pid: kernel.config.pid,
            ppid: Arc::new(AtomicU32::new(kernel.config.ppid)),
            subreaper_pid: kernel.ancestor_subreaper_pid,
            uid: kernel.config.uid,
            pgid: Arc::new(AtomicU32::new(kernel.config.pgid)),
            signals: Arc::clone(&kernel.signals),
            event_bus: kernel.fs.event_bus(),
            futex: Arc::clone(&kernel.futex),
            kicker: vcpu.kicker(),
            lock_backend: kernel.config.host_lock_backend.clone(),
            fs: Some(kernel.fs.clone()),
            child_wstatus: Some(Arc::clone(&kernel.known_child_wstatus)),
            sysvipc: Some(Arc::clone(&kernel.sysvipc)),
        })
    });
    if let Some(ref p) = parent_ctrl {
        let p_fwd = Arc::clone(p);
        kernel
            .fs
            .set_inotify_forward(Arc::new(move |vp, mask, cookie| {
                p_fwd.send_inotify(vp, mask, cookie);
            }));
    }
    {
        let k = runtime.kicker.clone();
        kernel.alarm.set_kicker(Arc::new(move || k.kick()));
    }
    children.attach_runtime(Arc::clone(&runtime), parent_ctrl.clone());
    kernel.process_hooks = Some(Arc::new(HvfProcessHooks {
        self_pid: kernel.config.pid as i32,
        local_pgid: Arc::clone(&runtime.pgid),
        local_ppid: Arc::clone(&runtime.ppid),
        children: Arc::clone(&children),
        parent_ctrl: parent_ctrl.clone(),
    }));
    vcpu.set_deadline(kernel.execution_deadline);
    let res = run_darwin_x86_vcpu_thread(
        vcpu,
        kernel,
        config,
        &mut vvar_addr,
        &worker_handles,
        &children,
        &runtime,
        parent_ctrl.as_ref(),
        true,
        false,
        None,
    );
    let handles: Vec<JoinHandle<()>> = std::mem::take(&mut *worker_handles.lock().unwrap());
    for h in handles {
        let _ = h.join();
    }
    res
}

#[allow(clippy::too_many_arguments)]
fn run_darwin_x86_vcpu_thread<R: PrivilegeRatchet + Send + 'static>(
    vcpu: &mut DarwinUserX86Vcpu,
    kernel: &mut GuestKernel<R>,
    config: Option<&SandboxConfig>,
    vvar_addr: &mut u64,
    worker_handles: &Arc<Mutex<Vec<JoinHandle<()>>>>,
    children: &Arc<HvfChildrenState>,
    runtime: &Arc<HvfLocalRuntime>,
    parent_ctrl: Option<&Arc<ParentCtrlLink>>,
    is_main_thread: bool,
    is_waitable_child: bool,
    vfork_handed_off: Option<&Arc<AtomicBool>>,
) -> Result<i32, SandboxError> {
    loop {
        if kernel.is_timed_out() {
            let _ = children.kill_all(9, kernel.config.pid as i32);
            kernel.signal_process_exit(124);
            kernel.handle_thread_exit(vcpu);
            return Ok(124);
        }
        if !is_waitable_child && kernel.futex.is_exiting() {
            kernel.handle_thread_exit(vcpu);
            return Ok(kernel.exit_group_code.load(Ordering::Acquire).max(0));
        }
        match vcpu.run_until_exit().map_err(SandboxError::Backend)? {
            HypervisorExit::Syscall(vregs) => match kernel.handle_vcpu_syscall(vcpu, &vregs) {
                SyscallOutcome::Continue(ret) => {
                    if vregs.raw_syscall_nr() == hypercage_abi::syscall::SYS_PRCTL {
                        vcpu.set_tsc_sigsegv(kernel.tsc_mode.load(Ordering::Acquire) == 2);
                    }
                    if !is_waitable_child && kernel.futex.is_exiting() {
                        kernel.handle_thread_exit(vcpu);
                        return Ok(kernel.exit_group_code.load(Ordering::Acquire).max(0));
                    }
                    if let hypercage_abi::hypervisor::VcpuRegs::X86_64(ref xregs) = vregs {
                        match kernel.try_deliver_pending_signal(vcpu, xregs, ret) {
                            Ok(Some(SignalDelivery::InvokeHandler { handler_regs, .. })) => {
                                vcpu.enter_user_with_regs(
                                    &hypercage_abi::hypervisor::VcpuRegs::X86_64(handler_regs),
                                )
                                .map_err(SandboxError::Backend)?;
                                continue;
                            }
                            Ok(Some(SignalDelivery::Stop(stop_sig))) => {
                                let mut stop_regs = *xregs;
                                stop_regs.rax = ret as u64;
                                if let Some(p) = parent_ctrl {
                                    p.set_stopped_regs(Some((stop_regs, vcpu.fs_base(), stop_sig)));
                                    p.send_stop(kernel.parent_ns_pid, stop_sig);
                                }
                                match kernel.signals.wait_for_continue(kernel.tid, || {
                                    kernel.is_timed_out() || kernel.futex.is_exiting()
                                }) {
                                    Ok(()) => {
                                        let mod_regs = parent_ctrl
                                            .and_then(|p| p.take_modified_stopped_regs());
                                        if let Some(p) = parent_ctrl {
                                            if !kernel.signals.is_ptrace_traced() {
                                                p.send_cont(
                                                    kernel.parent_ns_pid,
                                                    hypercage_abi::syscall::SIGCONT,
                                                );
                                            }
                                        }
                                        let base_regs = mod_regs.unwrap_or(*xregs);
                                        let base_ret = mod_regs.map_or(ret, |r| r.rax as i64);
                                        match kernel.try_deliver_pending_signal(
                                            vcpu,
                                            &base_regs,
                                            base_ret,
                                        ) {
                                            Ok(Some(SignalDelivery::InvokeHandler {
                                                handler_regs,
                                                ..
                                            })) => {
                                                vcpu.enter_user_with_regs(
                                                    &hypercage_abi::hypervisor::VcpuRegs::X86_64(
                                                        handler_regs,
                                                    ),
                                                )
                                                .map_err(SandboxError::Backend)?;
                                                continue;
                                            }
                                            Ok(Some(SignalDelivery::Terminate(code))) => {
                                                if code > 128 {
                                                    kernel.signal_process_exit_signal(code - 128);
                                                } else if !is_waitable_child {
                                                    kernel.signal_process_exit(code);
                                                }
                                                kernel.handle_thread_exit(vcpu);
                                                return Ok(code);
                                            }
                                            _ => {
                                                if let Some(mr) = mod_regs {
                                                    vcpu.enter_user_with_regs(
                                                        &hypercage_abi::hypervisor::VcpuRegs::X86_64(mr),
                                                    )
                                                    .map_err(SandboxError::Backend)?;
                                                    continue;
                                                }
                                            }
                                        }
                                    }
                                    Err(code) => {
                                        if let Some(p) = parent_ctrl {
                                            p.set_stopped_regs(None);
                                        }
                                        if code > 128 {
                                            kernel.signal_process_exit_signal(code - 128);
                                        } else if !is_waitable_child {
                                            kernel.signal_process_exit(code);
                                        }
                                        kernel.handle_thread_exit(vcpu);
                                        return Ok(code);
                                    }
                                }
                            }
                            Ok(Some(SignalDelivery::Terminate(code))) => {
                                if code > 128 {
                                    kernel.signal_process_exit_signal(code - 128);
                                } else if !is_waitable_child {
                                    kernel.signal_process_exit(code);
                                }
                                kernel.handle_thread_exit(vcpu);
                                return Ok(code);
                            }
                            _ => {}
                        }
                    }
                    vcpu.complete_syscall(ret).map_err(SandboxError::Backend)?;
                }
                SyscallOutcome::Exit(code) => {
                    if !is_waitable_child {
                        kernel.signal_process_exit(code);
                    }
                    kernel.handle_thread_exit(vcpu);
                    return Ok(code);
                }
                SyscallOutcome::ThreadExit(code) => {
                    kernel.handle_thread_exit(vcpu);
                    if is_main_thread {
                        let handles: Vec<JoinHandle<()>> =
                            std::mem::take(&mut *worker_handles.lock().unwrap());
                        for h in handles {
                            let _ = h.join();
                        }
                    }
                    return Ok(code);
                }
                SyscallOutcome::SigReturn(xregs) => {
                    match kernel.try_deliver_async_interrupt_signal(vcpu, &xregs) {
                        Ok(Some(SignalDelivery::InvokeHandler { handler_regs, .. })) => {
                            vcpu.enter_user_with_regs(
                                &hypercage_abi::hypervisor::VcpuRegs::X86_64(handler_regs),
                            )
                            .map_err(SandboxError::Backend)?;
                        }
                        Ok(Some(SignalDelivery::Stop(stop_sig))) => {
                            if let Some(p) = parent_ctrl {
                                p.set_stopped_regs(Some((xregs, vcpu.fs_base(), stop_sig)));
                                p.send_stop(kernel.parent_ns_pid, stop_sig);
                            }
                            match kernel.signals.wait_for_continue(kernel.tid, || {
                                kernel.is_timed_out() || kernel.futex.is_exiting()
                            }) {
                                Ok(()) => {
                                    let mod_regs = parent_ctrl
                                        .and_then(|p| p.take_modified_stopped_regs());
                                    if let Some(p) = parent_ctrl {
                                        if !kernel.signals.is_ptrace_traced() {
                                            p.send_cont(
                                                kernel.parent_ns_pid,
                                                hypercage_abi::syscall::SIGCONT,
                                            );
                                        }
                                    }
                                    let base_regs = mod_regs.unwrap_or(xregs);
                                    match kernel.try_deliver_async_interrupt_signal(vcpu, &base_regs)
                                    {
                                        Ok(Some(SignalDelivery::InvokeHandler {
                                            handler_regs,
                                            ..
                                        })) => {
                                            vcpu.enter_user_with_regs(
                                                &hypercage_abi::hypervisor::VcpuRegs::X86_64(
                                                    handler_regs,
                                                ),
                                            )
                                            .map_err(SandboxError::Backend)?;
                                        }
                                        Ok(Some(SignalDelivery::Terminate(code))) => {
                                            if code > 128 {
                                                kernel.signal_process_exit_signal(code - 128);
                                            } else if !is_waitable_child {
                                                kernel.signal_process_exit(code);
                                            }
                                            kernel.handle_thread_exit(vcpu);
                                            return Ok(code);
                                        }
                                        _ => {
                                            vcpu.enter_user_with_regs(
                                                &hypercage_abi::hypervisor::VcpuRegs::X86_64(
                                                    base_regs,
                                                ),
                                            )
                                            .map_err(SandboxError::Backend)?;
                                        }
                                    }
                                }
                                Err(code) => {
                                    if code > 128 {
                                        kernel.signal_process_exit_signal(code - 128);
                                    } else if !is_waitable_child {
                                        kernel.signal_process_exit(code);
                                    }
                                    kernel.handle_thread_exit(vcpu);
                                    return Ok(code);
                                }
                            }
                        }
                        Ok(Some(SignalDelivery::Terminate(code))) => {
                            if code > 128 {
                                kernel.signal_process_exit_signal(code - 128);
                            } else if !is_waitable_child {
                                kernel.signal_process_exit(code);
                            }
                            kernel.handle_thread_exit(vcpu);
                            return Ok(code);
                        }
                        _ => {
                            vcpu.enter_user_with_regs(
                                &hypercage_abi::hypervisor::VcpuRegs::X86_64(xregs),
                            )
                            .map_err(SandboxError::Backend)?;
                        }
                    }
                }
                SyscallOutcome::CloneThread(req) => {
                    if req.parent_tid_ptr != 0 {
                        let _ = vcpu.write_u32(req.parent_tid_ptr, req.child_tid);
                    }
                    if req.set_child_tid && req.child_tid_ptr != 0 {
                        let _ = vcpu.write_u32(req.child_tid_ptr, req.child_tid);
                    }
                    let clear_ctid = if req.clear_child_tid {
                        req.child_tid_ptr
                    } else {
                        0
                    };
                    let waitable_pid = req.waitable_child_pid;
                    let mut child_kernel = if let Some(gpid) = waitable_pid {
                        let exited_flag = Arc::new(AtomicBool::new(false));
                        kernel.known_children.lock().unwrap().insert(gpid, exited_flag);
                        children.push_inproc_child(gpid, kernel.config.pgid);
                        kernel.clone_for_waitable_vm_child(
                            gpid,
                            clear_ctid,
                            req.clone_fs,
                            req.clone_files,
                            req.clone_sighand,
                            req.clone_newnet,
                            kernel.ratchet.clone_for_thread(),
                        )
                    } else {
                        kernel.clone_for_thread(
                            req.child_tid,
                            clear_ctid,
                            kernel.ratchet.clone_for_thread(),
                        )
                    };
                    let Ok(vm_handle) = vcpu.clone_vm_handle() else {
                        if let Some(gpid) = waitable_pid {
                            children.finish_inproc_child(gpid, 1 << 8);
                        }
                        vcpu.complete_syscall(hypercage_abi::errno::neg(
                            hypercage_abi::errno::EAGAIN,
                        ))
                        .map_err(SandboxError::Backend)?;
                        continue;
                    };
                    let child_regs = req.child_regs;
                    let child_tls = req.child_tls;
                    let parent_fs = vcpu.fs_base();
                    let child_cfg = config.cloned();
                    let child_handles = Arc::clone(worker_handles);
                    let child_children = Arc::clone(children);
                    let child_runtime = Arc::clone(runtime);
                    let child_parent_ctrl = parent_ctrl.cloned();
                    let mut child_vvar = *vvar_addr;
                    let vfork_gate: Option<Arc<(Mutex<bool>, std::sync::Condvar)>> =
                        if req.clone_vfork {
                            Some(Arc::new((Mutex::new(false), std::sync::Condvar::new())))
                        } else {
                            None
                        };
                    let child_vfork_gate = vfork_gate.clone();
                    let child_handed_off = Arc::new(AtomicBool::new(false));
                    let child_handed_off_clone = Arc::clone(&child_handed_off);
                    match std::thread::Builder::new()
                        .name(format!("darwin-x86-vcpu-{}", req.child_tid))
                        .spawn(move || {
                            let Ok(mut child_vcpu) = vm_handle.spawn_vcpu() else {
                                child_kernel.signals.unregister_thread(child_kernel.tid);
                                if let Some(gpid) = waitable_pid {
                                    child_children.finish_inproc_child(gpid, 1 << 8);
                                }
                                if let Some(ref gate) = child_vfork_gate {
                                    *gate.0.lock().unwrap() = true;
                                    gate.1.notify_all();
                                }
                                return;
                            };
                            let _ = child_vcpu.set_fs_base(child_tls.unwrap_or(parent_fs));
                            child_vcpu.set_deadline(child_kernel.execution_deadline);
                            let child_code: i32 = if child_vcpu
                                .enter_user_with_regs(
                                    &hypercage_abi::hypervisor::VcpuRegs::X86_64(child_regs),
                                )
                                .is_ok()
                            {
                                match run_darwin_x86_vcpu_thread(
                                    &mut child_vcpu,
                                    &mut child_kernel,
                                    child_cfg.as_ref(),
                                    &mut child_vvar,
                                    &child_handles,
                                    &child_children,
                                    &child_runtime,
                                    child_parent_ctrl.as_ref(),
                                    false,
                                    waitable_pid.is_some(),
                                    Some(&child_handed_off_clone),
                                ) {
                                    Ok(code) => code,
                                    Err(e) => {
                                        eprintln!("[darwin-x86-vcpu] worker thread error: {e}");
                                        child_kernel.signal_process_exit_signal(11);
                                        child_kernel.handle_thread_exit(&mut child_vcpu);
                                        128 + 11
                                    }
                                }
                            } else {
                                child_kernel.handle_thread_exit(&mut child_vcpu);
                                1
                            };
                            if let Some(gpid) = waitable_pid {
                                if !child_handed_off_clone.load(Ordering::Acquire) {
                                    let code = child_code;
                                    let term_sig = child_kernel
                                        .exit_group_signal
                                        .load(Ordering::Acquire);
                                    let wstatus = if term_sig > 0 {
                                        term_sig & 0x7F
                                    } else {
                                        (code & 0xFF) << 8
                                    };
                                    child_children.finish_inproc_child(gpid, wstatus);
                                }
                            }
                            if let Some(ref gate) = child_vfork_gate {
                                *gate.0.lock().unwrap() = true;
                                gate.1.notify_all();
                            }
                        }) {
                        Ok(handle) => {
                            worker_handles.lock().unwrap().push(handle);
                            if let Some(ref gate) = vfork_gate {
                                let deadline = Instant::now() + Duration::from_secs(10);
                                let mut done = gate.0.lock().unwrap();
                                while !*done && !kernel.is_timed_out() && !kernel.futex.is_exiting() {
                                    let now = Instant::now();
                                    if now >= deadline {
                                        break;
                                    }
                                    let (g, _) = gate
                                        .1
                                        .wait_timeout(done, (deadline - now).min(Duration::from_millis(20)))
                                        .unwrap();
                                    done = g;
                                }
                            }
                            vcpu.complete_syscall(i64::from(req.child_tid))
                                .map_err(SandboxError::Backend)?;
                        }
                        Err(_) => {
                            if let Some(gpid) = waitable_pid {
                                children.finish_inproc_child(gpid, 1 << 8);
                            }
                            vcpu.complete_syscall(hypercage_abi::errno::neg(
                                hypercage_abi::errno::EAGAIN,
                            ))
                            .map_err(SandboxError::Backend)?;
                        }
                    }
                }
                SyscallOutcome::Fork(req) => {
                    if req.parent_tid_ptr != 0 {
                        let _ = vcpu.write_u32(req.parent_tid_ptr, req.child_guest_pid as u32);
                    }
                    match spawn_hvf_fork_child(vcpu, kernel, &req, *vvar_addr, children) {
                        Ok(gpid) => {
                            if req.parent_tid_ptr != 0 && gpid != req.child_guest_pid {
                                let _ = vcpu.write_u32(req.parent_tid_ptr, gpid as u32);
                            }
                            if req.pidfd_ptr != 0 {
                                let flag = kernel
                                    .known_children
                                    .lock()
                                    .unwrap()
                                    .get(&gpid)
                                    .cloned()
                                    .unwrap_or_else(|| Arc::new(AtomicBool::new(false)));
                                if let Ok(pfd) = kernel.fs.pidfd_open(gpid, 0, flag) {
                                    let _ = vcpu.write_u32(req.pidfd_ptr, pfd as u32);
                                }
                            }
                            vcpu.complete_syscall(i64::from(gpid))
                                .map_err(SandboxError::Backend)?;
                        }
                        Err(e) => {
                            vcpu.complete_syscall(hypercage_abi::errno::neg(e))
                                .map_err(SandboxError::Backend)?;
                        }
                    }
                }
                SyscallOutcome::Wait4(req) => {
                    let ret = handle_hvf_wait4(vcpu, kernel, children, req);
                    if kernel.is_timed_out() {
                        let _ = children.kill_all(9, kernel.config.pid as i32);
                        kernel.signal_process_exit(124);
                        return Ok(124);
                    }
                    if let hypercage_abi::hypervisor::VcpuRegs::X86_64(ref xregs) = vregs {
                        match kernel.try_deliver_pending_signal(vcpu, xregs, ret) {
                            Ok(Some(SignalDelivery::InvokeHandler { handler_regs, .. })) => {
                                vcpu.enter_user_with_regs(
                                    &hypercage_abi::hypervisor::VcpuRegs::X86_64(handler_regs),
                                )
                                .map_err(SandboxError::Backend)?;
                                continue;
                            }
                            Ok(Some(SignalDelivery::Terminate(code))) => {
                                if code > 128 {
                                    kernel.signal_process_exit_signal(code - 128);
                                } else if !is_waitable_child {
                                    kernel.signal_process_exit(code);
                                }
                                kernel.handle_thread_exit(vcpu);
                                return Ok(code);
                            }
                            _ => {}
                        }
                    }
                    vcpu.complete_syscall(ret).map_err(SandboxError::Backend)?;
                }
                SyscallOutcome::WaitId(req) => {
                    let ret = handle_hvf_waitid(vcpu, kernel, children, req);
                    if kernel.is_timed_out() {
                        let _ = children.kill_all(9, kernel.config.pid as i32);
                        kernel.signal_process_exit(124);
                        return Ok(124);
                    }
                    if let hypercage_abi::hypervisor::VcpuRegs::X86_64(ref xregs) = vregs {
                        match kernel.try_deliver_pending_signal(vcpu, xregs, ret) {
                            Ok(Some(SignalDelivery::InvokeHandler { handler_regs, .. })) => {
                                vcpu.enter_user_with_regs(
                                    &hypercage_abi::hypervisor::VcpuRegs::X86_64(handler_regs),
                                )
                                .map_err(SandboxError::Backend)?;
                                continue;
                            }
                            Ok(Some(SignalDelivery::Terminate(code))) => {
                                if code > 128 {
                                    kernel.signal_process_exit_signal(code - 128);
                                } else if !is_waitable_child {
                                    kernel.signal_process_exit(code);
                                }
                                kernel.handle_thread_exit(vcpu);
                                return Ok(code);
                            }
                            _ => {}
                        }
                    }
                    vcpu.complete_syscall(ret).map_err(SandboxError::Backend)?;
                }
                SyscallOutcome::Kill(req) => {
                    let ret = handle_hvf_kill(
                        kernel,
                        children,
                        parent_ctrl,
                        is_waitable_child,
                        req,
                    );
                    if let hypercage_abi::hypervisor::VcpuRegs::X86_64(ref xregs) = vregs {
                        match kernel.try_deliver_pending_signal(vcpu, xregs, ret) {
                            Ok(Some(SignalDelivery::InvokeHandler { handler_regs, .. })) => {
                                vcpu.enter_user_with_regs(
                                    &hypercage_abi::hypervisor::VcpuRegs::X86_64(handler_regs),
                                )
                                .map_err(SandboxError::Backend)?;
                                continue;
                            }
                            Ok(Some(SignalDelivery::Stop(stop_sig))) => {
                                let mut stop_regs = *xregs;
                                stop_regs.rax = ret as u64;
                                if let Some(p) = parent_ctrl {
                                    p.set_stopped_regs(Some((stop_regs, vcpu.fs_base(), stop_sig)));
                                    p.send_stop(kernel.parent_ns_pid, stop_sig);
                                }
                                match kernel.signals.wait_for_continue(kernel.tid, || {
                                    kernel.is_timed_out() || kernel.futex.is_exiting()
                                }) {
                                    Ok(()) => {
                                        let mod_regs = parent_ctrl
                                            .and_then(|p| p.take_modified_stopped_regs());
                                        if let Some(p) = parent_ctrl {
                                            if !kernel.signals.is_ptrace_traced() {
                                                p.send_cont(
                                                    kernel.parent_ns_pid,
                                                    hypercage_abi::syscall::SIGCONT,
                                                );
                                            }
                                        }
                                        let base_regs = mod_regs.unwrap_or(*xregs);
                                        let base_ret = mod_regs.map_or(ret, |r| r.rax as i64);
                                        match kernel.try_deliver_pending_signal(
                                            vcpu,
                                            &base_regs,
                                            base_ret,
                                        ) {
                                            Ok(Some(SignalDelivery::InvokeHandler {
                                                handler_regs,
                                                ..
                                            })) => {
                                                vcpu.enter_user_with_regs(
                                                    &hypercage_abi::hypervisor::VcpuRegs::X86_64(
                                                        handler_regs,
                                                    ),
                                                )
                                                .map_err(SandboxError::Backend)?;
                                                continue;
                                            }
                                            Ok(Some(SignalDelivery::Terminate(code))) => {
                                                if code > 128 {
                                                    kernel.signal_process_exit_signal(code - 128);
                                                } else if !is_waitable_child {
                                                    kernel.signal_process_exit(code);
                                                }
                                                kernel.handle_thread_exit(vcpu);
                                                return Ok(code);
                                            }
                                            _ => {
                                                if let Some(mr) = mod_regs {
                                                    vcpu.enter_user_with_regs(
                                                        &hypercage_abi::hypervisor::VcpuRegs::X86_64(mr),
                                                    )
                                                    .map_err(SandboxError::Backend)?;
                                                    continue;
                                                }
                                            }
                                        }
                                    }
                                    Err(code) => {
                                        if let Some(p) = parent_ctrl {
                                            p.set_stopped_regs(None);
                                        }
                                        if code > 128 {
                                            kernel.signal_process_exit_signal(code - 128);
                                        } else if !is_waitable_child {
                                            kernel.signal_process_exit(code);
                                        }
                                        kernel.handle_thread_exit(vcpu);
                                        return Ok(code);
                                    }
                                }
                            }
                            Ok(Some(SignalDelivery::Terminate(code))) => {
                                if code > 128 {
                                    kernel.signal_process_exit_signal(code - 128);
                                } else if !is_waitable_child {
                                    kernel.signal_process_exit(code);
                                }
                                kernel.handle_thread_exit(vcpu);
                                return Ok(code);
                            }
                            _ => {}
                        }
                    }
                    vcpu.complete_syscall(ret).map_err(SandboxError::Backend)?;
                }
                SyscallOutcome::PidFdOpen(req) => {
                    let ret = match kernel
                        .known_children
                        .lock()
                        .unwrap()
                        .get(&req.pid)
                        .cloned()
                    {
                        Some(flag) => match kernel.fs.pidfd_open(req.pid, req.flags, flag) {
                            Ok(fd) => i64::from(fd),
                            Err(e) => hypercage_abi::errno::neg(e),
                        },
                        None if req.pid == kernel.config.pid as i32 => {
                            let flag = Arc::new(AtomicBool::new(false));
                            match kernel.fs.pidfd_open(req.pid, req.flags, flag) {
                                Ok(fd) => i64::from(fd),
                                Err(e) => hypercage_abi::errno::neg(e),
                            }
                        }
                        None => hypercage_abi::errno::neg(hypercage_abi::errno::ESRCH),
                    };
                    vcpu.complete_syscall(ret).map_err(SandboxError::Backend)?;
                }
                SyscallOutcome::CreateFifo(req) => {
                    let ret = match hypercage_sys::create_fifo(&req.host_path, req.mode) {
                        Ok(()) => 0,
                        Err(e) => hypercage_abi::errno::neg(e),
                    };
                    vcpu.complete_syscall(ret).map_err(SandboxError::Backend)?;
                }
                SyscallOutcome::Execve(req) => {
                    if is_waitable_child && req.macho.is_none() {
                        if let Err(e) = prepare_execve_elf(kernel, config, Arch::X86_64, req.clone()) {
                            vcpu.complete_syscall(hypercage_abi::errno::neg(e))
                                .map_err(SandboxError::Backend)?;
                            continue;
                        }
                        if let hypercage_abi::hypervisor::VcpuRegs::X86_64(xregs) = vregs {
                            let mut exec_regs = xregs;
                            let syscall_rip = xregs.rcx.saturating_sub(2);
                            exec_regs.rip = syscall_rip;
                            exec_regs.rcx = syscall_rip;
                            let gpid = kernel.config.pid as i32;
                            let fork_req = hypercage_kernel::ForkRequest {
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
                            children.remove_inproc_child(gpid);
                            match spawn_hvf_fork_child(vcpu, kernel, &fork_req, *vvar_addr, children)
                            {
                                Ok(_) => {
                                    if let Some(flag) = vfork_handed_off {
                                        flag.store(true, Ordering::Release);
                                    }
                                    kernel.handle_thread_exit(vcpu);
                                    return Ok(0);
                                }
                                Err(e) => {
                                    children.push_inproc_child(gpid, kernel.config.pgid);
                                    vcpu.complete_syscall(hypercage_abi::errno::neg(e))
                                        .map_err(SandboxError::Backend)?;
                                    continue;
                                }
                            }
                        }
                    }
                    if req.macho.is_some() {
                        if let Some(cfg) = config {
                            let host_cwd = kernel
                                .fs
                                .resolve(hypercage_abi::syscall::AT_FDCWD, ".")
                                .ok()
                                .map(|(_, hp, _)| hp);
                            match run_macho_host_passthrough(
                                cfg,
                                &req.host_path,
                                &req.argv,
                                &req.envp,
                                req.host_exec_sandboxed,
                                host_cwd.as_deref(),
                            ) {
                                Ok(code) => return Ok(code),
                                Err(e) => {
                                    vcpu.complete_syscall(hypercage_abi::errno::neg(e))
                                        .map_err(SandboxError::Backend)?;
                                    continue;
                                }
                            }
                        } else {
                            vcpu.complete_syscall(hypercage_abi::errno::neg(
                                hypercage_abi::errno::ENOEXEC,
                            ))
                            .map_err(SandboxError::Backend)?;
                            continue;
                        }
                    }
                    let mut prep = match prepare_execve_elf(kernel, config, Arch::X86_64, req) {
                        Ok(p) => p,
                        Err(e) => {
                            vcpu.complete_syscall(hypercage_abi::errno::neg(e))
                                .map_err(SandboxError::Backend)?;
                            continue;
                        }
                    };
                    let _ = vcpu.reset_arena_for_exec();
                    let _ = vcpu.set_fs_base(0);
                    let loaded = match load_elf64_for_arch_with_interp(
                        vcpu,
                        Arch::X86_64,
                        &prep.elf_bytes,
                        &prep.argv,
                        &prep.envp,
                        kernel.config.uid,
                        kernel.config.gid,
                        |interp| {
                            prep.interp_bytes.take().ok_or_else(|| {
                                LoadError::InterpreterReadFailed {
                                    path: interp.to_string(),
                                    detail: "preloaded interpreter missing".to_string(),
                                }
                            })
                        },
                    ) {
                        Ok(img) => img,
                        Err(_) => {
                            vcpu.complete_syscall(hypercage_abi::errno::neg(
                                hypercage_abi::errno::ENOEXEC,
                            ))
                            .map_err(SandboxError::Backend)?;
                            continue;
                        }
                    };
                    *vvar_addr = loaded.vvar_addr;
                    let mono_anchor = Instant::now();
                    if let Ok(vvar) = populate_vcpu_vvar(
                        vcpu,
                        loaded.vvar_addr,
                        kernel.config.pid,
                        kernel.config.pid,
                    ) {
                        kernel.set_monotonic_base_at(
                            Duration::new(vvar.mono_sec.max(0) as u64, vvar.mono_nsec.max(0) as u32),
                            mono_anchor,
                        );
                    }
                    kernel.fs.set_exec_memfd(
                        prep.exec_memfd_seals.map(|s| (s, prep.elf_bytes.clone())),
                    );
                    kernel.apply_execve_image(&loaded, prep.virtual_path, prep.argv);
                    if let Some(p) = parent_ctrl {
                        p.send_execed();
                    }
                    vcpu.set_tsc_sigsegv(false);
                    if kernel.signals.is_ptrace_traced() {
                        let _ = kernel.signals.queue_to_thread(
                            kernel.tid,
                            hypercage_kernel::PendingSignal {
                                signum: hypercage_abi::syscall::SIGTRAP,
                                si_code: 0,
                                si_pid: kernel.config.pid as i32,
                                si_uid: kernel.config.uid,
                                si_value: None,
                                si_sigsys: None,
                            },
                        );
                    }
                    vcpu.enter_user(loaded.entry_rip, loaded.initial_rsp)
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
                // On macOS XNU x86_64, writes to `mprotect(PROT_READ)` pages raise `SIGBUS`
                // (vector 17 here) whereas Linux raises `SIGSEGV`. Remap Darwin `SIGBUS` to
                // Linux `SIGSEGV` (`vector = 14`, `SEGV_ACCERR`) unless the fault is past
                // a file-backed `MAP_SHARED` EOF (real Linux `SIGBUS`).
                let effective_vec = if kernel.vma.is_poisoned_page(fault_addr) {
                    17u8 // SIGBUS (MADV_HWPOISON)
                } else if vector == 17
                    && !kernel.vma.is_shared_file_past_eof(fault_addr, 1)
                {
                    14u8
                } else {
                    vector
                };
                let effective_err = if effective_vec == 14 && vector == 17 {
                    error_code | 1 // SEGV_ACCERR
                } else {
                    error_code
                };
                let rlim_stack = kernel.rlimits.lock().unwrap()
                    [hypercage_abi::syscall::RLIMIT_STACK as usize]
                    .rlim_cur;
                if effective_vec == 14
                    && kernel.vma.handle_growsdown_fault(vcpu, fault_addr, rlim_stack)
                {
                    let fault_regs = vcpu.read_last_regs();
                    vcpu.enter_user_with_regs(
                        &hypercage_abi::hypervisor::VcpuRegs::X86_64(fault_regs),
                    )
                    .map_err(SandboxError::Backend)?;
                    continue;
                }
                let fault_regs = vcpu.read_last_regs();
                match kernel.try_deliver_fault_signal(
                    vcpu,
                    effective_vec,
                    fault_addr,
                    effective_err,
                    &fault_regs,
                ) {
                    Ok(Some(SignalDelivery::InvokeHandler { handler_regs, .. })) => {
                        vcpu.enter_user_with_regs(
                            &hypercage_abi::hypervisor::VcpuRegs::X86_64(handler_regs),
                        )
                        .map_err(SandboxError::Backend)?;
                        continue;
                    }
                    Ok(Some(SignalDelivery::Terminate(code))) => {
                        if code > 128 {
                            kernel.signal_process_exit_signal(code - 128);
                        } else if !is_waitable_child {
                            kernel.signal_process_exit(code);
                        }
                        kernel.handle_thread_exit(vcpu);
                        return Ok(code);
                    }
                    _ => {}
                }
                if parent_ctrl.is_some() {
                    let sig = match effective_vec {
                        0 => 8,  // SIGFPE
                        3 => 5,  // SIGTRAP
                        6 => 4,  // SIGILL
                        17 => 7, // SIGBUS
                        _ => 11, // SIGSEGV
                    };
                    kernel.signal_process_exit_signal(sig);
                    kernel.handle_thread_exit(vcpu);
                    return Ok(128 + sig);
                }
                let mut ibuf = [0u8; 15];
                let insn_hex = if vcpu.read_bytes(pc, &mut ibuf).is_ok() {
                    format!(" insn={ibuf:02x?}")
                } else {
                    String::new()
                };
                return Err(SandboxError::Backend(format!(
                    "unhandled guest fault {name} (vec={vector}) at pc={pc:#x} addr={fault_addr:#x} err={error_code:#x}{insn_hex}"
                )));
            }
            HypervisorExit::Interrupted(vregs) => {
                if kernel.is_timed_out() {
                    let _ = children.kill_all(9, kernel.config.pid as i32);
                    kernel.signal_process_exit(124);
                    kernel.handle_thread_exit(vcpu);
                    return Ok(124);
                }
                if !is_waitable_child && kernel.futex.is_exiting() {
                    kernel.handle_thread_exit(vcpu);
                    return Ok(kernel.exit_group_code.load(Ordering::Acquire).max(0));
                }
                if let hypercage_abi::hypervisor::VcpuRegs::X86_64(ref xregs) = vregs {
                    match kernel.try_deliver_async_interrupt_signal(vcpu, xregs) {
                        Ok(Some(SignalDelivery::InvokeHandler { handler_regs, .. })) => {
                            vcpu.enter_user_with_regs(
                                &hypercage_abi::hypervisor::VcpuRegs::X86_64(handler_regs),
                            )
                            .map_err(SandboxError::Backend)?;
                            continue;
                        }
                        Ok(Some(SignalDelivery::Stop(stop_sig))) => {
                            if let Some(p) = parent_ctrl {
                                p.set_stopped_regs(Some((*xregs, vcpu.fs_base(), stop_sig)));
                                p.send_stop(kernel.parent_ns_pid, stop_sig);
                            }
                            match kernel.signals.wait_for_continue(kernel.tid, || {
                                kernel.is_timed_out() || kernel.futex.is_exiting()
                            }) {
                                Ok(()) => {
                                    let mod_regs = parent_ctrl
                                        .and_then(|p| p.take_modified_stopped_regs());
                                    if let Some(p) = parent_ctrl {
                                        if !kernel.signals.is_ptrace_traced() {
                                            p.send_cont(
                                                kernel.parent_ns_pid,
                                                hypercage_abi::syscall::SIGCONT,
                                            );
                                        }
                                    }
                                    let base_regs = mod_regs.unwrap_or(*xregs);
                                    match kernel.try_deliver_async_interrupt_signal(vcpu, &base_regs)
                                    {
                                        Ok(Some(SignalDelivery::InvokeHandler {
                                            handler_regs,
                                            ..
                                        })) => {
                                            vcpu.enter_user_with_regs(
                                                &hypercage_abi::hypervisor::VcpuRegs::X86_64(
                                                    handler_regs,
                                                ),
                                            )
                                            .map_err(SandboxError::Backend)?;
                                            continue;
                                        }
                                        Ok(Some(SignalDelivery::Terminate(code))) => {
                                            if code > 128 {
                                                kernel.signal_process_exit_signal(code - 128);
                                            } else if !is_waitable_child {
                                                kernel.signal_process_exit(code);
                                            }
                                            kernel.handle_thread_exit(vcpu);
                                            return Ok(code);
                                        }
                                        _ => {
                                            if let Some(mr) = mod_regs {
                                                vcpu.enter_user_with_regs(
                                                    &hypercage_abi::hypervisor::VcpuRegs::X86_64(mr),
                                                )
                                                .map_err(SandboxError::Backend)?;
                                                continue;
                                            }
                                        }
                                    }
                                }
                                Err(code) => {
                                    if let Some(p) = parent_ctrl {
                                        p.set_stopped_regs(None);
                                    }
                                    if code > 128 {
                                        kernel.signal_process_exit_signal(code - 128);
                                    } else if !is_waitable_child {
                                        kernel.signal_process_exit(code);
                                    }
                                    kernel.handle_thread_exit(vcpu);
                                    return Ok(code);
                                }
                            }
                        }
                        Ok(Some(SignalDelivery::Terminate(code))) => {
                            if code > 128 {
                                kernel.signal_process_exit_signal(code - 128);
                            } else if !is_waitable_child {
                                kernel.signal_process_exit(code);
                            }
                            kernel.handle_thread_exit(vcpu);
                            return Ok(code);
                        }
                        _ => {}
                    }
                }
                vcpu.enter_user_with_regs(&vregs)
                    .map_err(SandboxError::Backend)?;
            }
            HypervisorExit::Halted => {
                if kernel.is_timed_out() {
                    let _ = children.kill_all(9, kernel.config.pid as i32);
                    kernel.signal_process_exit(124);
                    kernel.handle_thread_exit(vcpu);
                    return Ok(124);
                }
                return Ok(0);
            }
        }
    }
}

/// Execute an ELF64 guest on the macOS `Hypervisor.framework` backend
/// (`HvfAarch64` on Apple Silicon or `HvfX86Vmx` on Intel Mac), enforcing
/// `Stage2AdmissionPolicy::strict_sptm()`, vDSO `vvar` setup, and the full
/// `GuestKernel` syscall loop (`execve`, `fork`, `clone` threads, AArch64 signals,
/// Mach-O Seatbelt passthrough, FUSE, `io_uring`, container, Android/DRM, and virtual networking).
pub fn run_guest_hvf<R: PrivilegeRatchet + Send + 'static>(
    elf_bytes: &[u8],
    argv: &[String],
    envp: &[String],
    config: &SandboxConfig,
    ratchet: R,
) -> Result<RunReport, SandboxError> {
    let backend_kind = match std::env::var("HYPERCAGE_BACKEND").as_deref() {
        Ok("darwin-sigsys") => VmBackendKind::DarwinUserX86,
        Ok("in-memory-x86") => VmBackendKind::InMemory(Arch::X86_64),
        Ok("in-memory-aarch64") => VmBackendKind::InMemory(Arch::Aarch64),
        _ => VmBackendKind::host_default(),
    };
    let (resolved_bytes, resolved_argv, resolved_exe) =
        resolve_initial_shebang(elf_bytes, argv, config)?;
    let actual_elf = resolved_bytes.as_deref().unwrap_or(elf_bytes);
    // Auto-size guest RAM upward when a large PIE ELF (e.g. Chromium 155 ~350-500 MiB)
    // exceeds the default low identity-mapped window (`ram_size / 2` on HVF AArch64).
    // Guest RAM remains lazily demand-paged (`VmLck == 0 kB`, swappable).
    let effective_ram_size = {
        let mut sz = config.ram_size;
        if let Some(min_low) = min_low_ram_for_elf(actual_elf) {
            let needed_total = match backend_kind {
                VmBackendKind::HvfAarch64 => min_low.saturating_mul(2),
                _ => min_low,
            };
            const MAX_AUTO_RAM: u64 = 4 * 1024 * 1024 * 1024;
            let capped = needed_total.min(MAX_AUTO_RAM);
            if capped > sz {
                sz = capped;
            }
        }
        sz
    };
    let backend = VmBackend::new(backend_kind, effective_ram_size, None)?;
    let arch = backend.arch();
    let mut vcpu = backend.create_vcpu()?;
    match &mut vcpu {
        BackendVcpu::HvfAarch64(v) => {
            let t_setup = Instant::now();
            validate_guest_ram_stage2_admission(effective_ram_size)?;
            let mut kcfg = build_kernel_config(config, &resolved_argv);
            kcfg.ram_size = effective_ram_size;
            kcfg.guest_arch = Arch::Aarch64;
            if let Some(exe) = resolved_exe {
                kcfg.exe_path = exe;
            }
            // Optional live `wc-hl-manager` IPC registration (`HL_CONTAINER_SOCKET` / `--container-socket`).
            let mut manager_ipc: Option<(hypercage_container::ManagerClient, i32)> = None;
            if let Some(ref sock_path) = config.container_socket {
                let host_euid = hypercage_sys::host_euid_egid().0;
                if let Ok(mut client) =
                    hypercage_container::ManagerClient::connect(sock_path, Some(host_euid))
                {
                    let comm = Path::new(&kcfg.exe_path)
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
            if manager_ipc.is_none() {
                let host_pid = std::process::id();
                if host_pid > 1 {
                    kcfg.pid = host_pid;
                    kcfg.pgid = host_pid;
                    kcfg.sid = host_pid;
                }
            }
            let loaded = load_elf64_for_arch_with_interp(
                v,
                Arch::Aarch64,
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
            if let Ok(vvar) =
                v.populate_vvar(loaded.vvar_addr, kernel.config.pid, kernel.config.pid)
            {
                kernel.set_monotonic_base_at(
                    Duration::new(vvar.mono_sec.max(0) as u64, vvar.mono_nsec.max(0) as u32),
                    mono_anchor,
                );
            }
            apply_staged_initial_confinement(&mut kernel, config)?;
            v.enter_user(loaded.entry_rip, loaded.initial_rsp)
                .map_err(SandboxError::Backend)?;
            let setup_duration = t_setup.elapsed();
            let t_exec = Instant::now();
            let exit_code = run_hvf_aarch64_loop_internal(
                v,
                &mut kernel,
                Some(config),
                loaded.vvar_addr,
                None,
                None,
                None,
            )?;
            if let Some((mut client, vpid)) = manager_ipc {
                let _ = client.process_exit(vpid, (exit_code & 0xFF) << 8);
            }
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
        BackendVcpu::HvfX86Vmx(v) => {
            run_elf_on_vcpu(v, arch, elf_bytes, argv, envp, config, ratchet)
        }
        BackendVcpu::DarwinUserX86(v) => {
            let t_setup = Instant::now();
            let (resolved_bytes, resolved_argv, resolved_exe) =
                resolve_initial_shebang(elf_bytes, argv, config)?;
            let actual_elf = resolved_bytes.as_deref().unwrap_or(elf_bytes);
            let mut kcfg = build_kernel_config(config, &resolved_argv);
            kcfg.guest_arch = Arch::X86_64;
            if let Some(exe) = resolved_exe {
                kcfg.exe_path = exe;
            }
            let mut manager_ipc: Option<(hypercage_container::ManagerClient, i32)> = None;
            if let Some(ref sock_path) = config.container_socket {
                let host_euid = hypercage_sys::host_euid_egid().0;
                if let Ok(mut client) =
                    hypercage_container::ManagerClient::connect(sock_path, Some(host_euid))
                {
                    let comm = Path::new(&kcfg.exe_path)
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
            if manager_ipc.is_none() {
                let host_pid = std::process::id();
                if host_pid > 1 {
                    kcfg.pid = host_pid;
                    kcfg.pgid = host_pid;
                    kcfg.sid = host_pid;
                }
            }
            let loaded = load_elf64_for_arch_with_interp(
                v,
                Arch::X86_64,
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
            if let Ok(vvar) =
                populate_vcpu_vvar(v, loaded.vvar_addr, kernel.config.pid, kernel.config.pid)
            {
                kernel.set_monotonic_base_at(
                    Duration::new(vvar.mono_sec.max(0) as u64, vvar.mono_nsec.max(0) as u32),
                    mono_anchor,
                );
            }
            apply_staged_initial_confinement(&mut kernel, config)?;
            v.enter_user(loaded.entry_rip, loaded.initial_rsp)
                .map_err(SandboxError::Backend)?;
            let setup_duration = t_setup.elapsed();
            let t_exec = Instant::now();
            let exit_code = run_darwin_x86_loop_internal(
                v,
                &mut kernel,
                Some(config),
                loaded.vvar_addr,
                None,
                None,
                None,
            )?;
            if let Some((mut client, vpid)) = manager_ipc {
                let _ = client.process_exit(vpid, (exit_code & 0xFF) << 8);
            }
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
        BackendVcpu::InMemory(v) => {
            run_elf_on_vcpu(v, arch, elf_bytes, argv, envp, config, ratchet)
        }
        BackendVcpu::Kvm(_) => Err(SandboxError::Backend(
            "run_guest_hvf requires an HVF or InMemory backend".to_string(),
        )),
    }
}

/// Collect canonicalized path variants for macOS Seatbelt matching (e.g. `/tmp`
/// and `/private/tmp`) even when the socket leaf does not yet exist on disk.
fn push_canonical_path_variants(out: &mut Vec<PathBuf>, path: &Path) {
    let raw = path.to_path_buf();
    if !out.contains(&raw) {
        out.push(raw);
    }
    if let Ok(canon) = std::fs::canonicalize(path) {
        if !out.contains(&canon) {
            out.push(canon);
        }
    } else if let (Some(parent), Some(fname)) = (path.parent(), path.file_name()) {
        if let Ok(canon_parent) = std::fs::canonicalize(parent) {
            let joined = canon_parent.join(fname);
            if !out.contains(&joined) {
                out.push(joined);
            }
        }
    }
}

/// Shared single-commit initial confinement helper used by ALL backend startup
/// paths (`HvfAarch64`, `DarwinUserX86`, and `run_elf_on_vcpu` / `HvfX86Vmx` / `InMemory`).
///
/// Stages cap drop, host filesystem jail, path-scoped Unix sockets, VMM baseline
/// hardening, and `DenyNetwork` into one combined policy before calling
/// `commit_initial_policy()` once right before guest entry.
pub(crate) fn apply_staged_initial_confinement<R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    config: &SandboxConfig,
) -> Result<(), SandboxError> {
    kernel.ratchet.begin_initial_policy_staging();

    let mut connect_paths = Vec::new();
    let mut bind_dirs = Vec::new();
    if let Some(ref sock_path) = config.container_socket {
        push_canonical_path_variants(&mut connect_paths, sock_path);
    }
    for proxy in &config.tcp_unix_proxies {
        push_canonical_path_variants(&mut connect_paths, &proxy.host_unix_path);
    }
    for portal_path in kernel.fs.capability_policy().granted_host_portal_paths() {
        if portal_path.is_dir() {
            push_canonical_path_variants(&mut bind_dirs, &portal_path);
        } else {
            push_canonical_path_variants(&mut connect_paths, &portal_path);
        }
    }
    if let Some(net) = kernel.fs.virt_net() {
        if let Some(dir) = net.fork_bridge_dir_path() {
            push_canonical_path_variants(&mut bind_dirs, &dir);
        }
    }
    let mut has_fuse_daemon_sockets = false;
    if let Some(broker) = kernel.fs.fuse_broker() {
        if let Some(dir) = broker.daemon_socket_dir() {
            push_canonical_path_variants(&mut bind_dirs, &dir);
            has_fuse_daemon_sockets = true;
        }
        for dm in broker.daemon_socket_mounts() {
            push_canonical_path_variants(&mut connect_paths, &dm.socket_path);
            has_fuse_daemon_sockets = true;
        }
    }
    if !connect_paths.is_empty() {
        kernel.ratchet.add_unix_socket_connect_paths(&connect_paths);
    }
    if !bind_dirs.is_empty() {
        kernel.ratchet.add_unix_socket_bind_dirs(&bind_dirs);
    }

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
        let broad_portals = config.allow_vulkan_unsafe
            || config.allow_audio
            || config.allow_wayland
            || config.allow_dbus;
        let allow_unix_portals = broad_portals
            || !config.tcp_unix_proxies.is_empty()
            || config.container_socket.is_some()
            || has_fuse_daemon_sockets;
        kernel
            .ratchet
            .harden_vmm_baseline_with_portals(allow_unix_portals)
            .map_err(SandboxError::HostSecurity)?;
        if config.no_net && !allow_unix_portals && connect_paths.is_empty() && bind_dirs.is_empty()
        {
            kernel
                .ratchet
                .tighten_seccomp(OuterSeccompTightening::DenyNetwork)
                .map_err(SandboxError::HostSecurity)?;
        }
    }
    kernel
        .ratchet
        .commit_initial_policy()
        .map_err(SandboxError::HostSecurity)?;
    Ok(())
}

/// Build a monotonic macOS Seatbelt SBPL v1 policy mirroring the container's
/// dropped permissions, allowed rootfs/bind paths, and portal settings for
/// safe host Mach-O binary execution.
pub fn build_seatbelt_policy_for_sandbox(
    config: &SandboxConfig,
    target_macho: &Path,
) -> Result<(SeatbeltPolicy, SeatbeltProfile), i32> {
    let broad_portals = config.allow_vulkan_unsafe
        || config.allow_audio
        || config.allow_wayland
        || config.allow_dbus;
    let mut pol = SeatbeltPolicy::vmm_baseline(broad_portals);
    // Mach-O passthrough needs to exec the target host binary itself.
    pol.allow_exec = true;
    let mut scoped_connects = Vec::new();
    for proxy in &config.tcp_unix_proxies {
        push_canonical_path_variants(&mut scoped_connects, &proxy.host_unix_path);
    }
    if let Some(ref sock_path) = config.container_socket {
        push_canonical_path_variants(&mut scoped_connects, sock_path);
    }
    if let Some(ref broker) = config.fuse_broker {
        if let Some(dir) = broker.daemon_socket_dir() {
            let mut scoped_binds = Vec::new();
            push_canonical_path_variants(&mut scoped_binds, &dir);
            for d in scoped_binds {
                pol.allow_unix_socket_bind_dir(d);
            }
        }
        for dm in broker.daemon_socket_mounts() {
            push_canonical_path_variants(&mut scoped_connects, &dm.socket_path);
        }
    }
    for p in scoped_connects {
        pol.allow_unix_socket_connect_path(p);
    }
    if config.no_net
        && !broad_portals
        && pol.unix_socket_connect_paths.is_empty()
        && pol.unix_socket_bind_dirs.is_empty()
    {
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
        for bind in &config.rw_binds {
            rules.push(FsPathRule {
                host_path: bind.host_path.clone(),
                allowed_access: LANDLOCK_ACCESS_FS_READ_FILE
                    | LANDLOCK_ACCESS_FS_WRITE_FILE
                    | LANDLOCK_ACCESS_FS_EXECUTE,
            });
        }
        for proxy in &config.tcp_unix_proxies {
            if let Some(parent) = proxy.host_parent_dir() {
                rules.push(FsPathRule {
                    host_path: parent.to_path_buf(),
                    allowed_access: LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE,
                });
            }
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

/// Execute a host Mach-O binary on macOS confined directly via Tier-1
/// `fork` + `sandbox_init_with_parameters` + `execve` (`spawn_macho_sandboxed`)
/// when `sandboxed == true` (never invoking deprecated `/usr/bin/sandbox-exec`
/// and never exposing SBPL policies in `argv`).
///
/// On non-macOS hosts (such as Linux), validates the Seatbelt profile and returns
/// `-ENOEXEC` cleanly since Linux cannot execute Mach-O binaries.
pub fn run_macho_host_passthrough(
    config: &SandboxConfig,
    host_path: &Path,
    argv: &[String],
    envp: &[String],
    sandboxed: bool,
    host_cwd: Option<&Path>,
) -> Result<i32, i32> {
    let (_pol, profile) = build_seatbelt_policy_for_sandbox(config, host_path)?;
    if sandboxed {
        return hypercage_host_security::seatbelt::spawn_macho_sandboxed(
            &profile, host_path, argv, envp, host_cwd,
        );
    }
    #[cfg(target_os = "macos")]
    {
        let mut cmd = Command::new(host_path);
        if let Some(cwd) = host_cwd {
            cmd.current_dir(cwd);
        }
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
        let _ = (profile, argv, envp, host_cwd);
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
