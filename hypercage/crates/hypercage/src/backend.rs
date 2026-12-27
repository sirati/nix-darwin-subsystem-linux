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
use hypercage_abi::ratchet::{
    FsPathRule, NoopPrivilegeRatchet, OuterSeccompTightening, PrivilegeRatchet,
};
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
    load_elf64_for_arch_with_interp, GuestKernel, LoadError, SignalDelivery, SyscallOutcome,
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
    build_kernel_config, read_interp_for_config, resolve_initial_shebang, RunReport, SandboxConfig,
    SandboxError,
};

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
                    let Ok(elf_bytes) = (match req.inline_elf {
                        Some(b) => Ok(b),
                        None => std::fs::read(&req.host_path),
                    }) else {
                        vcpu.complete_syscall(hypercage_abi::errno::neg(
                            hypercage_abi::errno::ENOENT,
                        ))
                        .map_err(SandboxError::Backend)?;
                        continue;
                    };
                    let loaded = match load_elf64_for_arch_with_interp(
                        vcpu,
                        arch,
                        &elf_bytes,
                        &req.argv,
                        &req.envp,
                        kernel.config.uid,
                        kernel.config.gid,
                        |interp| {
                            if let Some(c) = config {
                                read_interp_for_config(c, interp)
                            } else {
                                std::fs::read(interp).map_err(|e| LoadError::InterpreterReadFailed {
                                    path: interp.to_string(),
                                    detail: e.to_string(),
                                })
                            }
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
                        req.exec_memfd_seals.map(|s| (s, elf_bytes.clone())),
                    );
                    kernel.apply_execve_image(&loaded, req.virtual_path, req.argv);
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
        if let Ok(mut client) = hypercage_container::ManagerClient::connect(sock_path, None) {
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
    for b in &config.rw_binds {
        let _ = kernel.fs.mount_rw_bind(&b.host_path, &b.guest_path);
    }
    kernel.execution_deadline = config.timeout.map(|d| Instant::now() + d);
    let mono_anchor = Instant::now();
    if let Ok(vvar) = populate_vcpu_vvar(vcpu, loaded.vvar_addr, kernel.config.pid, kernel.config.pid) {
        kernel.set_monotonic_base_at(
            Duration::new(vvar.mono_sec.max(0) as u64, vvar.mono_nsec.max(0) as u32),
            mono_anchor,
        );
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
    if config.no_net && config.seccomp_vmm {
        kernel
            .ratchet
            .tighten_seccomp(OuterSeccompTightening::DenyNetwork)
            .map_err(SandboxError::HostSecurity)?;
    }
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
            uid: kernel.config.uid,
            pgid: Arc::new(AtomicU32::new(kernel.config.pgid)),
            signals: Arc::clone(&kernel.signals),
            event_bus: kernel.fs.event_bus(),
            futex: Arc::clone(&kernel.futex),
            kicker: vcpu.kicker(),
            lock_backend: kernel.config.host_lock_backend.clone(),
        })
    });
    children.attach_runtime(Arc::clone(&runtime), parent_ctrl.clone());
    kernel.process_hooks = Some(Arc::new(HvfProcessHooks {
        self_pid: kernel.config.pid as i32,
        local_pgid: Arc::clone(&runtime.pgid),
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
    );
    // Signal peer threads to stop and join them cleanly before VM drops.
    let exit_code = match &res {
        Ok(c) => *c,
        Err(_) => 1,
    };
    kernel.signal_process_exit(exit_code);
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
) -> Result<i32, SandboxError> {
    loop {
        if is_main_thread {
            let remote_pgid = runtime.pgid.load(Ordering::Acquire);
            if remote_pgid != kernel.config.pgid {
                kernel.config.pgid = remote_pgid;
            }
        }
        if kernel.is_timed_out() {
            kernel.handle_thread_exit(vcpu);
            return Ok(124);
        }
        if !is_main_thread && !is_waitable_child && kernel.futex.is_exiting() {
            kernel.handle_thread_exit(vcpu);
            return Ok(0);
        }
        match vcpu.run_until_exit().map_err(SandboxError::Backend)? {
            HypervisorExit::Syscall(vregs) => match kernel.handle_vcpu_syscall(vcpu, &vregs) {
                SyscallOutcome::Continue(ret) => {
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
                                        if let Ok(Some(SignalDelivery::InvokeAarch64Handler {
                                            handler_regs,
                                            ..
                                        })) = kernel.try_deliver_pending_signal_aarch64(
                                            vcpu, aregs, ret,
                                        ) {
                                            vcpu.enter_user_with_regs(
                                                &hypercage_abi::hypervisor::VcpuRegs::Aarch64(
                                                    handler_regs,
                                                ),
                                            )
                                            .map_err(SandboxError::Backend)?;
                                            continue;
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
                            NoopPrivilegeRatchet::default(),
                        )
                    } else {
                        kernel.clone_for_thread(
                            req.child_tid,
                            clear_ctid,
                            NoopPrivilegeRatchet::default(),
                        )
                    };
                    let vm_handle = vcpu.clone_vm_handle();
                    let child_cfg = config.cloned();
                    let child_handles = Arc::clone(worker_handles);
                    let child_children = Arc::clone(children);
                    let child_runtime = Arc::clone(runtime);
                    let child_parent_ctrl = parent_ctrl.cloned();
                    let mut child_vvar = *vvar_addr;
                    match std::thread::Builder::new()
                        .name(format!("hl-vcpu-{}", req.child_tid))
                        .spawn(move || {
                            let Ok(mut child_vcpu) = vm_handle.spawn_vcpu() else {
                                child_kernel.signals.unregister_thread(child_kernel.tid);
                                if let Some(gpid) = waitable_pid {
                                    child_children.finish_inproc_child(gpid, 1 << 8);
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
                                )
                            } else {
                                Ok(1)
                            };
                            if let Some(gpid) = waitable_pid {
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
                        }) {
                        Ok(handle) => {
                            worker_handles.lock().unwrap().push(handle);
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
                    match spawn_hvf_fork_child(vcpu, kernel, &req, *vvar_addr, children) {
                        Ok(gpid) => {
                            if req.parent_tid_ptr != 0 {
                                let _ = vcpu.write_u32(req.parent_tid_ptr, gpid as u32);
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
                    let Ok(elf_bytes) = (match req.inline_elf {
                        Some(b) => Ok(b),
                        None => std::fs::read(&req.host_path),
                    }) else {
                        vcpu.complete_syscall(hypercage_abi::errno::neg(
                            hypercage_abi::errno::ENOENT,
                        ))
                        .map_err(SandboxError::Backend)?;
                        continue;
                    };
                    let _ = vcpu.reset();
                    let loaded = match load_elf64_for_arch_with_interp(
                        vcpu,
                        Arch::Aarch64,
                        &elf_bytes,
                        &req.argv,
                        &req.envp,
                        kernel.config.uid,
                        kernel.config.gid,
                        |interp| {
                            if let Some(c) = config {
                                read_interp_for_config(c, interp)
                            } else {
                                std::fs::read(interp).map_err(|e| LoadError::InterpreterReadFailed {
                                    path: interp.to_string(),
                                    detail: e.to_string(),
                                })
                            }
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
                        req.exec_memfd_seals.map(|s| (s, elf_bytes.clone())),
                    );
                    kernel.apply_execve_image(&loaded, req.virtual_path, req.argv);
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
                if let Some(fault_regs) = vcpu.read_fault_regs(pc) {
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
                            return Ok(code);
                        }
                        _ => {}
                    }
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
            uid: kernel.config.uid,
            pgid: Arc::new(AtomicU32::new(kernel.config.pgid)),
            signals: Arc::clone(&kernel.signals),
            event_bus: kernel.fs.event_bus(),
            futex: Arc::clone(&kernel.futex),
            kicker: hypercage_hvf::HvfVcpuKicker::noop(),
            lock_backend: kernel.config.host_lock_backend.clone(),
        })
    });
    children.attach_runtime(Arc::clone(&runtime), parent_ctrl.clone());
    kernel.process_hooks = Some(Arc::new(HvfProcessHooks {
        self_pid: kernel.config.pid as i32,
        local_pgid: Arc::clone(&runtime.pgid),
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
) -> Result<i32, SandboxError> {
    loop {
        if kernel.is_timed_out() {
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
                                        if let Ok(Some(SignalDelivery::InvokeHandler {
                                            handler_regs,
                                            ..
                                        })) = kernel.try_deliver_pending_signal(vcpu, xregs, ret)
                                        {
                                            vcpu.enter_user_with_regs(
                                                &hypercage_abi::hypervisor::VcpuRegs::X86_64(
                                                    handler_regs,
                                                ),
                                            )
                                            .map_err(SandboxError::Backend)?;
                                            continue;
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
                    match kernel.try_deliver_pending_signal(vcpu, &xregs, xregs.rax as i64) {
                        Ok(Some(SignalDelivery::InvokeHandler { handler_regs, .. })) => {
                            vcpu.enter_user_with_regs(
                                &hypercage_abi::hypervisor::VcpuRegs::X86_64(handler_regs),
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
                    let mut child_kernel = kernel.clone_for_thread(
                        req.child_tid,
                        clear_ctid,
                        NoopPrivilegeRatchet::default(),
                    );
                    let Ok(vm_handle) = vcpu.clone_vm_handle() else {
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
                    match std::thread::Builder::new()
                        .name(format!("darwin-x86-vcpu-{}", req.child_tid))
                        .spawn(move || {
                            let Ok(mut child_vcpu) = vm_handle.spawn_vcpu() else {
                                child_kernel.signals.unregister_thread(child_kernel.tid);
                                return;
                            };
                            let _ = child_vcpu.set_fs_base(child_tls.unwrap_or(parent_fs));
                            child_vcpu.set_deadline(child_kernel.execution_deadline);
                            if child_vcpu
                                .enter_user_with_regs(
                                    &hypercage_abi::hypervisor::VcpuRegs::X86_64(child_regs),
                                )
                                .is_ok()
                            {
                                if let Err(e) = run_darwin_x86_vcpu_thread(
                                    &mut child_vcpu,
                                    &mut child_kernel,
                                    child_cfg.as_ref(),
                                    &mut child_vvar,
                                    &child_handles,
                                    &child_children,
                                    &child_runtime,
                                    child_parent_ctrl.as_ref(),
                                    false,
                                    false,
                                ) {
                                    eprintln!("[darwin-x86-vcpu] worker thread error: {e}");
                                    child_kernel.signal_process_exit_signal(11);
                                    child_kernel.handle_thread_exit(&mut child_vcpu);
                                }
                            } else {
                                child_kernel.handle_thread_exit(&mut child_vcpu);
                            }
                        }) {
                        Ok(handle) => {
                            worker_handles.lock().unwrap().push(handle);
                            vcpu.complete_syscall(i64::from(req.child_tid))
                                .map_err(SandboxError::Backend)?;
                        }
                        Err(_) => {
                            vcpu.complete_syscall(hypercage_abi::errno::neg(
                                hypercage_abi::errno::EAGAIN,
                            ))
                            .map_err(SandboxError::Backend)?;
                        }
                    }
                }
                SyscallOutcome::Fork(req) => {
                    match spawn_hvf_fork_child(vcpu, kernel, &req, *vvar_addr, children) {
                        Ok(gpid) => {
                            if req.parent_tid_ptr != 0 {
                                let _ = vcpu.write_u32(req.parent_tid_ptr, gpid as u32);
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
                                        if let Ok(Some(SignalDelivery::InvokeHandler {
                                            handler_regs,
                                            ..
                                        })) = kernel.try_deliver_pending_signal(vcpu, xregs, ret)
                                        {
                                            vcpu.enter_user_with_regs(
                                                &hypercage_abi::hypervisor::VcpuRegs::X86_64(
                                                    handler_regs,
                                                ),
                                            )
                                            .map_err(SandboxError::Backend)?;
                                            continue;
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
                    let Ok(mut elf_bytes) = (match req.inline_elf {
                        Some(b) => Ok(b),
                        None => std::fs::read(&req.host_path),
                    }) else {
                        vcpu.complete_syscall(hypercage_abi::errno::neg(
                            hypercage_abi::errno::ENOENT,
                        ))
                        .map_err(SandboxError::Backend)?;
                        continue;
                    };
                    let mut final_argv = req.argv;
                    let mut final_vpath = req.virtual_path;
                    if let Some((interp_path, interp_arg)) = crate::parse_shebang(&elf_bytes) {
                        if let Ok((ivp, ihp, _)) =
                            kernel.fs.resolve(hypercage_abi::syscall::AT_FDCWD, &interp_path)
                        {
                            if let Ok(ibytes) = std::fs::read(&ihp) {
                                let mut new_argv = vec![interp_path];
                                if let Some(a) = interp_arg {
                                    new_argv.push(a);
                                }
                                new_argv.push(final_vpath.clone());
                                if final_argv.len() > 1 {
                                    new_argv.extend_from_slice(&final_argv[1..]);
                                }
                                elf_bytes = ibytes;
                                final_argv = new_argv;
                                final_vpath = ivp.to_string_lossy().into_owned();
                            }
                        }
                    }
                    let _ = vcpu.reset_arena_for_exec();
                    let _ = vcpu.set_fs_base(0);
                    let loaded = match load_elf64_for_arch_with_interp(
                        vcpu,
                        Arch::X86_64,
                        &elf_bytes,
                        &final_argv,
                        &req.envp,
                        kernel.config.uid,
                        kernel.config.gid,
                        |interp| {
                            if let Some(c) = config {
                                read_interp_for_config(c, interp)
                            } else {
                                std::fs::read(interp).map_err(|e| LoadError::InterpreterReadFailed {
                                    path: interp.to_string(),
                                    detail: e.to_string(),
                                })
                            }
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
                    kernel
                        .fs
                        .set_exec_memfd(req.exec_memfd_seals.map(|s| (s, elf_bytes.clone())));
                    kernel.apply_execve_image(&loaded, final_vpath, final_argv);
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
                let fault_regs = vcpu.read_last_regs();
                match kernel.try_deliver_fault_signal(
                    vcpu,
                    vector,
                    fault_addr,
                    error_code,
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
                        return Ok(code);
                    }
                    _ => {}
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
    let backend = VmBackend::new(backend_kind, config.ram_size, None)?;
    let arch = backend.arch();
    let mut vcpu = backend.create_vcpu()?;
    match &mut vcpu {
        BackendVcpu::HvfAarch64(v) => {
            let t_setup = Instant::now();
            validate_guest_ram_stage2_admission(config.ram_size)?;
            let (resolved_bytes, resolved_argv, resolved_exe) =
                resolve_initial_shebang(elf_bytes, argv, config)?;
            let actual_elf = resolved_bytes.as_deref().unwrap_or(elf_bytes);
            let mut kcfg = build_kernel_config(config, &resolved_argv);
            kcfg.guest_arch = Arch::Aarch64;
            if let Some(exe) = resolved_exe {
                kcfg.exe_path = exe;
            }
            // Optional live `wc-hl-manager` IPC registration (`HL_CONTAINER_SOCKET` / `--container-socket`).
            let mut manager_ipc: Option<(hypercage_container::ManagerClient, i32)> = None;
            if let Some(ref sock_path) = config.container_socket {
                if let Ok(mut client) = hypercage_container::ManagerClient::connect(sock_path, None)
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
                if let Ok(mut client) = hypercage_container::ManagerClient::connect(sock_path, None)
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
    host_cwd: Option<&Path>,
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
        let _ = (profile, argv, envp, sandboxed, host_cwd);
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
