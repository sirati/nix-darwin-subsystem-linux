//! macOS Intel `x86_64` `Hypervisor.framework` (`hv_vmx_*` VMCS + EPT) backend.
//!
//! Reuses the `#![forbid(unsafe_code)]` [`hypercage_x86_pt`] 4-level W^X page-table
//! builder, GDT/TSS/IDT writer, and 72-byte Ring-0 `syscall`/`sysretq` trampoline
//! shared with Linux `hypercage-kvm`.
//!
//! On hosts where `sysctl kern.hv_support == 0` (such as AMD-hosted `macvm`),
//! [`HvfX86Vm::new`] returns [`HvfError::HypervisorUnavailable`] cleanly without
//! triggering a failed framework call; use [`crate::in_memory::InMemoryVm`] for
//! full Darwin OS/XNU/Mach/Seatbelt testing in nested environments.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use hypercage_abi::hypervisor::{Arch, HypervisorBackend, HypervisorExit, HypervisorVcpu, VcpuRegs};
use hypercage_abi::memory::{GuestMemory, MemoryError, PagePerms, SharedGuestMemory};
use hypercage_x86_pt::{
    trampoline_image, write_descriptor_tables, PageTableManager, GDT_GPA, IDT_GPA, PAGE_SIZE,
    PORT_FAULT_BP, PORT_FAULT_DE, PORT_FAULT_DF, PORT_FAULT_GP, PORT_FAULT_OTHER, PORT_FAULT_PF,
    PORT_FAULT_UD, PORT_SYSCALL, TRAMPOLINE_GPA, TSS_GPA, USER_MIN_ADDR,
};

use crate::HvfError;

// Intel SDM Vol. 3C Appendix B VMCS field encodings used by Apple `hv_vmx_vcpu_*`.
pub const VMCS_CTRL_PIN_BASED: u32 = 0x4000;
pub const VMCS_CTRL_CPU_BASED: u32 = 0x4002;
pub const VMCS_CTRL_CPU_BASED2: u32 = 0x401E;
pub const VMCS_CTRL_VMENTRY_CONTROLS: u32 = 0x4012;
pub const VMCS_CTRL_VMEXIT_CONTROLS: u32 = 0x400C;

pub const VMCS_RO_EXIT_REASON: u32 = 0x4402;
pub const VMCS_RO_EXIT_QUALIFIC: u32 = 0x6400;
pub const VMCS_RO_GUEST_LIN_ADDR: u32 = 0x640A;

pub const VMCS_GUEST_CS: u32 = 0x0802;
pub const VMCS_GUEST_SS: u32 = 0x0804;
pub const VMCS_GUEST_DS: u32 = 0x0806;
pub const VMCS_GUEST_ES: u32 = 0x0800;
pub const VMCS_GUEST_FS: u32 = 0x0808;
pub const VMCS_GUEST_GS: u32 = 0x080A;
pub const VMCS_GUEST_TR: u32 = 0x080E;
pub const VMCS_GUEST_LDTR: u32 = 0x080C;

pub const VMCS_GUEST_CS_LIMIT: u32 = 0x4802;
pub const VMCS_GUEST_SS_LIMIT: u32 = 0x4804;
pub const VMCS_GUEST_DS_LIMIT: u32 = 0x4806;
pub const VMCS_GUEST_ES_LIMIT: u32 = 0x4800;
pub const VMCS_GUEST_FS_LIMIT: u32 = 0x4808;
pub const VMCS_GUEST_GS_LIMIT: u32 = 0x480A;
pub const VMCS_GUEST_TR_LIMIT: u32 = 0x480E;
pub const VMCS_GUEST_GDTR_LIMIT: u32 = 0x4810;
pub const VMCS_GUEST_IDTR_LIMIT: u32 = 0x4812;

pub const VMCS_GUEST_CS_AR: u32 = 0x4816;
pub const VMCS_GUEST_SS_AR: u32 = 0x4818;
pub const VMCS_GUEST_DS_AR: u32 = 0x481A;
pub const VMCS_GUEST_ES_AR: u32 = 0x4814;
pub const VMCS_GUEST_FS_AR: u32 = 0x481C;
pub const VMCS_GUEST_GS_AR: u32 = 0x481E;
pub const VMCS_GUEST_LDTR_AR: u32 = 0x4820;
pub const VMCS_GUEST_TR_AR: u32 = 0x4822;

pub const VMCS_GUEST_CR0: u32 = 0x6800;
pub const VMCS_GUEST_CR3: u32 = 0x6802;
pub const VMCS_GUEST_CR4: u32 = 0x6804;
pub const VMCS_GUEST_FS_BASE: u32 = 0x680E;
pub const VMCS_GUEST_GS_BASE: u32 = 0x6810;
pub const VMCS_GUEST_TR_BASE: u32 = 0x6814;
pub const VMCS_GUEST_GDTR_BASE: u32 = 0x6816;
pub const VMCS_GUEST_IDTR_BASE: u32 = 0x6818;
pub const VMCS_GUEST_IA32_EFER: u32 = 0x2806;

// VMX basic exit reasons (`VMCS_RO_EXIT_REASON & 0xFFFF`).
pub const VMX_REASON_HLT: u32 = 12;
pub const VMX_REASON_IO: u32 = 30;
pub const VMX_REASON_EPT_VIOLATION: u32 = 48;

// Long-mode architectural control register values matching `hypercage-kvm`.
pub const CR0_LONG_MODE: u64 = 0x8005_0033; // PE | MP | ET | NE | WP | AM | PG
pub const CR4_LONG_MODE: u64 = 0x0000_06F8; // DE | PSE | PAE | PGE | OSFXSR | OSXMMEXCPT
pub const EFER_LONG_MODE: u64 = 0x0000_0D01; // SCE | LME | LMA | NXE

// MSR addresses for SYSCALL/SYSRET wiring.
pub const MSR_STAR: u32 = 0xC000_0081;
pub const MSR_LSTAR: u32 = 0xC000_0082;
pub const MSR_FMASK: u32 = 0xC000_0084;

/// Pure-safe snapshot of initial VMCS registers for entering 64-bit Long Mode
/// using [`hypercage_x86_pt`]'s shared page tables and Ring-0 trampoline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VmcsLongModeLayout {
    pub cr0: u64,
    pub cr3: u64,
    pub cr4: u64,
    pub efer: u64,
    pub gdtr_base: u64,
    pub gdtr_limit: u32,
    pub idtr_base: u64,
    pub idtr_limit: u32,
    pub tr_base: u64,
    pub tr_limit: u32,
    pub star: u64,
    pub lstar: u64,
    pub fmask: u64,
}

impl VmcsLongModeLayout {
    pub fn build(pml4_gpa: u64) -> Self {
        let (_bytes, layout) = trampoline_image();
        Self {
            cr0: CR0_LONG_MODE,
            cr3: pml4_gpa,
            cr4: CR4_LONG_MODE,
            efer: EFER_LONG_MODE,
            gdtr_base: GDT_GPA,
            gdtr_limit: 0x37,
            idtr_base: IDT_GPA,
            idtr_limit: 0x0FFF,
            tr_base: TSS_GPA,
            tr_limit: 0x67,
            star: (0x0013u64 << 48) | (0x0008u64 << 32),
            lstar: TRAMPOLINE_GPA + layout.syscall_handler_off,
            fmask: 0x0000_0700,
        }
    }
}

/// Decode a VMX `VMX_REASON_IO` exit qualification into `(port, is_out)`.
#[inline]
pub const fn decode_vmx_io_qualification(qual: u64) -> (u16, bool) {
    let port = ((qual >> 16) & 0xFFFF) as u16;
    let is_in = (qual & (1 << 3)) != 0;
    (port, !is_in)
}

/// Map a HyperCage Ring-0 trampoline I/O fault port to `(vector, name)`.
pub const fn fault_port_info(port: u16) -> Option<(u8, &'static str)> {
    match port {
        PORT_FAULT_DE => Some((0, "#DE Divide Error")),
        PORT_FAULT_BP => Some((3, "#BP Breakpoint")),
        PORT_FAULT_UD => Some((6, "#UD Invalid Opcode")),
        PORT_FAULT_DF => Some((8, "#DF Double Fault")),
        PORT_FAULT_GP => Some((13, "#GP General Protection Fault")),
        PORT_FAULT_PF => Some((14, "#PF Page Fault")),
        PORT_FAULT_OTHER => Some((255, "Unexpected CPU Exception")),
        _ => None,
    }
}

/// Apply VMX capability fixed-0 / fixed-1 masks to a control word.
#[inline]
pub const fn cap2ctrl(cap: u64, ctrl: u64) -> u64 {
    (ctrl | (cap & 0xFFFF_FFFF)) & (cap >> 32)
}

/// Initialize supervisor GDT/TSS/IDT, 4-level W^X page tables, and Ring-0 trampoline
/// into `ram` for an `x86_64` HVF VMX guest.
pub fn init_x86_supervisor_ram(ram: &mut [u8]) -> Result<(PageTableManager, VmcsLongModeLayout), HvfError> {
    let (bytes, layout) = trampoline_image();
    let off = TRAMPOLINE_GPA as usize;
    if off + bytes.len() > ram.len() {
        return Err(HvfError::InvalidConfig("guest RAM too small for x86 trampoline"));
    }
    ram[off..off + bytes.len()].copy_from_slice(bytes);
    write_descriptor_tables(ram, &layout)
        .map_err(|_| HvfError::InvalidConfig("failed to write x86 GDT/TSS/IDT"))?;
    let pt = PageTableManager::init(ram)
        .map_err(|_| HvfError::InvalidConfig("failed to initialize x86 page tables"))?;
    let vmcs = VmcsLongModeLayout::build(pt.pml4_gpa);
    Ok((pt, vmcs))
}

#[cfg(all(target_os = "macos", target_arch = "x86_64"))]
#[allow(dead_code)]
mod vmx_sys {
    use crate::hvf_sys::{HvMemoryFlags, HvReturn};
    use core::ffi::c_void;

    pub type HvVcpuIdX86 = u32;

    pub const HV_VM_DEFAULT: u64 = 0;
    pub const HV_VCPU_DEFAULT: u64 = 0;

    pub const HV_VMX_CAP_PINBASED: u32 = 0;
    pub const HV_VMX_CAP_PROCBASED: u32 = 1;
    pub const HV_VMX_CAP_PROCBASED2: u32 = 2;
    pub const HV_VMX_CAP_ENTRY: u32 = 3;
    pub const HV_VMX_CAP_EXIT: u32 = 4;

    #[repr(u32)]
    #[derive(Debug, Clone, Copy)]
    pub enum HvX86Reg {
        Rip = 0,
        Rflags = 1,
        Rax = 2,
        Rcx = 3,
        Rdx = 4,
        Rbx = 5,
        Rsi = 6,
        Rdi = 7,
        Rsp = 8,
        Rbp = 9,
        R8 = 10,
        R9 = 11,
        R10 = 12,
        R11 = 13,
        R12 = 14,
        R13 = 15,
        R14 = 16,
        R15 = 17,
    }

    #[link(name = "Hypervisor", kind = "framework")]
    extern "C" {
        pub fn hv_vm_create(flags: u64) -> HvReturn;
        pub fn hv_vm_destroy() -> HvReturn;
        pub fn hv_vm_map(uva: *const c_void, gpa: u64, size: usize, flags: HvMemoryFlags)
            -> HvReturn;
        pub fn hv_vm_unmap(gpa: u64, size: usize) -> HvReturn;
        pub fn hv_vm_protect(gpa: u64, size: usize, flags: HvMemoryFlags) -> HvReturn;
        pub fn hv_vcpu_create(vcpu: *mut HvVcpuIdX86, flags: u64) -> HvReturn;
        pub fn hv_vcpu_destroy(vcpu: HvVcpuIdX86) -> HvReturn;
        pub fn hv_vcpu_run(vcpu: HvVcpuIdX86) -> HvReturn;
        pub fn hv_vcpu_read_register(
            vcpu: HvVcpuIdX86,
            reg: HvX86Reg,
            value: *mut u64,
        ) -> HvReturn;
        pub fn hv_vcpu_write_register(
            vcpu: HvVcpuIdX86,
            reg: HvX86Reg,
            value: u64,
        ) -> HvReturn;
        pub fn hv_vcpu_enable_native_msr(vcpu: HvVcpuIdX86, msr: u32, enable: bool) -> HvReturn;
        pub fn hv_vcpu_write_msr(vcpu: HvVcpuIdX86, msr: u32, value: u64) -> HvReturn;
        pub fn hv_vmx_read_capability(field: u32, value: *mut u64) -> HvReturn;
        pub fn hv_vmx_vcpu_read_vmcs(
            vcpu: HvVcpuIdX86,
            field: u32,
            value: *mut u64,
        ) -> HvReturn;
        pub fn hv_vmx_vcpu_write_vmcs(
            vcpu: HvVcpuIdX86,
            field: u32,
            value: u64,
        ) -> HvReturn;
    }
}

struct HvfX86VmShared {
    ram_size: u64,
    #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
    ram: Arc<crate::SharedHvfMacosRam>,
    #[cfg(not(all(target_os = "macos", target_arch = "x86_64")))]
    ram: Arc<crate::SharedHvfRam>,
    pt: Mutex<PageTableManager>,
    #[cfg(not(all(target_os = "macos", target_arch = "x86_64")))]
    supervisor_ram: Mutex<Vec<u8>>,
    vmcs_layout: VmcsLongModeLayout,
    next_vcpu_id: AtomicU32,
}

#[cfg(all(target_os = "macos", target_arch = "x86_64"))]
impl Drop for HvfX86VmShared {
    fn drop(&mut self) {
        // SAFETY: All `HvfX86Vcpu`s drop before `Arc<HvfX86VmShared>` reaches zero.
        unsafe {
            let _ = vmx_sys::hv_vm_unmap(0, self.ram_size as usize);
            let _ = vmx_sys::hv_vm_destroy();
        }
    }
}

/// Multi-vCPU macOS Intel `x86_64` `Hypervisor.framework` (`hv_vmx_*`) VM.
pub struct HvfX86Vm {
    shared: Arc<HvfX86VmShared>,
}

/// Single hardware `x86_64` VMX vCPU executing Linux `x86_64` Ring-3 binaries.
pub struct HvfX86Vcpu {
    vcpu_id: u32,
    #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
    raw_vcpu: vmx_sys::HvVcpuIdX86,
    fs_base: u64,
    shared: Arc<HvfX86VmShared>,
}

#[cfg(all(target_os = "macos", target_arch = "x86_64"))]
impl Drop for HvfX86Vcpu {
    fn drop(&mut self) {
        // SAFETY: `self.raw_vcpu` is uniquely owned by this vCPU.
        unsafe {
            let _ = vmx_sys::hv_vcpu_destroy(self.raw_vcpu);
        }
    }
}

impl HvfX86Vm {
    /// Create a live macOS Intel `x86_64` `hv_vmx_*` VM.
    ///
    /// Cleanly returns [`HvfError::HypervisorUnavailable`] if `kern.hv_support == 0`
    /// (e.g. inside AMD-hosted `macvm`) or [`HvfError::UnsupportedPlatform`] on non-x86_64 macOS / Linux.
    pub fn new(ram_size: u64) -> Result<Self, HvfError> {
        if ram_size < 8 * 1024 * 1024 || (ram_size & (PAGE_SIZE - 1)) != 0 {
            return Err(HvfError::InvalidConfig(
                "ram_size must be 4 KiB-aligned and >= 8 MiB",
            ));
        }
        #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
        {
            use crate::hvf_sys::{
                mmap, munmap, HV_MEMORY_EXEC, HV_MEMORY_READ, HV_MEMORY_WRITE, HV_SUCCESS,
                MAP_ANON, MAP_FAILED, MAP_PRIVATE, PROT_READ, PROT_WRITE,
            };
            use hypercage_safety::{PagePerms as CheckedPerms, Stage2MapRequest, Stage2Verdict};

            if !hypercage_sys::sysctl_hv_support() {
                return Err(HvfError::HypervisorUnavailable(
                    "sysctl kern.hv_support == 0 (Intel VMX unavailable in this environment)",
                ));
            }
            // SAFETY: Allocates zeroed private anonymous RAM for guest physical address 0.
            let ram_ptr = unsafe {
                mmap(
                    core::ptr::null_mut(),
                    ram_size as usize,
                    PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANON,
                    -1,
                    0,
                )
            };
            if ram_ptr == MAP_FAILED {
                return Err(HvfError::MmapFailed);
            }
            // Validate host VM region before calling `hv_vm_map`.
            if let Ok(region) = hypercage_sys::query_vm_region(ram_ptr as u64, ram_size) {
                let req = Stage2MapRequest {
                    ipa: 0,
                    len: ram_size,
                    granule: PAGE_SIZE,
                    perms: CheckedPerms::USER_RW,
                    is_private_file_cow: false,
                };
                if let Stage2Verdict::Deny(reason) =
                    hypercage_sys::validate_stage2_region(&req, &region)
                {
                    // SAFETY: `ram_ptr` was allocated above and is not mapped into HVF.
                    unsafe {
                        munmap(ram_ptr, ram_size as usize);
                    }
                    return Err(HvfError::SptmAdmissionDenied(reason));
                }
            }

            // SAFETY: Creates the process-wide Intel HVF VM instance.
            let rc = unsafe { vmx_sys::hv_vm_create(vmx_sys::HV_VM_DEFAULT) };
            if rc != HV_SUCCESS {
                // SAFETY: `ram_ptr` was allocated above and is not mapped into HVF.
                unsafe {
                    munmap(ram_ptr, ram_size as usize);
                }
                return Err(HvfError::HvfCallFailed {
                    op: "hv_vm_create",
                    code: rc,
                });
            }
            // SAFETY: Maps `[0, ram_size)` EPT IPA backed by `ram_ptr`.
            let rc = unsafe {
                vmx_sys::hv_vm_map(
                    ram_ptr as *const core::ffi::c_void,
                    0,
                    ram_size as usize,
                    HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC,
                )
            };
            if rc != HV_SUCCESS {
                // SAFETY: Tears down HVF VM and unmaps `ram_ptr` on failure.
                unsafe {
                    let _ = vmx_sys::hv_vm_destroy();
                    munmap(ram_ptr, ram_size as usize);
                }
                return Err(HvfError::HvfCallFailed {
                    op: "hv_vm_map",
                    code: rc,
                });
            }

            // SAFETY: Exclusively owned guest RAM during VM init.
            let ram_slice =
                unsafe { core::slice::from_raw_parts_mut(ram_ptr, ram_size as usize) };
            let (pt, vmcs_layout) = init_x86_supervisor_ram(ram_slice)?;
            Ok(Self {
                shared: Arc::new(HvfX86VmShared {
                    ram_size,
                    ram: Arc::new(crate::SharedHvfMacosRam::from_raw(ram_ptr, ram_size as usize)),
                    pt: Mutex::new(pt),
                    vmcs_layout,
                    next_vcpu_id: AtomicU32::new(0),
                }),
            })
        }
        #[cfg(not(all(target_os = "macos", target_arch = "x86_64")))]
        {
            let _ = PORT_SYSCALL;
            Err(HvfError::UnsupportedPlatform)
        }
    }

    pub fn spawn_vcpu(&self) -> Result<HvfX86Vcpu, HvfError> {
        let vcpu_id = self.shared.next_vcpu_id.fetch_add(1, Ordering::SeqCst);
        #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
        {
            use crate::hvf_sys::HV_SUCCESS;
            let mut raw_vcpu: vmx_sys::HvVcpuIdX86 = 0;
            // SAFETY: Creates a new Intel VMX vCPU handle owned by this `HvfX86Vcpu`.
            let rc = unsafe { vmx_sys::hv_vcpu_create(&mut raw_vcpu, vmx_sys::HV_VCPU_DEFAULT) };
            if rc != HV_SUCCESS {
                return Err(HvfError::HvfCallFailed {
                    op: "hv_vcpu_create",
                    code: rc,
                });
            }
            let l = self.shared.vmcs_layout;
            // SAFETY: Configure VMCS controls and 64-bit Long Mode guest state on `raw_vcpu`.
            unsafe {
                let mut cap_pin = 0u64;
                let mut cap_proc = 0u64;
                let mut cap_proc2 = 0u64;
                let mut cap_entry = 0u64;
                let mut cap_exit = 0u64;
                let _ = vmx_sys::hv_vmx_read_capability(vmx_sys::HV_VMX_CAP_PINBASED, &mut cap_pin);
                let _ = vmx_sys::hv_vmx_read_capability(vmx_sys::HV_VMX_CAP_PROCBASED, &mut cap_proc);
                let _ = vmx_sys::hv_vmx_read_capability(vmx_sys::HV_VMX_CAP_PROCBASED2, &mut cap_proc2);
                let _ = vmx_sys::hv_vmx_read_capability(vmx_sys::HV_VMX_CAP_ENTRY, &mut cap_entry);
                let _ = vmx_sys::hv_vmx_read_capability(vmx_sys::HV_VMX_CAP_EXIT, &mut cap_exit);

                let _ = vmx_sys::hv_vmx_vcpu_write_vmcs(raw_vcpu, VMCS_CTRL_PIN_BASED, cap2ctrl(cap_pin, 0));
                let _ = vmx_sys::hv_vmx_vcpu_write_vmcs(
                    raw_vcpu,
                    VMCS_CTRL_CPU_BASED,
                    cap2ctrl(cap_proc, (1 << 7) | (1 << 24) | (1 << 31)), // HLT | UNCOND_IO | SECONDARY
                );
                let _ = vmx_sys::hv_vmx_vcpu_write_vmcs(
                    raw_vcpu,
                    VMCS_CTRL_CPU_BASED2,
                    cap2ctrl(cap_proc2, (1 << 1) | (1 << 5)), // EPT | VPID
                );
                let _ = vmx_sys::hv_vmx_vcpu_write_vmcs(
                    raw_vcpu,
                    VMCS_CTRL_VMENTRY_CONTROLS,
                    cap2ctrl(cap_entry, (1 << 9) | (1 << 15)), // IA32E_GUEST | LOAD_EFER
                );
                let _ = vmx_sys::hv_vmx_vcpu_write_vmcs(
                    raw_vcpu,
                    VMCS_CTRL_VMEXIT_CONTROLS,
                    cap2ctrl(cap_exit, (1 << 9) | (1 << 20) | (1 << 21)), // HOST_64 | SAVE/LOAD_EFER
                );

                // Long-mode CR0/CR3/CR4/EFER & descriptor tables.
                let _ = vmx_sys::hv_vmx_vcpu_write_vmcs(raw_vcpu, VMCS_GUEST_CR0, l.cr0);
                let _ = vmx_sys::hv_vmx_vcpu_write_vmcs(raw_vcpu, VMCS_GUEST_CR3, l.cr3);
                let _ = vmx_sys::hv_vmx_vcpu_write_vmcs(raw_vcpu, VMCS_GUEST_CR4, l.cr4);
                let _ = vmx_sys::hv_vmx_vcpu_write_vmcs(raw_vcpu, VMCS_GUEST_IA32_EFER, l.efer);
                let _ = vmx_sys::hv_vmx_vcpu_write_vmcs(raw_vcpu, VMCS_GUEST_GDTR_BASE, l.gdtr_base);
                let _ = vmx_sys::hv_vmx_vcpu_write_vmcs(raw_vcpu, VMCS_GUEST_GDTR_LIMIT, u64::from(l.gdtr_limit));
                let _ = vmx_sys::hv_vmx_vcpu_write_vmcs(raw_vcpu, VMCS_GUEST_IDTR_BASE, l.idtr_base);
                let _ = vmx_sys::hv_vmx_vcpu_write_vmcs(raw_vcpu, VMCS_GUEST_IDTR_LIMIT, u64::from(l.idtr_limit));
                let _ = vmx_sys::hv_vmx_vcpu_write_vmcs(raw_vcpu, VMCS_GUEST_TR, 0x28);
                let _ = vmx_sys::hv_vmx_vcpu_write_vmcs(raw_vcpu, VMCS_GUEST_TR_BASE, l.tr_base);
                let _ = vmx_sys::hv_vmx_vcpu_write_vmcs(raw_vcpu, VMCS_GUEST_TR_LIMIT, u64::from(l.tr_limit));
                let _ = vmx_sys::hv_vmx_vcpu_write_vmcs(raw_vcpu, VMCS_GUEST_TR_AR, 0x008B);
                let _ = vmx_sys::hv_vmx_vcpu_write_vmcs(raw_vcpu, VMCS_GUEST_LDTR, 0);
                let _ = vmx_sys::hv_vmx_vcpu_write_vmcs(raw_vcpu, VMCS_GUEST_LDTR_AR, 0x10000);

                // Ring-3 CS (0x2B) / SS,DS,ES,FS,GS (0x23) for user execution.
                let _ = vmx_sys::hv_vmx_vcpu_write_vmcs(raw_vcpu, VMCS_GUEST_CS, 0x2B);
                let _ = vmx_sys::hv_vmx_vcpu_write_vmcs(raw_vcpu, VMCS_GUEST_CS_LIMIT, 0xFFFF_FFFF);
                let _ = vmx_sys::hv_vmx_vcpu_write_vmcs(raw_vcpu, VMCS_GUEST_CS_AR, 0xA0FB);
                for (sel, lim, ar) in [
                    (VMCS_GUEST_SS, VMCS_GUEST_SS_LIMIT, VMCS_GUEST_SS_AR),
                    (VMCS_GUEST_DS, VMCS_GUEST_DS_LIMIT, VMCS_GUEST_DS_AR),
                    (VMCS_GUEST_ES, VMCS_GUEST_ES_LIMIT, VMCS_GUEST_ES_AR),
                    (VMCS_GUEST_FS, VMCS_GUEST_FS_LIMIT, VMCS_GUEST_FS_AR),
                    (VMCS_GUEST_GS, VMCS_GUEST_GS_LIMIT, VMCS_GUEST_GS_AR),
                ] {
                    let _ = vmx_sys::hv_vmx_vcpu_write_vmcs(raw_vcpu, sel, 0x23);
                    let _ = vmx_sys::hv_vmx_vcpu_write_vmcs(raw_vcpu, lim, 0xFFFF_FFFF);
                    let _ = vmx_sys::hv_vmx_vcpu_write_vmcs(raw_vcpu, ar, 0xC0F3);
                }

                // Wire SYSCALL/SYSRET MSRs to our Ring-0 trampoline.
                let _ = vmx_sys::hv_vcpu_enable_native_msr(raw_vcpu, MSR_STAR, true);
                let _ = vmx_sys::hv_vcpu_enable_native_msr(raw_vcpu, MSR_LSTAR, true);
                let _ = vmx_sys::hv_vcpu_enable_native_msr(raw_vcpu, MSR_FMASK, true);
                let _ = vmx_sys::hv_vcpu_write_msr(raw_vcpu, MSR_STAR, l.star);
                let _ = vmx_sys::hv_vcpu_write_msr(raw_vcpu, MSR_LSTAR, l.lstar);
                let _ = vmx_sys::hv_vcpu_write_msr(raw_vcpu, MSR_FMASK, l.fmask);
            }
            Ok(HvfX86Vcpu {
                vcpu_id,
                raw_vcpu,
                fs_base: 0,
                shared: Arc::clone(&self.shared),
            })
        }
        #[cfg(not(all(target_os = "macos", target_arch = "x86_64")))]
        {
            let _ = (vcpu_id, &self.shared.vmcs_layout, &self.shared.supervisor_ram);
            Err(HvfError::UnsupportedPlatform)
        }
    }
}

impl HypervisorBackend for HvfX86Vm {
    type Vcpu = HvfX86Vcpu;

    fn arch(&self) -> Arch {
        Arch::X86_64
    }

    fn create_vcpu(&self) -> Result<Self::Vcpu, String> {
        self.spawn_vcpu().map_err(|e| e.to_string())
    }
}

impl GuestMemory for HvfX86Vcpu {
    fn ram_size(&self) -> u64 {
        self.shared.ram_size
    }

    fn shared_memory(&self) -> Option<Arc<dyn SharedGuestMemory>> {
        Some(Arc::clone(&self.shared.ram) as Arc<dyn SharedGuestMemory>)
    }

    fn read_bytes(&self, addr: u64, buf: &mut [u8]) -> Result<(), MemoryError> {
        self.shared.ram.read_bytes(addr, buf)
    }

    fn write_bytes(&mut self, addr: u64, data: &[u8]) -> Result<(), MemoryError> {
        self.shared.ram.write_bytes(addr, data)
    }

    fn map_pages(&mut self, addr: u64, len: u64, perms: PagePerms) -> Result<(), MemoryError> {
        let checked = perms.to_checked()?;
        if (addr & (PAGE_SIZE - 1)) != 0 || (len & (PAGE_SIZE - 1)) != 0 {
            return Err(MemoryError::Unaligned { addr });
        }
        let end = addr.checked_add(len).ok_or(MemoryError::OutOfBounds {
            addr,
            len: len as usize,
        })?;
        if addr < USER_MIN_ADDR || end > self.shared.ram_size {
            return Err(MemoryError::OutOfBounds {
                addr,
                len: len as usize,
            });
        }
        let mut pt = self.shared.pt.lock().unwrap();
        #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
        {
            // SAFETY: `pt` mutex serializes supervisor page-table RAM writes inside `[0, USER_MIN_ADDR)`.
            let sup = unsafe {
                core::slice::from_raw_parts_mut(self.shared.ram.as_mut_ptr(), USER_MIN_ADDR as usize)
            };
            let mut cur = addr;
            while cur < end {
                pt.map_page(sup, cur, cur, checked)
                    .map_err(|_| MemoryError::WxViolation)?;
                cur += PAGE_SIZE;
            }
        }
        #[cfg(not(all(target_os = "macos", target_arch = "x86_64")))]
        {
            let mut sup = self.shared.supervisor_ram.lock().unwrap();
            let mut cur = addr;
            while cur < end {
                pt.map_page(&mut sup, cur, cur, checked)
                    .map_err(|_| MemoryError::WxViolation)?;
                cur += PAGE_SIZE;
            }
        }
        Ok(())
    }

    fn unmap_pages(&mut self, addr: u64, len: u64) -> Result<(), MemoryError> {
        if (addr & (PAGE_SIZE - 1)) != 0 || (len & (PAGE_SIZE - 1)) != 0 {
            return Err(MemoryError::Unaligned { addr });
        }
        let end = addr.checked_add(len).ok_or(MemoryError::OutOfBounds {
            addr,
            len: len as usize,
        })?;
        if addr < USER_MIN_ADDR || end > self.shared.ram_size {
            return Err(MemoryError::OutOfBounds {
                addr,
                len: len as usize,
            });
        }
        let mut pt = self.shared.pt.lock().unwrap();
        #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
        {
            // SAFETY: `pt` mutex serializes supervisor page-table RAM writes inside `[0, USER_MIN_ADDR)`.
            let sup = unsafe {
                core::slice::from_raw_parts_mut(self.shared.ram.as_mut_ptr(), USER_MIN_ADDR as usize)
            };
            let mut cur = addr;
            while cur < end {
                pt.unmap_page(sup, cur)
                    .map_err(|_| MemoryError::OutOfBounds { addr: cur, len: PAGE_SIZE as usize })?;
                cur += PAGE_SIZE;
            }
        }
        #[cfg(not(all(target_os = "macos", target_arch = "x86_64")))]
        {
            let mut sup = self.shared.supervisor_ram.lock().unwrap();
            let mut cur = addr;
            while cur < end {
                pt.unmap_page(&mut sup, cur)
                    .map_err(|_| MemoryError::OutOfBounds { addr: cur, len: PAGE_SIZE as usize })?;
                cur += PAGE_SIZE;
            }
        }
        Ok(())
    }

    fn set_fs_base(&mut self, base: u64) -> Result<(), MemoryError> {
        self.fs_base = base;
        #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
        {
            // SAFETY: Updates guest `FS_BASE` in VMCS on our owned vCPU.
            unsafe {
                let _ = vmx_sys::hv_vmx_vcpu_write_vmcs(self.raw_vcpu, VMCS_GUEST_FS_BASE, base);
            }
        }
        Ok(())
    }

    fn fs_base(&self) -> u64 {
        self.fs_base
    }
}

impl HypervisorVcpu for HvfX86Vcpu {
    fn arch(&self) -> Arch {
        Arch::X86_64
    }

    fn vcpu_id(&self) -> u32 {
        self.vcpu_id
    }

    fn enter_user(&mut self, entry_pc: u64, initial_sp: u64) -> Result<(), String> {
        let regs = hypercage_abi::structs::GuestRegs {
            rip: entry_pc,
            rsp: initial_sp,
            rflags: 0x202,
            ..Default::default()
        };
        self.enter_user_with_regs(&VcpuRegs::X86_64(regs))
    }

    fn enter_user_with_regs(&mut self, regs: &VcpuRegs) -> Result<(), String> {
        let VcpuRegs::X86_64(r) = regs else {
            return Err(HvfError::WrongArchitecture.to_string());
        };
        #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
        {
            use vmx_sys::{hv_vcpu_write_register, HvX86Reg};
            let pairs = [
                (HvX86Reg::Rip, r.rip),
                (HvX86Reg::Rsp, r.rsp),
                (HvX86Reg::Rflags, r.rflags | 0x202),
                (HvX86Reg::Rax, r.rax),
                (HvX86Reg::Rbx, r.rbx),
                (HvX86Reg::Rcx, r.rcx),
                (HvX86Reg::Rdx, r.rdx),
                (HvX86Reg::Rsi, r.rsi),
                (HvX86Reg::Rdi, r.rdi),
                (HvX86Reg::Rbp, r.rbp),
                (HvX86Reg::R8, r.r8),
                (HvX86Reg::R9, r.r9),
                (HvX86Reg::R10, r.r10),
                (HvX86Reg::R11, r.r11),
                (HvX86Reg::R12, r.r12),
                (HvX86Reg::R13, r.r13),
                (HvX86Reg::R14, r.r14),
                (HvX86Reg::R15, r.r15),
            ];
            for (reg, val) in pairs {
                // SAFETY: `self.raw_vcpu` is a live x86_64 VMX vCPU.
                unsafe {
                    let _ = hv_vcpu_write_register(self.raw_vcpu, reg, val);
                }
            }
            Ok(())
        }
        #[cfg(not(all(target_os = "macos", target_arch = "x86_64")))]
        {
            let _ = r;
            Err(HvfError::UnsupportedPlatform.to_string())
        }
    }

    fn run_until_exit(&mut self) -> Result<HypervisorExit, String> {
        #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
        {
            use crate::hvf_sys::HV_SUCCESS;
            use vmx_sys::{hv_vcpu_read_register, hv_vcpu_run, hv_vmx_vcpu_read_vmcs, HvX86Reg};

            // SAFETY: Executes guest code on our configured VMX vCPU.
            let rc = unsafe { hv_vcpu_run(self.raw_vcpu) };
            if rc != HV_SUCCESS {
                return Err(HvfError::HvfCallFailed {
                    op: "hv_vcpu_run",
                    code: rc,
                }
                .to_string());
            }
            let mut reason = 0u64;
            let mut qual = 0u64;
            let mut lin = 0u64;
            // SAFETY: Reads exit metadata from paused VMCS.
            unsafe {
                let _ = hv_vmx_vcpu_read_vmcs(self.raw_vcpu, VMCS_RO_EXIT_REASON, &mut reason);
                let _ = hv_vmx_vcpu_read_vmcs(self.raw_vcpu, VMCS_RO_EXIT_QUALIFIC, &mut qual);
                let _ = hv_vmx_vcpu_read_vmcs(self.raw_vcpu, VMCS_RO_GUEST_LIN_ADDR, &mut lin);
            }
            match (reason & 0xFFFF) as u32 {
                VMX_REASON_IO => {
                    let (port, _is_out) = decode_vmx_io_qualification(qual);
                    if port == PORT_SYSCALL {
                        let mut g = hypercage_abi::structs::GuestRegs::default();
                        let read_reg = |reg: HvX86Reg| -> u64 {
                            let mut v = 0u64;
                            // SAFETY: Reads GPR from paused VMX vCPU.
                            unsafe {
                                let _ = hv_vcpu_read_register(self.raw_vcpu, reg, &mut v);
                            }
                            v
                        };
                        g.rax = read_reg(HvX86Reg::Rax);
                        g.rbx = read_reg(HvX86Reg::Rbx);
                        g.rcx = read_reg(HvX86Reg::Rcx);
                        g.rdx = read_reg(HvX86Reg::Rdx);
                        g.rsi = read_reg(HvX86Reg::Rsi);
                        g.rdi = read_reg(HvX86Reg::Rdi);
                        g.rsp = read_reg(HvX86Reg::Rsp);
                        g.rbp = read_reg(HvX86Reg::Rbp);
                        g.r8 = read_reg(HvX86Reg::R8);
                        g.r9 = read_reg(HvX86Reg::R9);
                        g.r10 = read_reg(HvX86Reg::R10);
                        g.r11 = read_reg(HvX86Reg::R11);
                        g.r12 = read_reg(HvX86Reg::R12);
                        g.r13 = read_reg(HvX86Reg::R13);
                        g.r14 = read_reg(HvX86Reg::R14);
                        g.r15 = read_reg(HvX86Reg::R15);
                        g.rip = g.rcx;
                        g.rflags = g.r11;
                        return Ok(HypervisorExit::Syscall(VcpuRegs::X86_64(g)));
                    }
                    if let Some((vector, name)) = fault_port_info(port) {
                        let mut rip = 0u64;
                        // SAFETY: Reads RIP on paused vCPU.
                        unsafe {
                            let _ = hv_vcpu_read_register(self.raw_vcpu, HvX86Reg::Rip, &mut rip);
                        }
                        return Ok(HypervisorExit::GuestFault {
                            vector,
                            name,
                            pc: rip,
                            fault_addr: lin,
                            error_code: qual,
                        });
                    }
                    Ok(HypervisorExit::Halted)
                }
                VMX_REASON_EPT_VIOLATION => {
                    let mut rip = 0u64;
                    // SAFETY: Reads RIP on paused vCPU.
                    unsafe {
                        let _ = hv_vcpu_read_register(self.raw_vcpu, HvX86Reg::Rip, &mut rip);
                    }
                    Ok(HypervisorExit::GuestFault {
                        vector: 14,
                        name: "#PF EPT Violation",
                        pc: rip,
                        fault_addr: lin,
                        error_code: qual,
                    })
                }
                VMX_REASON_HLT => Ok(HypervisorExit::Halted),
                _ => Ok(HypervisorExit::Halted),
            }
        }
        #[cfg(not(all(target_os = "macos", target_arch = "x86_64")))]
        {
            Err(HvfError::UnsupportedPlatform.to_string())
        }
    }

    fn complete_syscall(&mut self, ret: i64) -> Result<(), String> {
        #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
        {
            // SAFETY: Commits x86_64 syscall return register `RAX` before `sysretq`.
            let rc = unsafe {
                vmx_sys::hv_vcpu_write_register(self.raw_vcpu, vmx_sys::HvX86Reg::Rax, ret as u64)
            };
            if rc != crate::hvf_sys::HV_SUCCESS {
                return Err(HvfError::HvfCallFailed {
                    op: "hv_vcpu_write_register(RAX)",
                    code: rc,
                }
                .to_string());
            }
            Ok(())
        }
        #[cfg(not(all(target_os = "macos", target_arch = "x86_64")))]
        {
            let _ = ret;
            Err(HvfError::UnsupportedPlatform.to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn x86_vmx_supervisor_ram_and_io_qualification_decoder() {
        let mut ram = vec![0u8; 4 * 1024 * 1024];
        let (pt, vmcs) = init_x86_supervisor_ram(&mut ram).unwrap();
        assert_eq!(vmcs.cr3, pt.pml4_gpa);
        assert_eq!(vmcs.gdtr_base, GDT_GPA);
        assert_eq!(vmcs.idtr_base, IDT_GPA);
        let (_bytes, layout) = trampoline_image();
        assert_eq!(vmcs.lstar, TRAMPOLINE_GPA + layout.syscall_handler_off);

        // Verify VMX I/O exit qualification for `out 0x10, al` (syscall trap port).
        let qual = u64::from(PORT_SYSCALL) << 16;
        assert_eq!(decode_vmx_io_qualification(qual), (PORT_SYSCALL, true));
        assert_eq!(fault_port_info(PORT_FAULT_PF), Some((14, "#PF Page Fault")));
        assert_eq!(cap2ctrl((0xFFFFu64 << 32) | 0x0001, 0x0004), 0x0005);
    }
}
