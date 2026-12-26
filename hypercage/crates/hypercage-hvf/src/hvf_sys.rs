//! Pure-Rust Apple Silicon `Hypervisor.framework` (`<Hypervisor/Hypervisor.h>`)
//! UAPI constants, structs, and macOS FFI bindings.

/// `hv_return_t` result codes from `<Hypervisor/hv_error.h>`.
pub type HvReturn = i32;

pub const HV_SUCCESS: HvReturn = 0;
pub const HV_ERROR: HvReturn = -85377023; // 0xFAE94001
pub const HV_BUSY: HvReturn = -85377022;
pub const HV_BAD_ARGUMENT: HvReturn = -85377021;
pub const HV_ILLEGAL_GUEST_STATE: HvReturn = -85377020;
pub const HV_NO_RESOURCES: HvReturn = -85377019;
pub const HV_NO_DEVICE: HvReturn = -85377018;
pub const HV_DENIED: HvReturn = -85377017;
pub const HV_UNSUPPORTED: HvReturn = -85377009;

/// Guest physical memory permission flags (`hv_memory_flags_t`).
pub type HvMemoryFlags = u64;
pub const HV_MEMORY_READ: HvMemoryFlags = 1 << 0;
pub const HV_MEMORY_WRITE: HvMemoryFlags = 1 << 1;
pub const HV_MEMORY_EXEC: HvMemoryFlags = 1 << 2;

/// Opaque vCPU identifier (`hv_vcpu_t`).
pub type HvVcpuId = u64;
/// Guest physical address (`hv_ipa_t`).
pub type HvIpa = u64;

/// AArch64 general-purpose registers (`hv_reg_t`).
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HvReg {
    X0 = 0,
    X1 = 1,
    X2 = 2,
    X3 = 3,
    X4 = 4,
    X5 = 5,
    X6 = 6,
    X7 = 7,
    X8 = 8,
    X9 = 9,
    X10 = 10,
    X11 = 11,
    X12 = 12,
    X13 = 13,
    X14 = 14,
    X15 = 15,
    X16 = 16,
    X17 = 17,
    X18 = 18,
    X19 = 19,
    X20 = 20,
    X21 = 21,
    X22 = 22,
    X23 = 23,
    X24 = 24,
    X25 = 25,
    X26 = 26,
    X27 = 27,
    X28 = 28,
    X29 = 29,
    X30 = 30,
    Pc = 31,
    Fpcr = 32,
    Fpsr = 33,
    Cpsr = 34,
}

impl HvReg {
    pub const fn gpr(index: usize) -> Option<Self> {
        match index {
            0 => Some(Self::X0),
            1 => Some(Self::X1),
            2 => Some(Self::X2),
            3 => Some(Self::X3),
            4 => Some(Self::X4),
            5 => Some(Self::X5),
            6 => Some(Self::X6),
            7 => Some(Self::X7),
            8 => Some(Self::X8),
            9 => Some(Self::X9),
            10 => Some(Self::X10),
            11 => Some(Self::X11),
            12 => Some(Self::X12),
            13 => Some(Self::X13),
            14 => Some(Self::X14),
            15 => Some(Self::X15),
            16 => Some(Self::X16),
            17 => Some(Self::X17),
            18 => Some(Self::X18),
            19 => Some(Self::X19),
            20 => Some(Self::X20),
            21 => Some(Self::X21),
            22 => Some(Self::X22),
            23 => Some(Self::X23),
            24 => Some(Self::X24),
            25 => Some(Self::X25),
            26 => Some(Self::X26),
            27 => Some(Self::X27),
            28 => Some(Self::X28),
            29 => Some(Self::X29),
            30 => Some(Self::X30),
            _ => None,
        }
    }
}

/// AArch64 system register encodings (`hv_sys_reg_t` from `<Hypervisor/hv_vcpu_types.h>`).
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HvSysReg {
    SctlrEl1 = 0xC080,
    CpacrEl1 = 0xC082,
    Ttbr0El1 = 0xC100,
    Ttbr1El1 = 0xC101,
    TcrEl1 = 0xC102,
    SpsrEl1 = 0xC200,
    ElrEl1 = 0xC201,
    SpEl0 = 0xC208,
    EsrEl1 = 0xC290,
    FarEl1 = 0xC300,
    MairEl1 = 0xC510,
    VbarEl1 = 0xC600,
    CntkctlEl1 = 0xC708,
    TpidrEl0 = 0xDE82,
    TpidrRoEl0 = 0xDE83,
    TpidrEl1 = 0xC684,
    SpEl1 = 0xE208,
}

/// Exit reasons reported in `hv_vcpu_exit_t.reason`.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HvExitReason {
    Canceled = 0,
    Exception = 1,
    VtimerActivated = 2,
    Unknown = 3,
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
pub struct HvVcpuExitException {
    pub syndrome: u64,
    pub virtual_address: u64,
    pub physical_address: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct HvVcpuExit {
    pub reason: HvExitReason,
    pub exception: HvVcpuExitException,
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[link(name = "Hypervisor", kind = "framework")]
extern "C" {
    pub fn hv_vm_create(config: *mut core::ffi::c_void) -> HvReturn;
    pub fn hv_vm_destroy() -> HvReturn;
    pub fn hv_vm_map(
        addr: *mut core::ffi::c_void,
        ipa: HvIpa,
        size: usize,
        flags: HvMemoryFlags,
    ) -> HvReturn;
    pub fn hv_vm_unmap(ipa: HvIpa, size: usize) -> HvReturn;
    pub fn hv_vm_protect(ipa: HvIpa, size: usize, flags: HvMemoryFlags) -> HvReturn;

    pub fn hv_vcpu_config_create() -> *mut core::ffi::c_void;
    pub fn hv_vcpu_create(
        vcpu: *mut HvVcpuId,
        exit: *mut *mut HvVcpuExit,
        config: *mut core::ffi::c_void,
    ) -> HvReturn;
    pub fn hv_vcpu_destroy(vcpu: HvVcpuId) -> HvReturn;
    pub fn hv_vcpu_run(vcpu: HvVcpuId) -> HvReturn;
    pub fn hv_vcpus_exit(vcpus: *const HvVcpuId, vcpu_count: u32) -> HvReturn;
    pub fn hv_vcpu_get_reg(vcpu: HvVcpuId, reg: HvReg, value: *mut u64) -> HvReturn;
    pub fn hv_vcpu_set_reg(vcpu: HvVcpuId, reg: HvReg, value: u64) -> HvReturn;
    pub fn hv_vcpu_get_simd_fp_reg(vcpu: HvVcpuId, reg: u32, value: *mut u128) -> HvReturn;
    pub fn hv_vcpu_set_simd_fp_reg(vcpu: HvVcpuId, reg: u32, value: u128) -> HvReturn;
    pub fn hv_vcpu_get_sys_reg(vcpu: HvVcpuId, reg: HvSysReg, value: *mut u64) -> HvReturn;
    pub fn hv_vcpu_set_sys_reg(vcpu: HvVcpuId, reg: HvSysReg, value: u64) -> HvReturn;
}

#[cfg(target_os = "macos")]
extern "C" {
    pub fn mmap(
        addr: *mut u8,
        length: usize,
        prot: i32,
        flags: i32,
        fd: i32,
        offset: i64,
    ) -> *mut u8;
    pub fn munmap(addr: *mut u8, length: usize) -> i32;
}

#[cfg(target_os = "macos")]
pub const PROT_READ: i32 = 1;
#[cfg(target_os = "macos")]
pub const PROT_WRITE: i32 = 2;
#[cfg(target_os = "macos")]
pub const MAP_SHARED: i32 = 0x0001;
#[cfg(target_os = "macos")]
pub const MAP_PRIVATE: i32 = 0x0002;
#[cfg(target_os = "macos")]
pub const MAP_FIXED: i32 = 0x0010;
#[cfg(target_os = "macos")]
pub const MAP_ANON: i32 = 0x1000;
#[cfg(target_os = "macos")]
pub const MAP_FAILED: *mut u8 = usize::MAX as *mut u8;
