//! Pure-Rust Linux `/dev/kvm` UAPI constants, structs, and libc FFI declarations.

pub const KVM_API_VERSION: i32 = 12;

pub const KVM_MEM_READONLY: u32 = 1 << 1;

// KVM ioctl numbers for Linux x86_64.
pub const KVM_GET_API_VERSION: u64 = 0xAE00;
pub const KVM_CREATE_VM: u64 = 0xAE01;
pub const KVM_CHECK_EXTENSION: u64 = 0xAE03;
pub const KVM_GET_VCPU_MMAP_SIZE: u64 = 0xAE04;
pub const KVM_GET_SUPPORTED_CPUID: u64 = 0xC008_AE05;

pub const KVM_CAP_MP_STATE: u64 = 14;
pub const KVM_CAP_VCPU_EVENTS: u64 = 41;
pub const KVM_CAP_DEBUGREGS: u64 = 50;
pub const KVM_CAP_XSAVE: u64 = 55;
pub const KVM_CAP_XCRS: u64 = 56;
pub const KVM_CAP_SYNC_REGS: u64 = 74;
pub const KVM_SYNC_X86_REGS: u64 = 1 << 0;
pub const KVM_CREATE_VCPU: u64 = 0xAE41;
pub const KVM_SET_USER_MEMORY_REGION: u64 = 0x4020_AE46;
pub const KVM_RUN: u64 = 0xAE80;
pub const KVM_GET_REGS: u64 = 0x8090_AE81;
pub const KVM_SET_REGS: u64 = 0x4090_AE82;
pub const KVM_GET_SREGS: u64 = 0x8138_AE83;
pub const KVM_SET_SREGS: u64 = 0x4138_AE84;
pub const KVM_GET_MSRS: u64 = 0xC008_AE88;
pub const KVM_SET_MSRS: u64 = 0x4008_AE89;
pub const KVM_SET_FPU: u64 = 0x41A0_AE8D;
pub const KVM_SET_CPUID2: u64 = 0x4008_AE90;
pub const KVM_SET_MP_STATE: u64 = 0x4004_AE99;
pub const KVM_SET_VCPU_EVENTS: u64 = 0x4040_AEA0;
pub const KVM_SET_DEBUGREGS: u64 = 0x4080_AEA2;
pub const KVM_GET_TSC_KHZ: u64 = 0xAEA3;
pub const KVM_SET_XSAVE: u64 = 0x5000_AEA5;
pub const KVM_GET_XCRS: u64 = 0x8188_AEA6;
pub const KVM_SET_XCRS: u64 = 0x4188_AEA7;
pub const KVM_MP_STATE_RUNNABLE: u32 = 0;

pub const XCR_XFEATURE_ENABLED_MASK: u32 = 0;
pub const CR4_OSXSAVE: u64 = 1 << 18;
pub const MADV_DONTNEED: i32 = 4;

// KVM exit reasons.
pub const KVM_EXIT_IO: u32 = 2;
pub const KVM_EXIT_HLT: u32 = 5;
pub const KVM_EXIT_MMIO: u32 = 6;
pub const KVM_EXIT_SHUTDOWN: u32 = 8;
pub const KVM_EXIT_FAIL_ENTRY: u32 = 9;
pub const KVM_EXIT_INTR: u32 = 10;
pub const KVM_EXIT_INTERNAL_ERROR: u32 = 17;

pub const KVM_EXIT_IO_OUT: u8 = 1;

// x86_64 MSR addresses.
pub const MSR_IA32_TSC: u32 = 0x0000_0010;
pub const MSR_EFER: u32 = 0xC000_0080;
pub const MSR_STAR: u32 = 0xC000_0081;
pub const MSR_LSTAR: u32 = 0xC000_0082;
pub const MSR_CSTAR: u32 = 0xC000_0083;
pub const MSR_FMASK: u32 = 0xC000_0084;
pub const MSR_FS_BASE: u32 = 0xC000_0100;
pub const MSR_GS_BASE: u32 = 0xC000_0101;
pub const MSR_KERNEL_GS_BASE: u32 = 0xC000_0102;
pub const MSR_TSC_AUX: u32 = 0xC000_0103;

// mmap constants.
pub const PROT_READ: i32 = 1;
pub const PROT_WRITE: i32 = 2;
pub const MAP_SHARED: i32 = 0x01;
pub const MAP_PRIVATE: i32 = 0x02;
pub const MAP_FIXED: i32 = 0x10;
pub const MAP_ANONYMOUS: i32 = 0x20;
pub const MAP_NORESERVE: i32 = 0x4000;
pub const MAP_FAILED: *mut u8 = usize::MAX as *mut u8;

pub const O_RDWR: i32 = 2;
pub const O_NONBLOCK: i32 = 0o4000;
pub const O_CLOEXEC: i32 = 0o2000000;

#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
pub struct KvmUserspaceMemoryRegion {
    pub slot: u32,
    pub flags: u32,
    pub guest_phys_addr: u64,
    pub memory_size: u64,
    pub userspace_addr: u64,
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
pub struct KvmRegs {
    pub rax: u64,
    pub rbx: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub rsp: u64,
    pub rbp: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub rip: u64,
    pub rflags: u64,
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
pub struct KvmSegment {
    pub base: u64,
    pub limit: u32,
    pub selector: u16,
    pub type_: u8,
    pub present: u8,
    pub dpl: u8,
    pub db: u8,
    pub s: u8,
    pub l: u8,
    pub g: u8,
    pub avl: u8,
    pub unusable: u8,
    pub padding: u8,
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
pub struct KvmDtable {
    pub base: u64,
    pub limit: u16,
    pub padding: [u16; 3],
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
pub struct KvmSregs {
    pub cs: KvmSegment,
    pub ds: KvmSegment,
    pub es: KvmSegment,
    pub fs: KvmSegment,
    pub gs: KvmSegment,
    pub ss: KvmSegment,
    pub tr: KvmSegment,
    pub ldt: KvmSegment,
    pub gdt: KvmDtable,
    pub idt: KvmDtable,
    pub cr0: u64,
    pub cr2: u64,
    pub cr3: u64,
    pub cr4: u64,
    pub cr8: u64,
    pub efer: u64,
    pub apic_base: u64,
    pub interrupt_bitmap: [u64; 4],
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
pub struct KvmMsrEntry {
    pub index: u32,
    pub reserved: u32,
    pub data: u64,
}

#[repr(C)]
pub struct KvmMsrsFixed<const N: usize> {
    pub nmsrs: u32,
    pub pad: u32,
    pub entries: [KvmMsrEntry; N],
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
pub struct KvmCpuidEntry2 {
    pub function: u32,
    pub index: u32,
    pub flags: u32,
    pub eax: u32,
    pub ebx: u32,
    pub ecx: u32,
    pub edx: u32,
    pub padding: [u32; 3],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct KvmCpuid2Fixed<const N: usize> {
    pub nent: u32,
    pub padding: u32,
    pub entries: [KvmCpuidEntry2; N],
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct KvmRunIo {
    pub direction: u8,
    pub size: u8,
    pub port: u16,
    pub count: u32,
    pub data_offset: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct KvmRunFailEntry {
    pub hardware_entry_failure_reason: u64,
    pub cpu: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct KvmRunInternalError {
    pub suberror: u32,
    pub ndata: u32,
    pub data: [u64; 16],
}

#[repr(C)]
pub union KvmRunPayload {
    pub io: KvmRunIo,
    pub fail_entry: KvmRunFailEntry,
    pub internal: KvmRunInternalError,
    pub raw: [u8; 256],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct KvmSyncRegs {
    pub regs: KvmRegs,
    pub sregs: KvmSregs,
}

#[repr(C)]
pub union KvmSyncRegsUnion {
    pub regs: KvmSyncRegs,
    pub padding: [u8; 2048],
}

#[repr(C)]
pub struct KvmRun {
    pub request_interrupt_window: u8,
    pub immediate_exit: u8,
    pub padding1: [u8; 6],
    pub exit_reason: u32,
    pub ready_for_interrupt_injection: u8,
    pub if_flag: u8,
    pub flags: u16,
    pub cr8: u64,
    pub apic_base: u64,
    pub payload: KvmRunPayload,
    pub kvm_valid_regs: u64,
    pub kvm_dirty_regs: u64,
    pub s: KvmSyncRegsUnion,
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
pub struct KvmXcr {
    pub xcr: u32,
    pub reserved: u32,
    pub value: u64,
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
pub struct KvmXcrs {
    pub nr_xcrs: u32,
    pub flags: u32,
    pub xcrs: [KvmXcr; 16],
    pub padding: [u64; 16],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct KvmFpu {
    pub fpr: [[u8; 16]; 8],
    pub fcw: u16,
    pub fsw: u16,
    pub ftwx: u8,
    pub pad1: u8,
    pub last_opcode: u16,
    pub last_ip: u64,
    pub last_dp: u64,
    pub xmm: [[u8; 16]; 16],
    pub mxcsr: u32,
    pub pad2: u32,
}

impl KvmFpu {
    /// Clean architectural x86_64 FPU/SSE reset state (`FCW=0x037F`, `MXCSR=0x1F80`,
    /// all x87/XMM registers zeroed).
    pub const fn clean_reset() -> Self {
        Self {
            fpr: [[0u8; 16]; 8],
            fcw: 0x037F,
            fsw: 0,
            ftwx: 0,
            pad1: 0,
            last_opcode: 0,
            last_ip: 0,
            last_dp: 0,
            xmm: [[0u8; 16]; 16],
            mxcsr: 0x1F80,
            pad2: 0,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct KvmXsave {
    pub region: [u32; 1024],
}

impl KvmXsave {
    /// Clean architectural x86_64 XSAVE reset state: legacy FXSAVE header initialized
    /// (`FCW=0x037F`, `MXCSR=0x1F80`), `XSTATE_BV=0`, and all XMM/YMM/ZMM/x87 state zeroed.
    pub fn clean_reset() -> Self {
        let mut x = Self {
            region: [0u32; 1024],
        };
        // Legacy FXSAVE layout: bytes 0..2 = FCW (0x037F), bytes 24..28 = MXCSR (0x1F80).
        x.region[0] = 0x037F;
        x.region[6] = 0x1F80;
        x
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct KvmDebugregs {
    pub db: [u64; 4],
    pub dr6: u64,
    pub dr7: u64,
    pub flags: u64,
    pub reserved: [u64; 9],
}

impl KvmDebugregs {
    /// Clean architectural x86_64 debug register reset state (`DR0..DR3 = 0`,
    /// `DR6 = 0xFFFF_0FF0`, `DR7 = 0x0400`).
    pub const fn clean_reset() -> Self {
        Self {
            db: [0; 4],
            dr6: 0xFFFF_0FF0,
            dr7: 0x0400,
            flags: 0,
            reserved: [0; 9],
        }
    }
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
pub struct KvmVcpuEvents {
    pub raw: [u64; 8],
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
pub struct KvmMpState {
    pub mp_state: u32,
}

const _: () = {
    assert!(std::mem::size_of::<KvmUserspaceMemoryRegion>() == 32);
    assert!(std::mem::size_of::<KvmRegs>() == 144);
    assert!(std::mem::size_of::<KvmSregs>() == 312);
    assert!(std::mem::size_of::<KvmXcrs>() == 392);
    assert!(std::mem::size_of::<KvmFpu>() == 416);
    assert!(std::mem::size_of::<KvmXsave>() == 4096);
    assert!(std::mem::size_of::<KvmDebugregs>() == 128);
    assert!(std::mem::size_of::<KvmVcpuEvents>() == 64);
    assert!(std::mem::size_of::<KvmMpState>() == 4);
    assert!(std::mem::offset_of!(KvmRun, kvm_valid_regs) == 288);
    assert!(std::mem::offset_of!(KvmRun, kvm_dirty_regs) == 296);
    assert!(std::mem::offset_of!(KvmRun, s) == 304);
};

#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
pub struct RawTimespec {
    pub tv_sec: i64,
    pub tv_nsec: i64,
}

pub const F_DUPFD_CLOEXEC: i32 = 1030;
#[cfg(target_os = "linux")]
pub const SYS_GETTID: i64 = 186;
pub const SYS_FUTEX: i64 = 202;
#[cfg(target_os = "linux")]
pub const SYS_TGKILL: i64 = 234;
#[cfg(target_os = "linux")]
pub const SIGUSR2: i32 = 12;
pub const FUTEX_WAKE_BITSET: i32 = 10;
pub const FUTEX_WAIT_BITSET: i32 = 9;
pub const FUTEX_REQUEUE: i32 = 3;
pub const FUTEX_CMP_REQUEUE: i32 = 4;

extern "C" {
    pub fn open(path: *const i8, flags: i32, ...) -> i32;
    pub fn close(fd: i32) -> i32;
    pub fn fcntl(fd: i32, cmd: i32, ...) -> i32;
    pub fn ioctl(fd: i32, request: u64, ...) -> i32;
    #[cfg(target_os = "linux")]
    pub fn getpid() -> i32;
    #[cfg(target_os = "linux")]
    pub fn signal(sig: i32, handler: extern "C" fn(i32)) -> usize;
    #[cfg(target_os = "linux")]
    pub fn siginterrupt(sig: i32, flag: i32) -> i32;
    pub fn mmap(
        addr: *mut u8,
        length: usize,
        prot: i32,
        flags: i32,
        fd: i32,
        offset: i64,
    ) -> *mut u8;
    pub fn munmap(addr: *mut u8, length: usize) -> i32;
    pub fn madvise(addr: *mut u8, length: usize, advice: i32) -> i32;
    pub fn syscall(number: i64, ...) -> i64;
}

pub fn last_errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}
