//! Pure-Rust Linux `/dev/kvm` UAPI constants, structs, and libc FFI declarations.

pub const KVM_API_VERSION: i32 = 12;

pub const KVM_MEM_READONLY: u32 = 1 << 1;

// KVM ioctl numbers for Linux x86_64.
pub const KVM_GET_API_VERSION: u64 = 0xAE00;
pub const KVM_CREATE_VM: u64 = 0xAE01;
pub const KVM_CHECK_EXTENSION: u64 = 0xAE03;
pub const KVM_GET_VCPU_MMAP_SIZE: u64 = 0xAE04;
pub const KVM_GET_SUPPORTED_CPUID: u64 = 0xC008_AE05;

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
pub const KVM_SET_CPUID2: u64 = 0x4008_AE90;
pub const KVM_GET_TSC_KHZ: u64 = 0xAEA3;
pub const KVM_GET_XCRS: u64 = 0x8188_AEA6;
pub const KVM_SET_XCRS: u64 = 0x4188_AEA7;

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

const _: () = {
    assert!(std::mem::size_of::<KvmUserspaceMemoryRegion>() == 32);
    assert!(std::mem::size_of::<KvmRegs>() == 144);
    assert!(std::mem::size_of::<KvmSregs>() == 312);
    assert!(std::mem::size_of::<KvmXcrs>() == 392);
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
