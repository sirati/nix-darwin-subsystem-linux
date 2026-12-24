#![deny(unsafe_op_in_unsafe_fn)]

//! Pure-Rust `/dev/kvm` VMM for HyperCage on Linux x86_64.
//!
//! Runs unmodified Linux user-space ELFs natively in hardware Ring 3 with ZERO
//! guest kernel code, 4-level W^X page tables, optional `KVM_MEM_READONLY`
//! shared mappings, and a ~40-byte `global_asm!` Ring-0 `SYSCALL`/`SYSRETQ`
//! trap stub.

pub mod kvm_sys;
pub mod page_tables;
pub mod process;
pub mod trampoline;

use std::collections::BTreeSet;
use std::ffi::CString;
use std::fmt;
use std::sync::atomic::{AtomicU32, AtomicU8, Ordering};
use std::sync::{Arc, OnceLock};

use hypercage_abi::memory::{GuestMemory, MemoryError, PagePerms, SharedGuestMemory};
use hypercage_abi::structs::GuestRegs;
use hypercage_abi::vdso::{VvarData, VVAR_FLAG_TSC_VALID};

use crate::kvm_sys::{
    close, ioctl, last_errno, mmap, munmap, open, KvmCpuid2Fixed, KvmDtable, KvmMsrEntry,
    KvmMsrsFixed, KvmRegs, KvmRun, KvmSegment, KvmSregs, KvmUserspaceMemoryRegion,
    KVM_API_VERSION, KVM_CAP_SYNC_REGS, KVM_CHECK_EXTENSION, KVM_CREATE_VCPU, KVM_CREATE_VM,
    KVM_EXIT_FAIL_ENTRY, KVM_EXIT_HLT, KVM_EXIT_INTERNAL_ERROR, KVM_EXIT_INTR, KVM_EXIT_IO,
    KVM_EXIT_IO_OUT, KVM_EXIT_MMIO, KVM_EXIT_SHUTDOWN, KVM_GET_API_VERSION, KVM_GET_MSRS,
    KVM_GET_REGS, KVM_GET_SREGS, KVM_GET_SUPPORTED_CPUID, KVM_GET_TSC_KHZ, KVM_GET_VCPU_MMAP_SIZE,
    KVM_MEM_READONLY, KVM_RUN, KVM_SET_CPUID2, KVM_SET_MSRS, KVM_SET_REGS, KVM_SET_SREGS,
    KVM_SET_USER_MEMORY_REGION, KVM_SYNC_X86_REGS, MAP_ANONYMOUS, MAP_FAILED, MAP_PRIVATE,
    MAP_SHARED, MSR_CSTAR, MSR_EFER, MSR_FMASK, MSR_IA32_TSC, MSR_LSTAR, MSR_STAR, O_CLOEXEC,
    O_RDWR, PROT_READ, PROT_WRITE,
};
use crate::page_tables::{
    write_descriptor_tables, PageTableManager, GDT_GPA, IDT_GPA, PAGE_SIZE, RO_SHARED_GPA,
    TRAMPOLINE_GPA, TSS_GPA, USER_MIN_ADDR,
};
use crate::trampoline::{
    trampoline_image, PORT_FAULT_DE, PORT_FAULT_DF, PORT_FAULT_GP, PORT_FAULT_OTHER, PORT_FAULT_PF,
    PORT_FAULT_UD, PORT_SYSCALL,
};

/// Configuration for a HyperCage KVM micro-VM.
#[derive(Debug, Clone)]
pub struct KvmConfig {
    /// Writable guest RAM size in bytes (must be a multiple of 4096 and >= 8 MiB).
    pub ram_size: u64,
    /// Optional immutable read-only bytes mapped into slot 1 with `KVM_MEM_READONLY`
    /// at `RO_SHARED_GPA` (`0x1000_0000`).
    pub ro_shared_region: Option<Vec<u8>>,
}

impl Default for KvmConfig {
    fn default() -> Self {
        Self {
            ram_size: 64 * 1024 * 1024,
            ro_shared_region: None,
        }
    }
}

/// Errors returned by `/dev/kvm` setup or execution.
#[derive(Debug)]
pub enum KvmError {
    OpenKvmFailed(i32),
    UnsupportedApiVersion(i32),
    IoctlFailed { op: &'static str, errno: i32 },
    MmapFailed(i32),
    InvalidConfig(&'static str),
    Memory(MemoryError),
    NonCanonicalReturnRip(u64),
    UnexpectedExit { reason: u32, detail: u64 },
}

impl fmt::Display for KvmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OpenKvmFailed(e) => write!(f, "failed to open /dev/kvm (errno {e})"),
            Self::UnsupportedApiVersion(v) => {
                write!(f, "unsupported KVM API version {v} (expected 12)")
            }
            Self::IoctlFailed { op, errno } => write!(f, "KVM ioctl {op} failed (errno {errno})"),
            Self::MmapFailed(e) => write!(f, "mmap failed (errno {e})"),
            Self::InvalidConfig(msg) => write!(f, "invalid KVM configuration: {msg}"),
            Self::Memory(e) => write!(f, "guest memory error: {e}"),
            Self::NonCanonicalReturnRip(rip) => {
                write!(f, "non-canonical user return RIP {rip:#x} rejected")
            }
            Self::UnexpectedExit { reason, detail } => {
                write!(f, "unexpected KVM exit reason={reason} detail={detail:#x}")
            }
        }
    }
}

impl std::error::Error for KvmError {}

impl From<MemoryError> for KvmError {
    fn from(e: MemoryError) -> Self {
        Self::Memory(e)
    }
}

/// Reason the vCPU paused and returned control to the host Rust VMM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmExit {
    /// Guest executed `syscall` in Ring 3.
    Syscall(GuestRegs),
    /// Guest triggered a hardware CPU fault (caught cleanly by the Ring-0 IDT stub).
    GuestFault {
        vector: u8,
        name: &'static str,
        rip: u64,
        cr2: u64,
        error_code: u64,
    },
    /// Guest halted or shut down.
    Halted,
}

struct MmapRegion {
    ptr: *mut u8,
    len: usize,
}

impl MmapRegion {
    fn alloc_anon(len: usize) -> Result<Self, KvmError> {
        // SAFETY: `mmap` with `MAP_PRIVATE | MAP_ANONYMOUS` and `fd = -1` allocates
        // fresh zero-initialized host virtual memory.
        let ptr = unsafe {
            mmap(
                std::ptr::null_mut(),
                len,
                PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if ptr == MAP_FAILED {
            return Err(KvmError::MmapFailed(last_errno()));
        }
        Ok(Self { ptr, len })
    }

    fn alloc_readonly_copy(data: &[u8]) -> Result<Self, KvmError> {
        let len = (data.len().max(1) + (PAGE_SIZE as usize - 1)) & !(PAGE_SIZE as usize - 1);
        let region = Self::alloc_anon(len)?;
        // SAFETY: `region.ptr` is valid for `region.len >= data.len()` bytes and exclusively owned.
        unsafe {
            std::ptr::copy_nonoverlapping(data.as_ptr(), region.ptr, data.len());
        }
        Ok(region)
    }

    fn map_vcpu_run(vcpu_fd: i32, len: usize) -> Result<Self, KvmError> {
        // SAFETY: `vcpu_fd` is a valid KVM vCPU fd and `len` was returned by `KVM_GET_VCPU_MMAP_SIZE`.
        let ptr = unsafe {
            mmap(
                std::ptr::null_mut(),
                len,
                PROT_READ | PROT_WRITE,
                MAP_SHARED,
                vcpu_fd,
                0,
            )
        };
        if ptr == MAP_FAILED {
            return Err(KvmError::MmapFailed(last_errno()));
        }
        Ok(Self { ptr, len })
    }

    fn as_slice(&self) -> &[u8] {
        // SAFETY: `self.ptr` points to a valid live mapping of `self.len` bytes.
        unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
    }

    fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: `self.ptr` points to a valid live writable mapping of `self.len` bytes
        // exclusively owned by `&mut self`.
        unsafe { std::slice::from_raw_parts_mut(self.ptr, self.len) }
    }
}

impl Drop for MmapRegion {
    fn drop(&mut self) {
        if !self.ptr.is_null() && self.ptr != MAP_FAILED {
            // SAFETY: `self.ptr` and `self.len` came from a successful `mmap` call.
            unsafe {
                munmap(self.ptr, self.len);
            }
        }
    }
}

struct OwnedFd(i32);

impl Drop for OwnedFd {
    fn drop(&mut self) {
        if self.0 >= 0 {
            // SAFETY: `self.0` is an exclusively owned OS file descriptor.
            unsafe {
                close(self.0);
            }
        }
    }
}

/// Thread-safe handle to KVM guest physical RAM (`slot 0`), enabling zero-VM-exit
/// concurrent `io_uring` `SQPOLL` polling and async worker completion over `[USER_MIN_ADDR, len)`
/// while keeping supervisor memory `[0, USER_MIN_ADDR)` strictly disjoint.
struct SharedKvmRam {
    region: MmapRegion,
}

// SAFETY: `SharedKvmRam` owns an anonymous `MAP_PRIVATE` mmap region kept alive by `Arc`.
// Concurrent cross-thread accesses are strictly restricted to `[USER_MIN_ADDR, region.len)`
// through atomic operations (`AtomicU8` / `AtomicU32`), while `[0, USER_MIN_ADDR)` is only
// accessed exclusively by `&mut KvmVm`.
unsafe impl Send for SharedKvmRam {}
// SAFETY: See `Send` invariant above; all shared accesses to `[USER_MIN_ADDR, len)` use atomics.
unsafe impl Sync for SharedKvmRam {}

impl SharedKvmRam {
    fn len(&self) -> usize {
        self.region.len
    }

    /// Run `f` with an exclusive mutable slice of supervisor-only memory `[0, USER_MIN_ADDR)`.
    ///
    /// # Safety
    /// Caller must hold `&mut KvmVm` so no other thread concurrently accesses `[0, USER_MIN_ADDR)`.
    unsafe fn with_supervisor_mut<R>(&self, f: impl FnOnce(&mut [u8]) -> R) -> R {
        let n = (USER_MIN_ADDR as usize).min(self.region.len);
        // SAFETY: `region.ptr` is valid for `region.len >= n` bytes, and `[0, USER_MIN_ADDR)`
        // is never accessed through `SharedGuestMemory` (which rejects `addr < USER_MIN_ADDR`).
        let sup = unsafe { std::slice::from_raw_parts_mut(self.region.ptr, n) };
        f(sup)
    }

    /// Shared read-only view of supervisor-only memory `[0, USER_MIN_ADDR)`.
    fn supervisor_slice(&self) -> &[u8] {
        let n = (USER_MIN_ADDR as usize).min(self.region.len);
        // SAFETY: `region.ptr` is valid for `region.len >= n` bytes and `[0, USER_MIN_ADDR)` is
        // only mutated via `&mut KvmVm`.
        unsafe { std::slice::from_raw_parts(self.region.ptr, n) }
    }

    fn user_atomic_bytes(&self, addr: u64, len: usize) -> Result<&[AtomicU8], MemoryError> {
        if addr < USER_MIN_ADDR {
            return Err(MemoryError::OutOfBounds { addr, len });
        }
        let start = addr as usize;
        let end = start
            .checked_add(len)
            .ok_or(MemoryError::OutOfBounds { addr, len })?;
        if end > self.region.len {
            return Err(MemoryError::OutOfBounds { addr, len });
        }
        // SAFETY: `AtomicU8` has alignment 1 and identical layout to `u8`; `start..end` is
        // strictly within `[USER_MIN_ADDR, region.len)` inside the live `Arc`-owned mapping.
        Ok(unsafe {
            std::slice::from_raw_parts(self.region.ptr.add(start) as *const AtomicU8, len)
        })
    }

    fn user_atomic_u32(&self, addr: u64) -> Result<&AtomicU32, MemoryError> {
        if (addr & 3) != 0 {
            return Err(MemoryError::Unaligned { addr });
        }
        if addr < USER_MIN_ADDR {
            return Err(MemoryError::OutOfBounds { addr, len: 4 });
        }
        let start = addr as usize;
        let end = start
            .checked_add(4)
            .ok_or(MemoryError::OutOfBounds { addr, len: 4 })?;
        if end > self.region.len {
            return Err(MemoryError::OutOfBounds { addr, len: 4 });
        }
        // SAFETY: `addr` is 4-byte aligned, `region.ptr` is page-aligned (4096), and
        // `start..end` lies strictly within `[USER_MIN_ADDR, region.len)`.
        Ok(unsafe { &*(self.region.ptr.add(start) as *const AtomicU32) })
    }

    fn zero_user_range(&self, start: u64, end: u64) {
        let clamped_start = start.max(USER_MIN_ADDR);
        let clamped_end = end.min(self.region.len as u64);
        if clamped_start >= clamped_end {
            return;
        }
        if let Ok(slice) = self.user_atomic_bytes(clamped_start, (clamped_end - clamped_start) as usize) {
            for b in slice {
                b.store(0, Ordering::Relaxed);
            }
        }
    }
}

impl SharedGuestMemory for SharedKvmRam {
    fn ram_size(&self) -> u64 {
        self.region.len as u64
    }

    fn read_bytes(&self, addr: u64, buf: &mut [u8]) -> Result<(), MemoryError> {
        if buf.is_empty() {
            return Ok(());
        }
        let src = self.user_atomic_bytes(addr, buf.len())?;
        for (dst, s) in buf.iter_mut().zip(src.iter()) {
            *dst = s.load(Ordering::Relaxed);
        }
        Ok(())
    }

    fn write_bytes(&self, addr: u64, data: &[u8]) -> Result<(), MemoryError> {
        if data.is_empty() {
            return Ok(());
        }
        let dst = self.user_atomic_bytes(addr, data.len())?;
        for (d, &src) in dst.iter().zip(data.iter()) {
            d.store(src, Ordering::Relaxed);
        }
        Ok(())
    }

    fn atomic_load_u32(&self, addr: u64, order: Ordering) -> Result<u32, MemoryError> {
        Ok(self.user_atomic_u32(addr)?.load(order))
    }

    fn atomic_store_u32(&self, addr: u64, val: u32, order: Ordering) -> Result<(), MemoryError> {
        self.user_atomic_u32(addr)?.store(val, order);
        Ok(())
    }

    fn atomic_fetch_or_u32(
        &self,
        addr: u64,
        val: u32,
        order: Ordering,
    ) -> Result<u32, MemoryError> {
        Ok(self.user_atomic_u32(addr)?.fetch_or(val, order))
    }

    fn atomic_fetch_and_u32(
        &self,
        addr: u64,
        val: u32,
        order: Ordering,
    ) -> Result<u32, MemoryError> {
        Ok(self.user_atomic_u32(addr)?.fetch_and(val, order))
    }
}

/// Live x86_64 `/dev/kvm` micro-VM running Ring-3 user code with zero guest kernel.
///
/// Field declaration order guarantees safe teardown:
/// `vcpu_run` unmaps before `vcpu_fd` closes, `vcpu_fd` closes before `_vm_fd`,
/// `_vm_fd` closes before guest `ram`/`ro_shared` unmap, and `_kvm_fd` closes last.
pub struct KvmVm {
    vcpu_run: MmapRegion,
    vcpu_fd: OwnedFd,
    _vm_fd: OwnedFd,
    ram: Arc<SharedKvmRam>,
    ro_shared: Option<MmapRegion>,
    _kvm_fd: OwnedFd,
    pt: PageTableManager,
    sregs: KvmSregs,
    last_regs: KvmRegs,
    sregs_dirty: bool,
    sync_regs_enabled: bool,
    mapped_user_ranges: Vec<(u64, u64)>,
    entry_trampoline_gpa: u64,
}

impl KvmVm {
    /// Open `/dev/kvm`, create a 1-vCPU VM, build supervisor/user 4-level page tables,
    /// install the Ring-0 `SYSCALL`/`SYSRETQ` trampoline, and configure long mode.
    pub fn new(config: KvmConfig) -> Result<Self, KvmError> {
        if config.ram_size < 8 * 1024 * 1024 || (config.ram_size & 0xFFF) != 0 {
            return Err(KvmError::InvalidConfig(
                "ram_size must be page-aligned and >= 8 MiB",
            ));
        }
        if config.ram_size > RO_SHARED_GPA {
            return Err(KvmError::InvalidConfig(
                "ram_size must be <= 256 MiB (below RO_SHARED_GPA)",
            ));
        }

        let dev_kvm = CString::new("/dev/kvm").unwrap();
        // SAFETY: `dev_kvm` is a NUL-terminated path literal.
        let kvm_raw = unsafe { open(dev_kvm.as_ptr(), O_RDWR | O_CLOEXEC) };
        if kvm_raw < 0 {
            return Err(KvmError::OpenKvmFailed(last_errno()));
        }
        let kvm_fd = OwnedFd(kvm_raw);

        // SAFETY: `KVM_GET_API_VERSION` takes no pointer arguments.
        let api = unsafe { ioctl(kvm_fd.0, KVM_GET_API_VERSION, 0u64) };
        if api != KVM_API_VERSION {
            return Err(KvmError::UnsupportedApiVersion(api));
        }

        // Check if host KVM supports KVM_SYNC_X86_REGS so hot syscalls avoid
        // KVM_GET_REGS + KVM_SET_REGS ioctls (1 ioctl per syscall instead of 3).
        // SAFETY: `KVM_CHECK_EXTENSION` takes only a scalar capability ID.
        let sync_caps = unsafe { ioctl(kvm_fd.0, KVM_CHECK_EXTENSION, KVM_CAP_SYNC_REGS) };
        let sync_regs_enabled = sync_caps > 0 && ((sync_caps as u64) & KVM_SYNC_X86_REGS) != 0;

        // SAFETY: `KVM_CREATE_VM` creates a new VM fd from a valid `/dev/kvm` fd.
        let vm_raw = unsafe { ioctl(kvm_fd.0, KVM_CREATE_VM, 0u64) };
        if vm_raw < 0 {
            return Err(KvmError::IoctlFailed {
                op: "KVM_CREATE_VM",
                errno: last_errno(),
            });
        }
        let vm_fd = OwnedFd(vm_raw);

        let mut ram = MmapRegion::alloc_anon(config.ram_size as usize)?;
        let mem_slot0 = KvmUserspaceMemoryRegion {
            slot: 0,
            flags: 0,
            guest_phys_addr: 0,
            memory_size: config.ram_size,
            userspace_addr: ram.ptr as u64,
        };
        // SAFETY: `KvmVm` field drop order closes `_vm_fd` before unmapping `ram`,
        // so the registered userspace memory region stays valid for the VM's entire lifetime.
        let rc = unsafe {
            ioctl(
                vm_fd.0,
                KVM_SET_USER_MEMORY_REGION,
                &mem_slot0 as *const KvmUserspaceMemoryRegion,
            )
        };
        if rc < 0 {
            return Err(KvmError::IoctlFailed {
                op: "KVM_SET_USER_MEMORY_REGION(slot0)",
                errno: last_errno(),
            });
        }

        // Optional Slot 1: `KVM_MEM_READONLY` shared read-only region at 0x1000_0000.
        let ro_shared = if let Some(ref data) = config.ro_shared_region {
            let region = MmapRegion::alloc_readonly_copy(data)?;
            let mem_slot1 = KvmUserspaceMemoryRegion {
                slot: 1,
                flags: KVM_MEM_READONLY,
                guest_phys_addr: RO_SHARED_GPA,
                memory_size: region.len as u64,
                userspace_addr: region.ptr as u64,
            };
            // SAFETY: `region` is registered as `KVM_MEM_READONLY` and dropped after `_vm_fd`.
            let rc = unsafe {
                ioctl(
                    vm_fd.0,
                    KVM_SET_USER_MEMORY_REGION,
                    &mem_slot1 as *const KvmUserspaceMemoryRegion,
                )
            };
            if rc < 0 {
                return Err(KvmError::IoctlFailed {
                    op: "KVM_SET_USER_MEMORY_REGION(slot1_ro)",
                    errno: last_errno(),
                });
            }
            Some(region)
        } else {
            None
        };

        // Create vCPU 0 and map its `kvm_run` shared page.
        // SAFETY: `KVM_CREATE_VCPU` creates vCPU 0 on a valid VM fd.
        let vcpu_raw = unsafe { ioctl(vm_fd.0, KVM_CREATE_VCPU, 0u64) };
        if vcpu_raw < 0 {
            return Err(KvmError::IoctlFailed {
                op: "KVM_CREATE_VCPU",
                errno: last_errno(),
            });
        }
        let vcpu_fd = OwnedFd(vcpu_raw);

        // SAFETY: `KVM_GET_VCPU_MMAP_SIZE` takes no pointer arguments.
        let mmap_size = unsafe { ioctl(kvm_fd.0, KVM_GET_VCPU_MMAP_SIZE, 0u64) };
        if mmap_size <= 0 {
            return Err(KvmError::IoctlFailed {
                op: "KVM_GET_VCPU_MMAP_SIZE",
                errno: last_errno(),
            });
        }
        let vcpu_run = MmapRegion::map_vcpu_run(vcpu_fd.0, mmap_size as usize)?;

        // Configure host-supported CPUID so SYSCALL/SYSRET, NX, LM, and SSE work cleanly.
        let mut cpuid = KvmCpuid2Fixed::<128> {
            nent: 128,
            padding: 0,
            entries: [kvm_sys::KvmCpuidEntry2::default(); 128],
        };
        // SAFETY: `cpuid` has space for 128 entries matching `cpuid.nent`.
        let rc = unsafe {
            ioctl(
                kvm_fd.0,
                KVM_GET_SUPPORTED_CPUID,
                &mut cpuid as *mut KvmCpuid2Fixed<128>,
            )
        };
        if rc == 0 {
            sanitize_cpuid(&mut cpuid);
            // SAFETY: `cpuid.nent` was populated by `KVM_GET_SUPPORTED_CPUID` (<= 128).
            let rc2 = unsafe {
                ioctl(
                    vcpu_fd.0,
                    KVM_SET_CPUID2,
                    &cpuid as *const KvmCpuid2Fixed<128>,
                )
            };
            if rc2 < 0 {
                return Err(KvmError::IoctlFailed {
                    op: "KVM_SET_CPUID2",
                    errno: last_errno(),
                });
            }
        }

        // Write Ring-0 trampoline, GDT, TSS64, IDT, and supervisor page tables.
        let (tramp_bytes, tramp_layout) = trampoline_image();
        assert!(tramp_bytes.len() <= PAGE_SIZE as usize);
        let tramp_off = TRAMPOLINE_GPA as usize;
        ram.as_mut_slice()[tramp_off..tramp_off + tramp_bytes.len()].copy_from_slice(tramp_bytes);
        write_descriptor_tables(ram.as_mut_slice(), &tramp_layout)?;
        let mut pt = PageTableManager::init(ram.as_mut_slice())?;

        // If a `KVM_MEM_READONLY` shared region is present, map it user-readable RO+NX.
        if let Some(ref ro) = ro_shared {
            let mut off = 0u64;
            while off < ro.len as u64 {
                pt.map_page(
                    ram.as_mut_slice(),
                    RO_SHARED_GPA + off,
                    RO_SHARED_GPA + off,
                    PagePerms::USER_RO,
                )?;
                off += PAGE_SIZE;
            }
        }

        // Configure 64-bit long mode `sregs`.
        let mut sregs = KvmSregs::default();
        // SAFETY: `KVM_GET_SREGS` populates `sregs` from a valid vCPU fd.
        let rc = unsafe { ioctl(vcpu_fd.0, KVM_GET_SREGS, &mut sregs as *mut KvmSregs) };
        if rc < 0 {
            return Err(KvmError::IoctlFailed {
                op: "KVM_GET_SREGS",
                errno: last_errno(),
            });
        }

        sregs.cs = KvmSegment {
            base: 0,
            limit: 0xFFFF_FFFF,
            selector: 0x08,
            type_: 0xB, // Execute/Read, Accessed
            present: 1,
            dpl: 0,
            db: 0,
            s: 1,
            l: 1, // 64-bit mode
            g: 1,
            avl: 0,
            unusable: 0,
            padding: 0,
        };
        let data_seg = KvmSegment {
            base: 0,
            limit: 0xFFFF_FFFF,
            selector: 0x10,
            type_: 0x3, // Read/Write, Accessed
            present: 1,
            dpl: 0,
            db: 1,
            s: 1,
            l: 0,
            g: 1,
            avl: 0,
            unusable: 0,
            padding: 0,
        };
        sregs.ds = data_seg;
        sregs.es = data_seg;
        sregs.fs = data_seg;
        sregs.gs = data_seg;
        sregs.ss = data_seg;
        sregs.tr = KvmSegment {
            base: TSS_GPA,
            limit: 103,
            selector: 0x30,
            type_: 0xB, // Busy 64-bit TSS
            present: 1,
            dpl: 0,
            db: 0,
            s: 0,
            l: 0,
            g: 0,
            avl: 0,
            unusable: 0,
            padding: 0,
        };
        sregs.ldt = KvmSegment {
            unusable: 1,
            ..Default::default()
        };
        sregs.gdt = KvmDtable {
            base: GDT_GPA,
            limit: 63,
            padding: [0; 3],
        };
        sregs.idt = KvmDtable {
            base: IDT_GPA,
            limit: 4095,
            padding: [0; 3],
        };
        sregs.cr3 = pt.pml4_gpa;
        // CR0: PE | MP | ET | NE | WP | PG
        sregs.cr0 = 0x8001_0033;
        // CR4: PAE | OSFXSR | OSXMMEXCPT (enables SSE/XMM instructions in Ring 3)
        sregs.cr4 = 0x0620;
        // EFER: SCE | LME | LMA | NXE
        sregs.efer = 0x0D01;

        // SAFETY: `sregs` is a valid long-mode x86_64 configuration.
        let rc = unsafe { ioctl(vcpu_fd.0, KVM_SET_SREGS, &sregs as *const KvmSregs) };
        if rc < 0 {
            return Err(KvmError::IoctlFailed {
                op: "KVM_SET_SREGS",
                errno: last_errno(),
            });
        }

        // Program SYSCALL/SYSRET MSRs:
        // STAR[47:32] = 0x0008 -> SYSCALL CS=0x08, SS=0x10
        // STAR[63:48] = 0x001B -> SYSRETQ SS=0x23, CS=0x2B (Ring 3)
        let star: u64 = (0x001Bu64 << 48) | (0x0008u64 << 32);
        let lstar: u64 = TRAMPOLINE_GPA + tramp_layout.syscall_handler_off;
        let fmask: u64 = 0x0000_0000_0000_0700; // Clear TF, IF, DF on syscall entry
        let msrs = KvmMsrsFixed {
            nmsrs: 5,
            pad: 0,
            entries: [
                KvmMsrEntry {
                    index: MSR_EFER,
                    reserved: 0,
                    data: 0x0D01,
                },
                KvmMsrEntry {
                    index: MSR_STAR,
                    reserved: 0,
                    data: star,
                },
                KvmMsrEntry {
                    index: MSR_LSTAR,
                    reserved: 0,
                    data: lstar,
                },
                KvmMsrEntry {
                    index: MSR_CSTAR,
                    reserved: 0,
                    data: lstar,
                },
                KvmMsrEntry {
                    index: MSR_FMASK,
                    reserved: 0,
                    data: fmask,
                },
            ],
        };
        // SAFETY: `msrs` contains 5 valid architectural MSR entries matching `nmsrs = 5`.
        let rc = unsafe { ioctl(vcpu_fd.0, KVM_SET_MSRS, &msrs as *const KvmMsrsFixed<5>) };
        if rc < 0 {
            return Err(KvmError::IoctlFailed {
                op: "KVM_SET_MSRS",
                errno: last_errno(),
            });
        }

        Ok(Self {
            vcpu_run,
            vcpu_fd,
            _vm_fd: vm_fd,
            ram: Arc::new(SharedKvmRam { region: ram }),
            ro_shared,
            _kvm_fd: kvm_fd,
            pt,
            sregs,
            last_regs: KvmRegs::default(),
            sregs_dirty: false,
            sync_regs_enabled,
            mapped_user_ranges: Vec::new(),
            entry_trampoline_gpa: TRAMPOLINE_GPA + tramp_layout.entry_to_ring3_off,
        })
    }

    /// Returns true if `KVM_SYNC_X86_REGS` fast-path is active (1 ioctl per syscall).
    pub fn sync_regs_enabled(&self) -> bool {
        self.sync_regs_enabled
    }

    /// Reset user virtual memory and vCPU execution state in place for warm VM reuse
    /// without destroying or recreating the KVM VM/vCPU or re-faulting host EPT pages.
    pub fn reset(&mut self) -> Result<(), KvmError> {
        let ranges = std::mem::take(&mut self.mapped_user_ranges);
        let ram_len = self.ram.len() as u64;
        // SAFETY: `&mut self` grants exclusive access to supervisor page-table RAM `[0, USER_MIN_ADDR)`.
        unsafe {
            self.ram.with_supervisor_mut(|sup| -> Result<(), KvmError> {
                for (start, len) in ranges {
                    let end = start.saturating_add(len).min(ram_len);
                    let mut cur = start;
                    while cur < end {
                        self.pt.unmap_page(sup, cur)?;
                        cur += PAGE_SIZE;
                    }
                    self.ram.zero_user_range(start, end);
                }
                Ok(())
            })?;
        }
        self.sregs.fs.base = 0;
        self.sregs.cr2 = 0;
        self.sregs_dirty = true;
        self.last_regs = KvmRegs::default();
        // SAFETY: `self.vcpu_run.ptr` points to the exclusively owned `KvmRun` mapping.
        unsafe {
            let run = &mut *(self.vcpu_run.ptr as *mut KvmRun);
            run.kvm_dirty_regs = 0;
            run.kvm_valid_regs = if self.sync_regs_enabled {
                KVM_SYNC_X86_REGS
            } else {
                0
            };
        }
        Ok(())
    }

    /// Return the base guest virtual address of the optional `KVM_MEM_READONLY` region.
    pub fn ro_shared_addr(&self) -> Option<(u64, u64)> {
        self.ro_shared
            .as_ref()
            .map(|r| (RO_SHARED_GPA, r.len as u64))
    }

    /// Return a copy of the optional `KVM_MEM_READONLY` region bytes (for `fork()` child setup).
    pub fn ro_shared_copy(&self) -> Option<Vec<u8>> {
        self.ro_shared.as_ref().map(|r| r.as_slice().to_vec())
    }

    /// Query the vCPU's TSC frequency in kHz via `KVM_GET_TSC_KHZ`, falling back to
    /// host `clock_gettime(CLOCK_MONOTONIC)` + `rdtsc` calibration if unavailable.
    pub fn tsc_khz(&self) -> u64 {
        // SAFETY: `KVM_GET_TSC_KHZ` takes no pointer arguments and returns kHz (>0) on success.
        let khz = unsafe { ioctl(self.vcpu_fd.0, KVM_GET_TSC_KHZ, 0u64) };
        if khz > 0 {
            return khz as u64;
        }
        calibrate_host_tsc_khz()
    }

    /// Read the guest vCPU's current `MSR_IA32_TSC` value via `KVM_GET_MSRS`.
    pub fn read_guest_tsc(&self) -> Option<u64> {
        let mut msrs = KvmMsrsFixed {
            nmsrs: 1,
            pad: 0,
            entries: [KvmMsrEntry {
                index: MSR_IA32_TSC,
                reserved: 0,
                data: 0,
            }],
        };
        // SAFETY: `msrs` holds 1 valid MSR entry matching `nmsrs = 1`.
        let rc = unsafe { ioctl(self.vcpu_fd.0, KVM_GET_MSRS, &mut msrs as *mut KvmMsrsFixed<1>) };
        if rc == 1 {
            Some(msrs.entries[0].data)
        } else {
            None
        }
    }

    /// Populate the Ring-3 read-only `vvar` page at `vvar_addr` with calibrated
    /// monotonic/realtime bases, initial guest `rdtsc`, `tsc_mult`/`tsc_shift`, `pid`, and `tid`.
    pub fn populate_vvar(
        &mut self,
        vvar_addr: u64,
        pid: u32,
        tid: u32,
    ) -> Result<VvarData, KvmError> {
        let tsc_khz = self.tsc_khz();
        let (tsc_mult, tsc_shift) = VvarData::mult_shift_from_khz(tsc_khz);
        let (mono_sec, mono_nsec) = process::host_clock_monotonic();
        let (real_sec, real_nsec) = process::host_clock_realtime();
        let (flags, base_tsc) = match self.read_guest_tsc() {
            Some(tsc) if tsc_mult > 0 => (VVAR_FLAG_TSC_VALID, tsc),
            _ => (0, 0),
        };
        let vvar = VvarData {
            seq: 0,
            pid,
            tid,
            cpu_id: 0,
            node_id: 0,
            tsc_shift,
            tsc_mult,
            flags,
            base_tsc,
            mono_sec,
            mono_nsec,
            real_sec,
            real_nsec,
        };
        let page = vvar.to_page();
        self.write_bytes(vvar_addr, &page)?;
        Ok(vvar)
    }

    /// Snapshot all currently mapped user virtual pages, their live page-table permissions,
    /// and `FS.base` so a forked child host process can reconstruct an identical KVM VM.
    pub fn snapshot_user_memory(&self) -> VmMemorySnapshot {
        let sup = self.ram.supervisor_slice();
        let ram_len = self.ram.len() as u64;
        let mut unique_pages = BTreeSet::new();
        for &(start, len) in &self.mapped_user_ranges {
            let end = start.saturating_add(len).min(ram_len);
            let mut cur = start;
            while cur < end {
                unique_pages.insert(cur);
                cur += PAGE_SIZE;
            }
        }
        let mut pages = Vec::with_capacity(unique_pages.len());
        for va in unique_pages {
            if let Some(perms) = self.pt.lookup_page(sup, va) {
                let mut data = vec![0u8; PAGE_SIZE as usize];
                if self.ram.read_bytes(va, &mut data).is_ok() {
                    pages.push(SnapshotPage { va, perms, data });
                }
            }
        }
        VmMemorySnapshot {
            ram_size: ram_len,
            fs_base: self.sregs.fs.base,
            pages,
        }
    }

    /// Restore a `VmMemorySnapshot` into a freshly created `KvmVm`.
    pub fn restore_user_memory(&mut self, snap: &VmMemorySnapshot) -> Result<(), KvmError> {
        for page in &snap.pages {
            self.map_pages(page.va, PAGE_SIZE, page.perms)?;
            self.write_bytes(page.va, &page.data)?;
        }
        self.set_fs_base(snap.fs_base)?;
        Ok(())
    }

    /// Arm the vCPU to drop into Ring 3 with a full `GuestRegs` register state
    /// (used by `fork()` child resume: `rcx` = return RIP, `r11` = RFLAGS, `rax` = 0).
    pub fn enter_ring3_with_regs(&mut self, guest_regs: &GuestRegs) -> Result<(), KvmError> {
        if guest_regs.rcx >= 0x0000_8000_0000_0000 {
            return Err(KvmError::NonCanonicalReturnRip(guest_regs.rcx));
        }
        let regs = KvmRegs {
            rax: guest_regs.rax,
            rbx: guest_regs.rbx,
            rcx: guest_regs.rcx,
            rdx: guest_regs.rdx,
            rsi: guest_regs.rsi,
            rdi: guest_regs.rdi,
            rsp: guest_regs.rsp,
            rbp: guest_regs.rbp,
            r8: guest_regs.r8,
            r9: guest_regs.r9,
            r10: guest_regs.r10,
            r11: guest_regs.r11 | 0x202,
            r12: guest_regs.r12,
            r13: guest_regs.r13,
            r14: guest_regs.r14,
            r15: guest_regs.r15,
            rip: self.entry_trampoline_gpa,
            rflags: 0x0000_0000_0000_0002,
        };
        self.last_regs = regs;
        if self.sync_regs_enabled {
            // SAFETY: `self.vcpu_run.ptr` points to our exclusively owned `KvmRun` mapping.
            unsafe {
                let run = &mut *(self.vcpu_run.ptr as *mut KvmRun);
                run.s.regs.regs = regs;
                run.kvm_dirty_regs = KVM_SYNC_X86_REGS;
                run.kvm_valid_regs = KVM_SYNC_X86_REGS;
            }
        } else {
            // SAFETY: `regs` is a valid `kvm_regs` struct passed to `KVM_SET_REGS`.
            let rc = unsafe { ioctl(self.vcpu_fd.0, KVM_SET_REGS, &regs as *const KvmRegs) };
            if rc < 0 {
                return Err(KvmError::IoctlFailed {
                    op: "KVM_SET_REGS(enter_ring3_with_regs)",
                    errno: last_errno(),
                });
            }
        }
        self.flush_sregs_if_dirty()
    }

    /// Arm the vCPU to drop into Ring 3 at `(entry_rip, initial_rsp)` on the first `run()`.
    pub fn enter_ring3(&mut self, entry_rip: u64, initial_rsp: u64) -> Result<(), KvmError> {
        if entry_rip >= 0x0000_8000_0000_0000 {
            return Err(KvmError::NonCanonicalReturnRip(entry_rip));
        }
        let regs = KvmRegs {
            rip: self.entry_trampoline_gpa,
            rcx: entry_rip,
            r11: 0x0000_0000_0000_0202, // IF=1, IOPL=0, reserved bit 1=1
            rsp: initial_rsp,
            rflags: 0x0000_0000_0000_0002,
            ..Default::default()
        };
        self.last_regs = regs;
        if self.sync_regs_enabled {
            // SAFETY: `self.vcpu_run.ptr` points to our exclusively owned `KvmRun` mapping
            // (size >= size_of::<KvmRun>()), and `KVM_SYNC_X86_REGS` is supported.
            unsafe {
                let run = &mut *(self.vcpu_run.ptr as *mut KvmRun);
                run.s.regs.regs = regs;
                run.kvm_dirty_regs = KVM_SYNC_X86_REGS;
                run.kvm_valid_regs = KVM_SYNC_X86_REGS;
            }
        } else {
            // SAFETY: `regs` is a valid `kvm_regs` struct passed to `KVM_SET_REGS`.
            let rc = unsafe { ioctl(self.vcpu_fd.0, KVM_SET_REGS, &regs as *const KvmRegs) };
            if rc < 0 {
                return Err(KvmError::IoctlFailed {
                    op: "KVM_SET_REGS(enter_ring3)",
                    errno: last_errno(),
                });
            }
        }
        self.flush_sregs_if_dirty()
    }

    /// Resume Ring-3 execution after completing a syscall with return value `ret`.
    pub fn complete_syscall(&mut self, ret: i64) -> Result<(), KvmError> {
        self.last_regs.rax = ret as u64;
        if self.sync_regs_enabled {
            // Zero-ioctl register commit via `KVM_SYNC_X86_REGS`: KVM applies `s.regs.regs`
            // on the very next `KVM_RUN`!
            // SAFETY: `self.vcpu_run.ptr` points to our exclusively owned `KvmRun` mapping.
            unsafe {
                let run = &mut *(self.vcpu_run.ptr as *mut KvmRun);
                run.s.regs.regs.rax = ret as u64;
                run.kvm_dirty_regs |= KVM_SYNC_X86_REGS;
                run.kvm_valid_regs = KVM_SYNC_X86_REGS;
            }
        } else {
            // SAFETY: `self.last_regs` holds the guest GPR state updated with the syscall return value.
            let rc = unsafe {
                ioctl(
                    self.vcpu_fd.0,
                    KVM_SET_REGS,
                    &self.last_regs as *const KvmRegs,
                )
            };
            if rc < 0 {
                return Err(KvmError::IoctlFailed {
                    op: "KVM_SET_REGS(complete_syscall)",
                    errno: last_errno(),
                });
            }
        }
        self.flush_sregs_if_dirty()
    }

    fn flush_sregs_if_dirty(&mut self) -> Result<(), KvmError> {
        if !self.sregs_dirty {
            return Ok(());
        }
        // SAFETY: `self.sregs` is maintained valid and writing it back flushes KVM TLB + FS.base.
        let rc = unsafe { ioctl(self.vcpu_fd.0, KVM_SET_SREGS, &self.sregs as *const KvmSregs) };
        if rc < 0 {
            return Err(KvmError::IoctlFailed {
                op: "KVM_SET_SREGS(flush)",
                errno: last_errno(),
            });
        }
        self.sregs_dirty = false;
        Ok(())
    }

    /// Execute the vCPU natively until a Ring-3 `syscall`, CPU fault, or halt occurs.
    pub fn run_until_exit(&mut self) -> Result<VmExit, KvmError> {
        self.flush_sregs_if_dirty()?;
        loop {
            // SAFETY: `self.vcpu_fd` is a configured KVM vCPU with mapped `kvm_run` page.
            let rc = unsafe { ioctl(self.vcpu_fd.0, KVM_RUN, 0u64) };
            if rc < 0 {
                let err = last_errno();
                if err == hypercage_abi::errno::EINTR {
                    continue;
                }
                return Err(KvmError::IoctlFailed {
                    op: "KVM_RUN",
                    errno: err,
                });
            }

            // SAFETY: `self.vcpu_run.ptr` points to the kernel-mapped `struct kvm_run`
            // of at least `size_of::<KvmRun>()` bytes.
            let (exit_reason, io_port, io_dir, fail_reason, internal_sub) = unsafe {
                let run = &*(self.vcpu_run.ptr as *const KvmRun);
                (
                    run.exit_reason,
                    run.payload.io.port,
                    run.payload.io.direction,
                    run.payload.fail_entry.hardware_entry_failure_reason,
                    run.payload.internal.suberror,
                )
            };

            match exit_reason {
                KVM_EXIT_INTR => continue,
                KVM_EXIT_IO if io_dir == KVM_EXIT_IO_OUT && io_port == PORT_SYSCALL => {
                    let regs = if self.sync_regs_enabled {
                        // Fast path: KVM already synced GPRs into `kvm_run.s.regs.regs`!
                        // SAFETY: `KVM_SYNC_X86_REGS` was requested via `kvm_valid_regs`
                        // before `KVM_RUN` and KVM populated `s.regs.regs` before returning.
                        unsafe {
                            let run = &*(self.vcpu_run.ptr as *const KvmRun);
                            run.s.regs.regs
                        }
                    } else {
                        let mut regs = KvmRegs::default();
                        // SAFETY: `KVM_GET_REGS` fills `regs` from the paused vCPU.
                        let rc =
                            unsafe { ioctl(self.vcpu_fd.0, KVM_GET_REGS, &mut regs as *mut KvmRegs) };
                        if rc < 0 {
                            return Err(KvmError::IoctlFailed {
                                op: "KVM_GET_REGS",
                                errno: last_errno(),
                            });
                        }
                        regs
                    };
                    // Guard against non-canonical SYSRETQ RIP attacks.
                    if regs.rcx >= 0x0000_8000_0000_0000 {
                        return Err(KvmError::NonCanonicalReturnRip(regs.rcx));
                    }
                    self.last_regs = regs;
                    return Ok(VmExit::Syscall(to_guest_regs(&regs)));
                }
                KVM_EXIT_IO if io_dir == KVM_EXIT_IO_OUT => {
                    let (vector, name, has_err_code) = match io_port {
                        PORT_FAULT_DE => (0, "#DE Divide Error", false),
                        PORT_FAULT_UD => (6, "#UD Invalid Opcode", false),
                        PORT_FAULT_DF => (8, "#DF Double Fault", true),
                        PORT_FAULT_GP => (13, "#GP General Protection Fault", true),
                        PORT_FAULT_PF => (14, "#PF Page Fault", true),
                        PORT_FAULT_OTHER => (255, "Exception", false),
                        _ => {
                            return Err(KvmError::UnexpectedExit {
                                reason: exit_reason,
                                detail: u64::from(io_port),
                            });
                        }
                    };
                    let mut regs = KvmRegs::default();
                    let mut sregs = KvmSregs::default();
                    // SAFETY: `KVM_GET_REGS` and `KVM_GET_SREGS` inspect fault diagnostic state.
                    unsafe {
                        let _ = ioctl(self.vcpu_fd.0, KVM_GET_REGS, &mut regs as *mut KvmRegs);
                        let _ = ioctl(self.vcpu_fd.0, KVM_GET_SREGS, &mut sregs as *mut KvmSregs);
                    }
                    // Extract faulting RIP and optional error code pushed onto Ring-0 stack.
                    let (error_code, fault_rip) = if has_err_code {
                        let err = self.read_raw_u64(regs.rsp).unwrap_or(0);
                        let rip = self.read_raw_u64(regs.rsp.saturating_add(8)).unwrap_or(regs.rip);
                        (err, rip)
                    } else {
                        let rip = self.read_raw_u64(regs.rsp).unwrap_or(regs.rip);
                        (0, rip)
                    };
                    return Ok(VmExit::GuestFault {
                        vector,
                        name,
                        rip: fault_rip,
                        cr2: sregs.cr2,
                        error_code,
                    });
                }
                KVM_EXIT_HLT | KVM_EXIT_SHUTDOWN => return Ok(VmExit::Halted),
                KVM_EXIT_FAIL_ENTRY => {
                    return Err(KvmError::UnexpectedExit {
                        reason: exit_reason,
                        detail: fail_reason,
                    });
                }
                KVM_EXIT_INTERNAL_ERROR => {
                    return Err(KvmError::UnexpectedExit {
                        reason: exit_reason,
                        detail: u64::from(internal_sub),
                    });
                }
                KVM_EXIT_MMIO => {
                    return Err(KvmError::UnexpectedExit {
                        reason: exit_reason,
                        detail: 0,
                    });
                }
                other => {
                    return Err(KvmError::UnexpectedExit {
                        reason: other,
                        detail: 0,
                    });
                }
            }
        }
    }

    fn read_raw_u64(&self, addr: u64) -> Option<u64> {
        let off = addr as usize;
        if addr < USER_MIN_ADDR {
            let sup = self.ram.supervisor_slice();
            if off.checked_add(8)? <= sup.len() {
                return Some(u64::from_le_bytes(sup[off..off + 8].try_into().ok()?));
            }
            return None;
        }
        let mut buf = [0u8; 8];
        self.ram.read_bytes(addr, &mut buf).ok()?;
        Some(u64::from_le_bytes(buf))
    }
}

impl GuestMemory for KvmVm {
    fn ram_size(&self) -> u64 {
        self.ram.len() as u64
    }

    fn shared_memory(&self) -> Option<Arc<dyn SharedGuestMemory>> {
        Some(Arc::clone(&self.ram) as Arc<dyn SharedGuestMemory>)
    }

    fn read_bytes(&self, addr: u64, buf: &mut [u8]) -> Result<(), MemoryError> {
        if buf.is_empty() {
            return Ok(());
        }
        // Allow reads from the optional `KVM_MEM_READONLY` region.
        if let Some(ref ro) = self.ro_shared {
            if addr >= RO_SHARED_GPA {
                let rel = (addr - RO_SHARED_GPA) as usize;
                let end = rel
                    .checked_add(buf.len())
                    .ok_or(MemoryError::OutOfBounds { addr, len: buf.len() })?;
                if end <= ro.len {
                    buf.copy_from_slice(&ro.as_slice()[rel..end]);
                    return Ok(());
                }
            }
        }
        self.ram.read_bytes(addr, buf)
    }

    fn write_bytes(&mut self, addr: u64, data: &[u8]) -> Result<(), MemoryError> {
        if data.is_empty() {
            return Ok(());
        }
        if let Some(ref ro) = self.ro_shared {
            if addr >= RO_SHARED_GPA && addr < RO_SHARED_GPA + ro.len as u64 {
                return Err(MemoryError::ReadOnly { addr });
            }
        }
        self.ram.write_bytes(addr, data)
    }

    fn map_pages(&mut self, addr: u64, len: u64, perms: PagePerms) -> Result<(), MemoryError> {
        if (addr & 0xFFF) != 0 || (len & 0xFFF) != 0 {
            return Err(MemoryError::Unaligned { addr });
        }
        let end = addr.checked_add(len).ok_or(MemoryError::OutOfBounds {
            addr,
            len: len as usize,
        })?;
        if addr < USER_MIN_ADDR || end > self.ram.len() as u64 {
            return Err(MemoryError::OutOfBounds {
                addr,
                len: len as usize,
            });
        }
        // SAFETY: `&mut self` grants exclusive access to supervisor page-table RAM `[0, USER_MIN_ADDR)`.
        unsafe {
            self.ram.with_supervisor_mut(|sup| -> Result<(), MemoryError> {
                let mut cur = addr;
                while cur < end {
                    self.pt.map_page(sup, cur, cur, perms)?;
                    cur += PAGE_SIZE;
                }
                Ok(())
            })?;
        }
        self.mapped_user_ranges.push((addr, len));
        self.sregs_dirty = true;
        Ok(())
    }

    fn unmap_pages(&mut self, addr: u64, len: u64) -> Result<(), MemoryError> {
        if (addr & 0xFFF) != 0 || (len & 0xFFF) != 0 {
            return Err(MemoryError::Unaligned { addr });
        }
        let end = addr.checked_add(len).ok_or(MemoryError::OutOfBounds {
            addr,
            len: len as usize,
        })?;
        if addr < USER_MIN_ADDR || end > self.ram.len() as u64 {
            return Err(MemoryError::OutOfBounds {
                addr,
                len: len as usize,
            });
        }
        // SAFETY: `&mut self` grants exclusive access to supervisor page-table RAM `[0, USER_MIN_ADDR)`.
        unsafe {
            self.ram.with_supervisor_mut(|sup| -> Result<(), MemoryError> {
                let mut cur = addr;
                while cur < end {
                    self.pt.unmap_page(sup, cur)?;
                    cur += PAGE_SIZE;
                }
                Ok(())
            })?;
        }
        self.sregs_dirty = true;
        Ok(())
    }

    fn set_fs_base(&mut self, base: u64) -> Result<(), MemoryError> {
        self.sregs.fs.base = base;
        self.sregs_dirty = true;
        Ok(())
    }

    fn fs_base(&self) -> u64 {
        self.sregs.fs.base
    }
}

fn to_guest_regs(r: &KvmRegs) -> GuestRegs {
    GuestRegs {
        rax: r.rax,
        rbx: r.rbx,
        rcx: r.rcx,
        rdx: r.rdx,
        rsi: r.rsi,
        rdi: r.rdi,
        rsp: r.rsp,
        rbp: r.rbp,
        r8: r.r8,
        r9: r.r9,
        r10: r.r10,
        r11: r.r11,
        r12: r.r12,
        r13: r.r13,
        r14: r.r14,
        r15: r.r15,
        rip: r.rip,
        rflags: r.rflags,
    }
}

/// A single mapped 4 KiB user page captured during `fork()`.
#[derive(Debug, Clone)]
pub struct SnapshotPage {
    pub va: u64,
    pub perms: PagePerms,
    pub data: Vec<u8>,
}

/// Full Ring-3 user address-space snapshot used to reconstruct a forked child VM.
#[derive(Debug, Clone)]
pub struct VmMemorySnapshot {
    pub ram_size: u64,
    pub fs_base: u64,
    pub pages: Vec<SnapshotPage>,
}

/// Mask extended CPUID feature bits that require XCR0 / OSXSAVE / PKU / CET / FSGSBASE
/// configuration not enabled in our minimal CR4=PAE|OSFXSR|OSXMMEXCPT setup, so
/// glibc `ld-linux-x86-64.so.2` IFUNC selection stays on SSE/SSE2/SSE4.2 cleanly.
fn sanitize_cpuid<const N: usize>(cpuid: &mut KvmCpuid2Fixed<N>) {
    let n = (cpuid.nent as usize).min(N);
    for entry in &mut cpuid.entries[..n] {
        match entry.function {
            0x0000_0001 => {
                // Clear FMA (12), XSAVE (26), OSXSAVE (27), AVX (28), F16C (29).
                let clear_ecx = (1u32 << 12)
                    | (1u32 << 26)
                    | (1u32 << 27)
                    | (1u32 << 28)
                    | (1u32 << 29);
                entry.ecx &= !clear_ecx;
            }
            0x0000_0007 if entry.index == 0 => {
                // Clear FSGSBASE (0), AVX2 (5), MPX (14), AVX512* (16,17,21,26,27,28,30,31).
                let clear_ebx = (1u32 << 0)
                    | (1u32 << 5)
                    | (1u32 << 14)
                    | (1u32 << 16)
                    | (1u32 << 17)
                    | (1u32 << 21)
                    | (1u32 << 26)
                    | (1u32 << 27)
                    | (1u32 << 28)
                    | (1u32 << 30)
                    | (1u32 << 31);
                entry.ebx &= !clear_ebx;
                // Clear AVX512* (1,6,11,12,14), PKU (3), OSPKE (4), CET_SS (7),
                // VAES (9), VPCLMULQDQ (10).
                let clear_ecx = (1u32 << 1)
                    | (1u32 << 3)
                    | (1u32 << 4)
                    | (1u32 << 6)
                    | (1u32 << 7)
                    | (1u32 << 9)
                    | (1u32 << 10)
                    | (1u32 << 11)
                    | (1u32 << 12)
                    | (1u32 << 14);
                entry.ecx &= !clear_ecx;
                // Clear AVX512* (2,3,8,23), CET_IBT (20), AMX (22,24,25).
                let clear_edx = (1u32 << 2)
                    | (1u32 << 3)
                    | (1u32 << 8)
                    | (1u32 << 20)
                    | (1u32 << 22)
                    | (1u32 << 23)
                    | (1u32 << 24)
                    | (1u32 << 25);
                entry.edx &= !clear_edx;
            }
            0x0000_000D => {
                entry.eax = 0;
                entry.ebx = 0;
                entry.ecx = 0;
                entry.edx = 0;
            }
            _ => {}
        }
    }
}

/// Fallback host TSC frequency calibration via `clock_gettime(CLOCK_MONOTONIC)` + `rdtsc`.
fn calibrate_host_tsc_khz() -> u64 {
    static CACHED_KHZ: OnceLock<u64> = OnceLock::new();
    *CACHED_KHZ.get_or_init(|| {
        let t0 = process::host_clock_monotonic();
        let tsc0 = host_rdtsc();
        std::thread::sleep(std::time::Duration::from_millis(5));
        let t1 = process::host_clock_monotonic();
        let tsc1 = host_rdtsc();
        let dt_ns = (t1.0 - t0.0)
            .saturating_mul(1_000_000_000)
            .saturating_add(t1.1 - t0.1);
        let dt_tsc = tsc1.saturating_sub(tsc0);
        if dt_ns > 0 && dt_tsc > 0 {
            ((u128::from(dt_tsc) * 1_000_000u128) / (dt_ns as u128)) as u64
        } else {
            2_500_000 // Safe 2.5 GHz fallback
        }
    })
}

#[cfg(target_arch = "x86_64")]
fn host_rdtsc() -> u64 {
    // SAFETY: `rdtsc` is an unprivileged x86_64 instruction that reads the timestamp counter.
    unsafe { core::arch::x86_64::_rdtsc() }
}
