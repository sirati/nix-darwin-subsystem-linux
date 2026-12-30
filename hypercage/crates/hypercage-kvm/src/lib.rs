#![deny(unsafe_op_in_unsafe_fn)]
#![deny(clippy::undocumented_unsafe_blocks)]

//! Pure-Rust `/dev/kvm` VMM for HyperCage on Linux x86_64.
//!
//! Runs unmodified Linux user-space ELFs natively in hardware Ring 3 with ZERO
//! guest kernel code, 4-level W^X page tables, optional `KVM_MEM_READONLY`
//! shared mappings, multi-vCPU support (`KVM_CREATE_VCPU` per guest thread),
//! and a ~40-byte `global_asm!` Ring-0 `SYSCALL`/`SYSRETQ`/`IRETQ` trap stub.

pub mod kvm_sys;
pub mod page_tables;
pub mod process;
pub mod trampoline;

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::CString;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};

thread_local! {
    static CACHED_TID: Cell<i32> = const { Cell::new(0) };
}

use hypercage_abi::hypervisor::{Arch, HypervisorBackend, HypervisorExit, HypervisorVcpu, VcpuRegs};
use hypercage_abi::memory::{GuestMemory, MemoryError, PagePerms, SharedGuestMemory};
use hypercage_abi::structs::GuestRegs;
use hypercage_abi::vdso::{VvarData, VVAR_FLAG_MULTITHREADED, VVAR_FLAG_TSC_VALID};

use crate::kvm_sys::{
    close, fcntl, ioctl, last_errno, madvise, mmap, munmap, open, KvmCpuid2Fixed, KvmDebugregs,
    KvmDtable, KvmFpu, KvmMpState, KvmMsrEntry, KvmMsrsFixed, KvmRegs, KvmRun, KvmSegment,
    KvmSregs, KvmUserspaceMemoryRegion, KvmVcpuEvents, KvmXcr, KvmXcrs, KvmXsave, CR4_OSXSAVE,
    F_DUPFD_CLOEXEC, KVM_API_VERSION, KVM_CAP_DEBUGREGS, KVM_CAP_MP_STATE, KVM_CAP_SYNC_REGS,
    KVM_CAP_VCPU_EVENTS, KVM_CAP_XCRS, KVM_CAP_XSAVE, KVM_CHECK_EXTENSION, KVM_CREATE_VCPU,
    KVM_CREATE_VM, KVM_EXIT_FAIL_ENTRY, KVM_EXIT_HLT, KVM_EXIT_INTERNAL_ERROR, KVM_EXIT_INTR,
    KVM_EXIT_IO, KVM_EXIT_IO_OUT, KVM_EXIT_MMIO, KVM_EXIT_SHUTDOWN, KVM_GET_API_VERSION,
    KVM_GET_MSRS, KVM_GET_REGS, KVM_GET_SREGS, KVM_GET_SUPPORTED_CPUID, KVM_GET_TSC_KHZ,
    KVM_GET_VCPU_MMAP_SIZE, KVM_MEM_READONLY, KVM_MP_STATE_RUNNABLE, KVM_RUN, KVM_SET_CPUID2,
    KVM_SET_DEBUGREGS, KVM_SET_FPU, KVM_SET_MP_STATE, KVM_SET_MSRS, KVM_SET_REGS, KVM_SET_SREGS,
    KVM_SET_USER_MEMORY_REGION, KVM_SET_VCPU_EVENTS, KVM_SET_XCRS, KVM_SET_XSAVE,
    KVM_SYNC_X86_REGS, MADV_DONTNEED, MAP_ANONYMOUS, MAP_FAILED, MAP_FIXED, MAP_NORESERVE,
    MAP_PRIVATE, MAP_SHARED, MSR_CSTAR, MSR_EFER, MSR_FMASK, MSR_FS_BASE, MSR_GS_BASE,
    MSR_IA32_TSC, MSR_KERNEL_GS_BASE, MSR_LSTAR, MSR_STAR, MSR_TSC_AUX, O_CLOEXEC, O_RDWR,
    PROT_READ, PROT_WRITE, XCR_XFEATURE_ENABLED_MASK,
};
use crate::page_tables::{
    write_descriptor_tables, PageTableManager, GDT_GPA, IDT_GPA, PAGE_SIZE, PER_VCPU_TSS_BASE,
    PER_VCPU_TSS_SLOTS, PT_EXT_GPA, RING0_STACK_BOTTOM, RO_SHARED_GPA, SPARSE_POOL_GPA,
    SPARSE_VA_MIN, SPARSE_VA_TOP, TRAMPOLINE_GPA, USER_MIN_ADDR,
};
use crate::trampoline::{
    trampoline_image, PORT_FAULT_BP, PORT_FAULT_DE, PORT_FAULT_DF, PORT_FAULT_GP, PORT_FAULT_OTHER,
    PORT_FAULT_PF, PORT_FAULT_UD, PORT_SYSCALL,
};

/// Size of the supervisor-only overflow page-table pool mapped at KVM slot 2 (`PT_EXT_GPA`).
/// Backed with `MAP_NORESERVE` so untouched pages consume zero host RSS and `VmLck == 0`.
const PT_EXT_POOL_SIZE: u64 = 64 * 1024 * 1024;
/// Minimum size of the on-demand physical frame pool mapped at KVM slot 3 (`SPARSE_POOL_GPA`).
/// Backed with `MAP_NORESERVE` so untouched frames consume zero host RSS and `VmLck == 0`.
const SPARSE_POOL_MIN_SIZE: u64 = 1024 * 1024 * 1024;

/// Configuration for a HyperCage KVM micro-VM.
#[derive(Debug, Clone)]
pub struct KvmConfig {
    /// Writable guest RAM size in bytes (must be a multiple of 4096 and >= 8 MiB).
    pub ram_size: u64,
    /// Optional immutable read-only bytes mapped into slot 1 with `KVM_MEM_READONLY`
    /// at `RO_SHARED_GPA` (`0x4_0000_0000`, 16 GiB).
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
        regs: GuestRegs,
    },
    /// Guest was asynchronously interrupted in Ring 3 (e.g. timer/signal kick via `KVM_EXIT_INTR`).
    Interrupt(GuestRegs),
    /// Guest halted or shut down.
    Halted,
}

#[cfg(target_os = "linux")]
static ASYNC_SIGUSR2_ARMED_COUNT: AtomicUsize = AtomicUsize::new(0);

#[cfg(target_os = "linux")]
static ASYNC_SIGUSR2_FLAG: AtomicBool = AtomicBool::new(false);

/// Increment the active `O_ASYNC` `SIGUSR2` child-signal-pipe guard count so
/// `kvm_kick_sigusr2_handler` only records process-wide async signal wakeups while
/// a single-threaded forked child actually has `O_ASYNC` armed.
pub fn arm_async_sigusr2_guard() {
    #[cfg(target_os = "linux")]
    {
        ASYNC_SIGUSR2_ARMED_COUNT.fetch_add(1, Ordering::AcqRel);
    }
}

/// Decrement the active `O_ASYNC` `SIGUSR2` guard count and clear any stale flag
/// once no `O_ASYNC` signal pipe remains armed.
pub fn disarm_async_sigusr2_guard() {
    #[cfg(target_os = "linux")]
    {
        let prev = ASYNC_SIGUSR2_ARMED_COUNT
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |c| Some(c.saturating_sub(1)))
            .unwrap_or(0);
        if prev <= 1 {
            ASYNC_SIGUSR2_FLAG.store(false, Ordering::Release);
        }
    }
}

/// Reset process-wide `O_ASYNC` `SIGUSR2` state in a freshly forked child process.
pub fn reset_async_sigusr2_after_fork() {
    #[cfg(target_os = "linux")]
    {
        ASYNC_SIGUSR2_ARMED_COUNT.store(0, Ordering::Release);
        ASYNC_SIGUSR2_FLAG.store(false, Ordering::Release);
    }
}

/// Return `true` if an async `SIGUSR2` (e.g. `O_ASYNC` child signal pipe) fired
/// since the last check, clearing the flag.
pub fn take_async_sigusr2_flag() -> bool {
    #[cfg(target_os = "linux")]
    {
        if ASYNC_SIGUSR2_ARMED_COUNT.load(Ordering::Acquire) == 0 {
            return false;
        }
        ASYNC_SIGUSR2_FLAG.swap(false, Ordering::AcqRel)
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

#[cfg(target_os = "linux")]
extern "C" fn kvm_kick_sigusr2_handler(_sig: i32) {
    if ASYNC_SIGUSR2_ARMED_COUNT.load(Ordering::Acquire) > 0 {
        ASYNC_SIGUSR2_FLAG.store(true, Ordering::Release);
    }
}

fn install_kvm_kick_signal_handler() {
    #[cfg(target_os = "linux")]
    {
        static INIT: std::sync::Once = std::sync::Once::new();
        INIT.call_once(|| {
            // SAFETY: `kvm_kick_sigusr2_handler` is an async-signal-safe empty `extern "C"` handler;
            // `siginterrupt(SIGUSR2, 1)` clears `SA_RESTART` so `ioctl(KVM_RUN)` returns `EINTR`.
            unsafe {
                crate::kvm_sys::signal(crate::kvm_sys::SIGUSR2, kvm_kick_sigusr2_handler);
                crate::kvm_sys::siginterrupt(crate::kvm_sys::SIGUSR2, 1);
            }
        });
    }
}

struct SharedFutexKickState {
    waiter_tids: Mutex<Vec<i32>>,
    kick_seq: AtomicU64,
}

impl SharedFutexKickState {
    fn new() -> Self {
        Self {
            waiter_tids: Mutex::new(Vec::new()),
            kick_seq: AtomicU64::new(0),
        }
    }

    fn kick_all_waiters(&self, skip_tid: i32) {
        self.kick_seq.fetch_add(1, Ordering::SeqCst);
        #[cfg(target_os = "linux")]
        {
            let tids: Vec<i32> = self.waiter_tids.lock().unwrap().clone();
            if !tids.is_empty() {
                // SAFETY: `getpid()` has no preconditions; `SYS_TGKILL` with `SIGUSR2`
                // (handled by our no-op non-restarting handler) interrupts any thread
                // currently parked inside host `SYS_FUTEX` with `EINTR`.
                unsafe {
                    let pid = crate::kvm_sys::getpid();
                    for tid in tids {
                        if tid > 0 && tid != skip_tid {
                            let _ = crate::kvm_sys::syscall(
                                crate::kvm_sys::SYS_TGKILL,
                                pid as i64,
                                tid as i64,
                                crate::kvm_sys::SIGUSR2 as i64,
                            );
                        }
                    }
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        let _ = skip_tid;
    }
}

struct KvmKickState {
    vcpu_tid: AtomicI32,
    interrupt_pending: AtomicBool,
    run_ptr: Mutex<Option<usize>>,
    futex_kicker: Arc<SharedFutexKickState>,
}

/// Thread-safe handle to asynchronously interrupt a running [`KvmVcpu`] out of `KVM_RUN`
/// or a host-shared `SYS_FUTEX` wait.
#[derive(Clone)]
pub struct KvmVcpuKicker {
    state: Arc<KvmKickState>,
}

impl KvmVcpuKicker {
    /// Request that the associated vCPU exit `KVM_RUN` (or host `SYS_FUTEX`) promptly
    /// to deliver async signals, timers, or `exit_group`.
    pub fn kick(&self) {
        self.state.interrupt_pending.store(true, Ordering::Release);
        {
            let guard = self.state.run_ptr.lock().unwrap();
            if let Some(ptr) = *guard {
                // SAFETY: Holding `run_ptr` guarantees `KvmVcpu` has not yet unmapped `vcpu_run`;
                // `KvmRun::immediate_exit` is a single `u8` flag designed for cross-thread writes.
                unsafe {
                    let run = ptr as *mut KvmRun;
                    core::ptr::write_volatile(&mut (*run).immediate_exit, 1);
                }
            }
        }
        let vcpu_tid = self.state.vcpu_tid.load(Ordering::Acquire);
        #[cfg(target_os = "linux")]
        {
            if vcpu_tid > 0 {
                // SAFETY: `getpid()` and `SYS_TGKILL` with `SIGUSR2` (handled by our no-op handler)
                // safely interrupt the vCPU thread's `KVM_RUN` ioctl with `EINTR`.
                unsafe {
                    let pid = crate::kvm_sys::getpid();
                    let _ = crate::kvm_sys::syscall(
                        crate::kvm_sys::SYS_TGKILL,
                        pid as i64,
                        vcpu_tid as i64,
                        crate::kvm_sys::SIGUSR2 as i64,
                    );
                }
            }
        }
        self.state.futex_kicker.kick_all_waiters(vcpu_tid);
    }
}

struct MmapRegion {
    ptr: *mut u8,
    len: usize,
}

// SAFETY: `MmapRegion` owns an anonymous or KVM `mmap` allocation exclusively; transferring
// ownership between threads (or sharing read-only `ro_shared` across threads) is sound.
unsafe impl Send for MmapRegion {}
// SAFETY: Shared references only read immutable regions (e.g. `ro_shared`).
unsafe impl Sync for MmapRegion {}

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

    fn alloc_anon_noreserve(len: usize) -> Result<Self, KvmError> {
        // SAFETY: `mmap` with `MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE` reserves
        // lazy zero-RSS swappable host virtual memory (`VmLck == 0`).
        let ptr = unsafe {
            mmap(
                std::ptr::null_mut(),
                len,
                PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE,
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

/// Thread-safe handle to KVM guest physical RAM (`slot 0`) plus the optional
/// on-demand physical frame pool (`slot 3`, `SPARSE_POOL_GPA`) backing sparse 48-bit
/// high virtual addresses (`[SPARSE_VA_MIN .. SPARSE_VA_TOP)`).
///
/// Enables zero-VM-exit concurrent `io_uring` `SQPOLL` polling, multi-vCPU shared memory,
/// and async worker completion over `[USER_MIN_ADDR, len)` while keeping supervisor memory
/// `[0, USER_MIN_ADDR)` and overflow PT pool (`slot 2`) strictly serialized under
/// `KvmVmShared::pt_state`.
struct SharedKvmRam {
    region: MmapRegion,
    sparse_region: MmapRegion,
    sparse_map: RwLock<BTreeMap<u64, u64>>,
    futex_kicker: Arc<SharedFutexKickState>,
}

// SAFETY: `SharedKvmRam` owns anonymous `MAP_PRIVATE` mmap regions kept alive by `Arc`.
// Concurrent cross-thread accesses are strictly restricted to `[USER_MIN_ADDR, region.len)`
// and `[0, sparse_region.len)` through atomic operations (`AtomicU8` / `AtomicU32`), while
// `[0, USER_MIN_ADDR)` is only accessed while holding `KvmVmShared::pt_state` mutex.
unsafe impl Send for SharedKvmRam {}
// SAFETY: See `Send` invariant above.
unsafe impl Sync for SharedKvmRam {}

impl SharedKvmRam {
    fn len(&self) -> usize {
        self.region.len
    }

    fn sparse_len(&self) -> usize {
        self.sparse_region.len
    }

    /// Translate a single sparse virtual page `page_va` to its offset inside `sparse_region`.
    fn lookup_sparse_offset(&self, page_va: u64) -> Option<usize> {
        let g = self.sparse_map.read().unwrap();
        let pa = *g.get(&page_va)?;
        if pa < SPARSE_POOL_GPA {
            return None;
        }
        let rel = (pa - SPARSE_POOL_GPA) as usize;
        if rel.checked_add(PAGE_SIZE as usize)? <= self.sparse_region.len {
            Some(rel)
        } else {
            None
        }
    }

    /// Read bytes from a backed sparse physical frame at `pa` (offset in `sparse_region`).
    fn read_sparse_pa(&self, pa: u64, buf: &mut [u8]) -> Result<(), MemoryError> {
        if buf.is_empty() {
            return Ok(());
        }
        if pa < SPARSE_POOL_GPA {
            return Err(MemoryError::OutOfBounds {
                addr: pa,
                len: buf.len(),
            });
        }
        let rel = (pa - SPARSE_POOL_GPA) as usize;
        let end = rel.checked_add(buf.len()).ok_or(MemoryError::OutOfBounds {
            addr: pa,
            len: buf.len(),
        })?;
        if end > self.sparse_region.len {
            return Err(MemoryError::OutOfBounds {
                addr: pa,
                len: buf.len(),
            });
        }
        // SAFETY: `[rel, end)` lies strictly inside `self.sparse_region` (`Arc`-owned live mapping).
        let base_ptr = unsafe { self.sparse_region.ptr.add(rel) };
        let len = buf.len();
        let mut off = 0usize;
        let prefix = ((8 - (base_ptr as usize & 7)) & 7).min(len);
        while off < prefix {
            // SAFETY: `off < len` lies strictly inside the bounds-checked sparse region range.
            buf[off] = unsafe { (&*(base_ptr.add(off) as *const AtomicU8)).load(Ordering::Relaxed) };
            off += 1;
        }
        while off + 8 <= len {
            // SAFETY: `base_ptr + off` is 8-byte aligned and `off + 8 <= len`.
            let word =
                unsafe { (&*(base_ptr.add(off) as *const AtomicU64)).load(Ordering::Relaxed) };
            buf[off..off + 8].copy_from_slice(&word.to_ne_bytes());
            off += 8;
        }
        while off < len {
            // SAFETY: `off < len` lies strictly inside the bounds-checked sparse region range.
            buf[off] = unsafe { (&*(base_ptr.add(off) as *const AtomicU8)).load(Ordering::Relaxed) };
            off += 1;
        }
        Ok(())
    }

    /// Write bytes into a backed sparse physical frame at `pa` (offset in `sparse_region`).
    fn write_sparse_pa(&self, pa: u64, data: &[u8]) -> Result<(), MemoryError> {
        if data.is_empty() {
            return Ok(());
        }
        if pa < SPARSE_POOL_GPA {
            return Err(MemoryError::OutOfBounds {
                addr: pa,
                len: data.len(),
            });
        }
        let rel = (pa - SPARSE_POOL_GPA) as usize;
        let end = rel
            .checked_add(data.len())
            .ok_or(MemoryError::OutOfBounds {
                addr: pa,
                len: data.len(),
            })?;
        if end > self.sparse_region.len {
            return Err(MemoryError::OutOfBounds {
                addr: pa,
                len: data.len(),
            });
        }
        // SAFETY: `[rel, end)` lies strictly inside `self.sparse_region` (`Arc`-owned live mapping).
        let base_ptr = unsafe { self.sparse_region.ptr.add(rel) };
        let len = data.len();
        let mut off = 0usize;
        let prefix = ((8 - (base_ptr as usize & 7)) & 7).min(len);
        while off < prefix {
            // SAFETY: `off < len` lies strictly inside the bounds-checked sparse region range.
            unsafe {
                (&*(base_ptr.add(off) as *const AtomicU8)).store(data[off], Ordering::Relaxed)
            };
            off += 1;
        }
        while off + 8 <= len {
            let word = u64::from_ne_bytes(data[off..off + 8].try_into().unwrap());
            // SAFETY: `base_ptr + off` is 8-byte aligned and `off + 8 <= len`.
            unsafe { (&*(base_ptr.add(off) as *const AtomicU64)).store(word, Ordering::Relaxed) };
            off += 8;
        }
        while off < len {
            // SAFETY: `off < len` lies strictly inside the bounds-checked sparse region range.
            unsafe {
                (&*(base_ptr.add(off) as *const AtomicU8)).store(data[off], Ordering::Relaxed)
            };
            off += 1;
        }
        Ok(())
    }

    /// Drop host physical RSS for a single 4 KiB sparse frame at `pa` via `madvise(MADV_DONTNEED)`.
    fn reclaim_sparse_range(&self, pa: u64, len: u64) {
        if len == 0 || pa < SPARSE_POOL_GPA || (pa & 0xFFF) != 0 || (len & 0xFFF) != 0 {
            return;
        }
        let rel = (pa - SPARSE_POOL_GPA) as usize;
        let len_usize = len as usize;
        if rel.saturating_add(len_usize) > self.sparse_region.len {
            return;
        }
        // SAFETY: `[rel, rel + len)` is page-aligned and strictly inside `self.sparse_region`.
        let rc = unsafe {
            madvise(
                self.sparse_region.ptr.add(rel),
                len_usize,
                MADV_DONTNEED,
            )
        };
        if rc != 0 {
            let _ = self.write_sparse_pa(pa, &vec![0u8; len_usize]);
        }
    }

    fn reclaim_sparse_frame(&self, pa: u64) {
        self.reclaim_sparse_range(pa, PAGE_SIZE);
    }

    /// Overlay a host `MAP_SHARED` file onto a contiguous sparse frame slice at `pa`.
    fn map_shared_file_sparse_pa(
        &self,
        pa: u64,
        len: u64,
        raw_fd: i32,
        file_offset: u64,
        writable: bool,
    ) -> Result<bool, MemoryError> {
        if pa < SPARSE_POOL_GPA || (pa & 0xFFF) != 0 || (len & 0xFFF) != 0 || (file_offset & 0xFFF) != 0 {
            return Err(MemoryError::Unaligned { addr: pa });
        }
        let rel = (pa - SPARSE_POOL_GPA) as usize;
        let end = rel
            .checked_add(len as usize)
            .ok_or(MemoryError::OutOfBounds {
                addr: pa,
                len: len as usize,
            })?;
        if end > self.sparse_region.len || len == 0 || raw_fd < 0 {
            return Ok(false);
        }
        let prot = if writable {
            PROT_READ | PROT_WRITE
        } else {
            PROT_READ
        };
        // SAFETY: `[rel, end)` is page-aligned and strictly inside `self.sparse_region`.
        let dst = unsafe { self.sparse_region.ptr.add(rel) };
        // SAFETY: `MAP_SHARED | MAP_FIXED` overlays the host file onto slot-3 KVM RAM and
        // Linux's `mmu_notifier` updates KVM EPT atomically.
        let res = unsafe {
            mmap(
                dst,
                len as usize,
                prot,
                MAP_SHARED | MAP_FIXED,
                raw_fd,
                file_offset as i64,
            )
        };
        Ok(res != MAP_FAILED)
    }

    /// Restore zeroed private anonymous RAM over a sparse physical frame slice at `pa`.
    fn restore_anon_sparse_pa(&self, pa: u64, len: u64) {
        if pa < SPARSE_POOL_GPA || (pa & 0xFFF) != 0 || (len & 0xFFF) != 0 || len == 0 {
            return;
        }
        let rel = (pa - SPARSE_POOL_GPA) as usize;
        if rel.saturating_add(len as usize) > self.sparse_region.len {
            return;
        }
        // SAFETY: `[rel, rel + len)` is page-aligned and strictly inside `self.sparse_region`.
        let dst = unsafe { self.sparse_region.ptr.add(rel) };
        // SAFETY: Restores private anonymous `MAP_NORESERVE` zeroed pages in slot-3 KVM RAM.
        let _ = unsafe {
            mmap(
                dst,
                len as usize,
                PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | MAP_FIXED,
                -1,
                0,
            )
        };
    }

    fn sparse_atomic_u32(&self, addr: u64) -> Result<&AtomicU32, MemoryError> {
        if (addr & 3) != 0 {
            return Err(MemoryError::Unaligned { addr });
        }
        let page_va = addr & !(PAGE_SIZE - 1);
        let page_off = (addr - page_va) as usize;
        let rel = self
            .lookup_sparse_offset(page_va)
            .ok_or(MemoryError::OutOfBounds { addr, len: 4 })?;
        // SAFETY: `addr` is 4-byte aligned, `sparse_region.ptr` is page-aligned, and
        // `rel + page_off + 4 <= sparse_region.len`.
        Ok(unsafe { &*(self.sparse_region.ptr.add(rel + page_off) as *const AtomicU32) })
    }

    /// Run `f` with an exclusive mutable slice of supervisor-only memory `[0, USER_MIN_ADDR)`.
    ///
    /// # Safety
    /// Caller MUST hold `KvmVmShared::pt_state` mutex so no other thread concurrently
    /// accesses `[0, USER_MIN_ADDR)`.
    unsafe fn with_supervisor_mut<R>(&self, f: impl FnOnce(&mut [u8]) -> R) -> R {
        let n = (USER_MIN_ADDR as usize).min(self.region.len);
        // SAFETY: `region.ptr` is valid for `region.len >= n` bytes, and `[0, USER_MIN_ADDR)`
        // is never accessed through `SharedGuestMemory` (which rejects `addr < USER_MIN_ADDR`).
        let sup = unsafe { std::slice::from_raw_parts_mut(self.region.ptr, n) };
        f(sup)
    }

    /// Shared read-only view of supervisor-only memory `[0, USER_MIN_ADDR)`.
    ///
    /// # Safety
    /// Caller MUST hold `KvmVmShared::pt_state` mutex.
    unsafe fn supervisor_slice(&self) -> &[u8] {
        let n = (USER_MIN_ADDR as usize).min(self.region.len);
        // SAFETY: `region.ptr` is valid for `region.len >= n` bytes and serialized by `pt_state`.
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
        let len = (clamped_end - clamped_start) as usize;
        // SAFETY: `clamped_start < clamped_end <= self.region.len`, so `base_ptr` is in bounds.
        let base_ptr = unsafe { self.region.ptr.add(clamped_start as usize) };
        let mut off = 0usize;
        let prefix = ((8 - (base_ptr as usize & 7)) & 7).min(len);
        while off < prefix {
            // SAFETY: `off < len` lies strictly inside `[USER_MIN_ADDR, region.len)`.
            unsafe { (&*(base_ptr.add(off) as *const AtomicU8)).store(0, Ordering::Relaxed) };
            off += 1;
        }
        while off + 8 <= len {
            // SAFETY: `base_ptr + off` is 8-byte aligned and `off + 8 <= len`.
            unsafe { (&*(base_ptr.add(off) as *const AtomicU64)).store(0, Ordering::Relaxed) };
            off += 8;
        }
        while off < len {
            // SAFETY: `off < len` lies strictly inside `[USER_MIN_ADDR, region.len)`.
            unsafe { (&*(base_ptr.add(off) as *const AtomicU8)).store(0, Ordering::Relaxed) };
            off += 1;
        }
    }

    fn map_private_file_overlay(
        &self,
        addr: u64,
        len: u64,
        raw_fd: i32,
        file_offset: u64,
    ) -> Result<bool, MemoryError> {
        if addr < USER_MIN_ADDR
            || (addr & 0xFFF) != 0
            || (len & 0xFFF) != 0
            || (file_offset & 0xFFF) != 0
        {
            return Err(MemoryError::Unaligned { addr });
        }
        let end = addr
            .checked_add(len)
            .ok_or(MemoryError::OutOfBounds {
                addr,
                len: len as usize,
            })?;
        if end > self.region.len as u64 {
            return Err(MemoryError::OutOfBounds {
                addr,
                len: len as usize,
            });
        }
        if len == 0 || raw_fd < 0 {
            return Ok(false);
        }
        // SAFETY: `addr` was bounds-checked against `[USER_MIN_ADDR, region.len)`.
        let dst = unsafe { self.region.ptr.add(addr as usize) };
        // SAFETY: `[addr, addr + len)` is strictly within `[USER_MIN_ADDR, region.len)` of
        // the live slot-0 KVM RAM mapping. `MAP_PRIVATE | MAP_FIXED` shares clean host page-cache
        // pages zero-copy while triggering hardware COW on writes, and Linux's `mmu_notifier` updates EPT.
        let res = unsafe {
            mmap(
                dst,
                len as usize,
                PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_FIXED,
                raw_fd,
                file_offset as i64,
            )
        };
        if res == MAP_FAILED {
            return Ok(false);
        }
        Ok(true)
    }

    fn map_shared_file_overlay(
        &self,
        addr: u64,
        len: u64,
        raw_fd: i32,
        file_offset: u64,
        writable: bool,
    ) -> Result<bool, MemoryError> {
        if addr < USER_MIN_ADDR || (addr & 0xFFF) != 0 || (len & 0xFFF) != 0 || (file_offset & 0xFFF) != 0 {
            return Err(MemoryError::Unaligned { addr });
        }
        let end = addr
            .checked_add(len)
            .ok_or(MemoryError::OutOfBounds {
                addr,
                len: len as usize,
            })?;
        if end > self.region.len as u64 {
            return Err(MemoryError::OutOfBounds {
                addr,
                len: len as usize,
            });
        }
        if len == 0 || raw_fd < 0 {
            return Ok(false);
        }
        let prot = if writable {
            PROT_READ | PROT_WRITE
        } else {
            PROT_READ
        };
        // SAFETY: `addr` was bounds-checked against `[USER_MIN_ADDR, region.len)`.
        let dst = unsafe { self.region.ptr.add(addr as usize) };
        // SAFETY: `[addr, addr + len)` is strictly within `[USER_MIN_ADDR, region.len)` of
        // the live slot-0 KVM RAM mapping; `MAP_SHARED | MAP_FIXED` keeps the host range valid
        // and Linux's `mmu_notifier` updates KVM EPT entries atomically.
        let res = unsafe {
            mmap(
                dst,
                len as usize,
                prot,
                MAP_SHARED | MAP_FIXED,
                raw_fd,
                file_offset as i64,
            )
        };
        if res == MAP_FAILED {
            return Ok(false);
        }
        Ok(true)
    }

    fn restore_anon_overlay(&self, addr: u64, len: u64) -> Result<(), MemoryError> {
        if addr < USER_MIN_ADDR || (addr & 0xFFF) != 0 || (len & 0xFFF) != 0 {
            return Err(MemoryError::Unaligned { addr });
        }
        let end = addr
            .checked_add(len)
            .ok_or(MemoryError::OutOfBounds {
                addr,
                len: len as usize,
            })?;
        if end > self.region.len as u64 {
            return Err(MemoryError::OutOfBounds {
                addr,
                len: len as usize,
            });
        }
        if len == 0 {
            return Ok(());
        }
        // SAFETY: `addr` was bounds-checked against `[USER_MIN_ADDR, region.len)`.
        let dst = unsafe { self.region.ptr.add(addr as usize) };
        // SAFETY: Restores zeroed private anonymous RW pages in `[addr, addr + len)`
        // strictly within `[USER_MIN_ADDR, region.len)` of slot-0 KVM RAM.
        let res = unsafe {
            mmap(
                dst,
                len as usize,
                PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED,
                -1,
                0,
            )
        };
        if res == MAP_FAILED {
            return Err(MemoryError::OutOfBounds {
                addr,
                len: len as usize,
            });
        }
        Ok(())
    }

    /// Release physical host pages in `[addr, addr + len)` via `madvise(MADV_DONTNEED)`
    /// (with atomic zeroing for any unaligned head/tail sub-page slices), so host RSS drops
    /// immediately and subsequent guest reads see demand-zeroed memory without faulting pages.
    fn reclaim_anon_range(&self, addr: u64, len: u64) -> Result<(), MemoryError> {
        if len == 0 {
            return Ok(());
        }
        let end = addr
            .checked_add(len)
            .ok_or(MemoryError::OutOfBounds {
                addr,
                len: len as usize,
            })?;
        if addr < USER_MIN_ADDR || end > self.region.len as u64 {
            return Err(MemoryError::OutOfBounds {
                addr,
                len: len as usize,
            });
        }
        let page_start = (addr + PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
        let page_end = end & !(PAGE_SIZE - 1);
        if page_start >= page_end {
            self.zero_user_range(addr, end);
            return Ok(());
        }
        if addr < page_start {
            self.zero_user_range(addr, page_start);
        }
        let aligned_len = (page_end - page_start) as usize;
        // SAFETY: `[page_start, page_end)` is page-aligned and strictly inside
        // `[USER_MIN_ADDR, self.region.len)` of private anonymous slot-0 KVM RAM.
        // Linux's `madvise(MADV_DONTNEED)` drops physical pages, updates KVM EPT via
        // `mmu_notifier`, and guarantees fresh zero pages on next access.
        let rc = unsafe {
            madvise(
                self.region.ptr.add(page_start as usize),
                aligned_len,
                MADV_DONTNEED,
            )
        };
        if rc != 0 {
            // Fallback to anonymous overlay replacement if `madvise` is rejected.
            self.restore_anon_overlay(page_start, page_end - page_start)?;
        }
        if page_end < end {
            self.zero_user_range(page_end, end);
        }
        Ok(())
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
        if addr >= SPARSE_VA_MIN {
            let mut off = 0usize;
            while off < buf.len() {
                let cur_va = addr.checked_add(off as u64).ok_or(MemoryError::OutOfBounds {
                    addr,
                    len: buf.len(),
                })?;
                let page_va = cur_va & !(PAGE_SIZE - 1);
                let page_off = (cur_va - page_va) as usize;
                let chunk = ((PAGE_SIZE as usize) - page_off).min(buf.len() - off);
                let rel = self
                    .lookup_sparse_offset(page_va)
                    .ok_or(MemoryError::OutOfBounds {
                        addr: cur_va,
                        len: chunk,
                    })?;
                self.read_sparse_pa(
                    SPARSE_POOL_GPA + (rel + page_off) as u64,
                    &mut buf[off..off + chunk],
                )?;
                off += chunk;
            }
            return Ok(());
        }
        let _ = self.user_atomic_bytes(addr, buf.len())?;
        // SAFETY: `user_atomic_bytes` verified `[addr, addr + buf.len())` lies inside `[USER_MIN_ADDR, region.len)`.
        let base_ptr = unsafe { self.region.ptr.add(addr as usize) };
        let len = buf.len();
        let mut off = 0usize;
        let prefix = ((8 - (base_ptr as usize & 7)) & 7).min(len);
        while off < prefix {
            // SAFETY: `off < len` lies strictly inside the bounds-checked user RAM range.
            buf[off] = unsafe { (&*(base_ptr.add(off) as *const AtomicU8)).load(Ordering::Relaxed) };
            off += 1;
        }
        while off + 8 <= len {
            // SAFETY: `base_ptr + off` is 8-byte aligned and `off + 8 <= len`.
            let word =
                unsafe { (&*(base_ptr.add(off) as *const AtomicU64)).load(Ordering::Relaxed) };
            buf[off..off + 8].copy_from_slice(&word.to_ne_bytes());
            off += 8;
        }
        while off < len {
            // SAFETY: `off < len` lies strictly inside the bounds-checked user RAM range.
            buf[off] = unsafe { (&*(base_ptr.add(off) as *const AtomicU8)).load(Ordering::Relaxed) };
            off += 1;
        }
        Ok(())
    }

    fn write_bytes(&self, addr: u64, data: &[u8]) -> Result<(), MemoryError> {
        if data.is_empty() {
            return Ok(());
        }
        if addr >= SPARSE_VA_MIN {
            let mut off = 0usize;
            while off < data.len() {
                let cur_va = addr.checked_add(off as u64).ok_or(MemoryError::OutOfBounds {
                    addr,
                    len: data.len(),
                })?;
                let page_va = cur_va & !(PAGE_SIZE - 1);
                let page_off = (cur_va - page_va) as usize;
                let chunk = ((PAGE_SIZE as usize) - page_off).min(data.len() - off);
                let rel = self
                    .lookup_sparse_offset(page_va)
                    .ok_or(MemoryError::OutOfBounds {
                        addr: cur_va,
                        len: chunk,
                    })?;
                self.write_sparse_pa(
                    SPARSE_POOL_GPA + (rel + page_off) as u64,
                    &data[off..off + chunk],
                )?;
                off += chunk;
            }
            return Ok(());
        }
        let _ = self.user_atomic_bytes(addr, data.len())?;
        // SAFETY: `user_atomic_bytes` verified `[addr, addr + data.len())` lies inside `[USER_MIN_ADDR, region.len)`.
        let base_ptr = unsafe { self.region.ptr.add(addr as usize) };
        let len = data.len();
        let mut off = 0usize;
        let prefix = ((8 - (base_ptr as usize & 7)) & 7).min(len);
        while off < prefix {
            // SAFETY: `off < len` lies strictly inside the bounds-checked user RAM range.
            unsafe {
                (&*(base_ptr.add(off) as *const AtomicU8)).store(data[off], Ordering::Relaxed)
            };
            off += 1;
        }
        while off + 8 <= len {
            let word = u64::from_ne_bytes(data[off..off + 8].try_into().unwrap());
            // SAFETY: `base_ptr + off` is 8-byte aligned and `off + 8 <= len`.
            unsafe { (&*(base_ptr.add(off) as *const AtomicU64)).store(word, Ordering::Relaxed) };
            off += 8;
        }
        while off < len {
            // SAFETY: `off < len` lies strictly inside the bounds-checked user RAM range.
            unsafe {
                (&*(base_ptr.add(off) as *const AtomicU8)).store(data[off], Ordering::Relaxed)
            };
            off += 1;
        }
        Ok(())
    }

    fn atomic_load_u32(&self, addr: u64, order: Ordering) -> Result<u32, MemoryError> {
        let atom = if addr >= SPARSE_VA_MIN {
            self.sparse_atomic_u32(addr)?
        } else {
            self.user_atomic_u32(addr)?
        };
        Ok(atom.load(order))
    }

    fn atomic_store_u32(&self, addr: u64, val: u32, order: Ordering) -> Result<(), MemoryError> {
        let atom = if addr >= SPARSE_VA_MIN {
            self.sparse_atomic_u32(addr)?
        } else {
            self.user_atomic_u32(addr)?
        };
        atom.store(val, order);
        Ok(())
    }

    fn atomic_fetch_or_u32(
        &self,
        addr: u64,
        val: u32,
        order: Ordering,
    ) -> Result<u32, MemoryError> {
        let atom = if addr >= SPARSE_VA_MIN {
            self.sparse_atomic_u32(addr)?
        } else {
            self.user_atomic_u32(addr)?
        };
        Ok(atom.fetch_or(val, order))
    }

    fn atomic_fetch_and_u32(
        &self,
        addr: u64,
        val: u32,
        order: Ordering,
    ) -> Result<u32, MemoryError> {
        let atom = if addr >= SPARSE_VA_MIN {
            self.sparse_atomic_u32(addr)?
        } else {
            self.user_atomic_u32(addr)?
        };
        Ok(atom.fetch_and(val, order))
    }

    fn atomic_compare_exchange_u32(
        &self,
        addr: u64,
        current: u32,
        new: u32,
    ) -> Result<Result<u32, u32>, MemoryError> {
        let atom = if addr >= SPARSE_VA_MIN {
            self.sparse_atomic_u32(addr)?
        } else {
            self.user_atomic_u32(addr)?
        };
        Ok(atom.compare_exchange(current, new, Ordering::AcqRel, Ordering::Acquire))
    }

    fn host_shared_futex_kick_seq(&self) -> u64 {
        self.futex_kicker.kick_seq.load(Ordering::SeqCst)
    }

    fn host_shared_futex_wait(
        &self,
        addr: u64,
        expected: u32,
        bitset: u32,
        timeout_ns: Option<u64>,
        expected_kick_seq: u64,
    ) -> Option<Result<(), i32>> {
        let atom_res = if addr >= SPARSE_VA_MIN {
            self.sparse_atomic_u32(addr)
        } else {
            self.user_atomic_u32(addr)
        };
        let ptr = match atom_res {
            Ok(a) => a as *const AtomicU32 as *const u32,
            Err(_) => return Some(Err(hypercage_abi::errno::EFAULT)),
        };
        let abs_ts = timeout_ns.map(|ns| {
            let (sec, nsec) = process::host_clock_monotonic();
            let total_ns = (nsec.max(0) as u128).saturating_add(u128::from(ns));
            crate::kvm_sys::RawTimespec {
                tv_sec: sec.saturating_add((total_ns / 1_000_000_000) as i64),
                tv_nsec: (total_ns % 1_000_000_000) as i64,
            }
        });
        let ts_ptr = abs_ts
            .as_ref()
            .map_or(0usize, |ts| ts as *const crate::kvm_sys::RawTimespec as usize);

        struct WaiterTidGuard<'a> {
            state: &'a SharedFutexKickState,
            tid: i32,
        }
        impl Drop for WaiterTidGuard<'_> {
            fn drop(&mut self) {
                let mut g = self.state.waiter_tids.lock().unwrap();
                if let Some(pos) = g.iter().position(|&t| t == self.tid) {
                    g.swap_remove(pos);
                }
            }
        }

        #[cfg(target_os = "linux")]
        // SAFETY: `SYS_GETTID` takes no arguments and returns the calling thread's kernel TID.
        let my_tid = unsafe { crate::kvm_sys::syscall(crate::kvm_sys::SYS_GETTID) as i32 };
        #[cfg(not(target_os = "linux"))]
        let my_tid = 0i32;

        let _guard = {
            let mut g = self.futex_kicker.waiter_tids.lock().unwrap();
            g.push(my_tid);
            WaiterTidGuard {
                state: &self.futex_kicker,
                tid: my_tid,
            }
        };
        if self.futex_kicker.kick_seq.load(Ordering::SeqCst) != expected_kick_seq {
            return Some(Err(hypercage_abi::errno::EINTR));
        }

        // SAFETY: `ptr` points to a 4-byte-aligned live `MAP_SHARED` user RAM word,
        // and `ts_ptr` is either NULL (infinite wait) or a valid monotonic `timespec`.
        let rc = unsafe {
            crate::kvm_sys::syscall(
                crate::kvm_sys::SYS_FUTEX,
                ptr as usize,
                crate::kvm_sys::FUTEX_WAIT_BITSET as usize,
                expected as usize,
                ts_ptr,
                0usize,
                bitset as usize,
            )
        };
        if rc == 0 {
            Some(Ok(()))
        } else {
            Some(Err(last_errno()))
        }
    }

    fn host_shared_futex_wake(
        &self,
        addr: u64,
        max_wake: u32,
        bitset: u32,
    ) -> Option<Result<u32, i32>> {
        let atom_res = if addr >= SPARSE_VA_MIN {
            self.sparse_atomic_u32(addr)
        } else {
            self.user_atomic_u32(addr)
        };
        let ptr = match atom_res {
            Ok(a) => a as *const AtomicU32 as *const u32,
            Err(_) => return Some(Err(hypercage_abi::errno::EFAULT)),
        };
        // SAFETY: `ptr` points to a 4-byte-aligned live user RAM word.
        let rc = unsafe {
            crate::kvm_sys::syscall(
                crate::kvm_sys::SYS_FUTEX,
                ptr as usize,
                crate::kvm_sys::FUTEX_WAKE_BITSET as usize,
                max_wake as usize,
                0usize,
                0usize,
                bitset as usize,
            )
        };
        if rc >= 0 {
            Some(Ok(rc as u32))
        } else {
            Some(Err(last_errno()))
        }
    }

    fn host_shared_futex_requeue(
        &self,
        addr: u64,
        addr2: u64,
        nr_wake: u32,
        nr_requeue: u32,
        cmp_expected: Option<u32>,
    ) -> Option<Result<u32, i32>> {
        let atom1 = if addr >= SPARSE_VA_MIN {
            self.sparse_atomic_u32(addr)
        } else {
            self.user_atomic_u32(addr)
        };
        let ptr1 = match atom1 {
            Ok(a) => a as *const AtomicU32 as *const u32,
            Err(_) => return Some(Err(hypercage_abi::errno::EFAULT)),
        };
        let atom2 = if addr2 >= SPARSE_VA_MIN {
            self.sparse_atomic_u32(addr2)
        } else {
            self.user_atomic_u32(addr2)
        };
        let ptr2 = match atom2 {
            Ok(a) => a as *const AtomicU32 as *const u32,
            Err(_) => return Some(Err(hypercage_abi::errno::EFAULT)),
        };
        let (op, val3) = match cmp_expected {
            Some(v) => (crate::kvm_sys::FUTEX_CMP_REQUEUE, v as usize),
            None => (crate::kvm_sys::FUTEX_REQUEUE, 0usize),
        };
        // SAFETY: `ptr1` and `ptr2` point to 4-byte-aligned live user RAM words.
        let rc = unsafe {
            crate::kvm_sys::syscall(
                crate::kvm_sys::SYS_FUTEX,
                ptr1 as usize,
                op as usize,
                nr_wake as usize,
                nr_requeue as usize,
                ptr2 as usize,
                val3,
            )
        };
        if rc >= 0 {
            Some(Ok(rc as u32))
        } else {
            Some(Err(last_errno()))
        }
    }
}

#[derive(Clone)]
struct PageTableState {
    pt: PageTableManager,
    /// Coalesced `[start, end)` mapped low identity user ranges (kept compact across mprotect/munmap).
    mapped_user_ranges: BTreeMap<u64, u64>,
    /// Coalesced `[start, end)` low user ranges currently overlaid with host `MAP_SHARED` files.
    shared_file_ranges: BTreeMap<u64, u64>,
    /// Sparse 48-bit VA (`>= SPARSE_VA_MIN`) -> physical frame GPA in slot 3 (`SPARSE_POOL_GPA..`).
    sparse_va_to_pa: BTreeMap<u64, u64>,
    /// Sparse VAs whose physical frames carry a host `MAP_SHARED` overlay.
    sparse_shared_vas: BTreeSet<u64>,
    /// Next unallocated GPA in slot 3 (`SPARSE_POOL_GPA..SPARSE_POOL_GPA + sparse_pool_size`).
    sparse_next_pa: u64,
    /// Exclusive upper GPA bound of slot 3.
    sparse_pool_end: u64,
    /// Recycled 4 KiB physical frame GPAs freed by `munmap` / `mprotect(PROT_NONE)`.
    sparse_free_frames: Vec<u64>,
}

impl PageTableState {
    fn alloc_sparse_frame(&mut self) -> Option<u64> {
        if let Some(pa) = self.sparse_free_frames.pop() {
            return Some(pa);
        }
        if self.sparse_next_pa.saturating_add(PAGE_SIZE) <= self.sparse_pool_end {
            let pa = self.sparse_next_pa;
            self.sparse_next_pa += PAGE_SIZE;
            return Some(pa);
        }
        None
    }

    fn alloc_contiguous_sparse_frames(&mut self, count: u64) -> Option<u64> {
        let bytes = count.checked_mul(PAGE_SIZE)?;
        if self.sparse_next_pa.checked_add(bytes)? <= self.sparse_pool_end {
            let base = self.sparse_next_pa;
            self.sparse_next_pa += bytes;
            return Some(base);
        }
        None
    }
    fn record_shared_range(&mut self, start: u64, end: u64) {
        if start >= end {
            return;
        }
        let mut new_start = start;
        let mut new_end = end;
        let overlapping: Vec<(u64, u64)> = self
            .shared_file_ranges
            .iter()
            .filter(|(&s, &e)| e >= new_start && s <= new_end)
            .map(|(&s, &e)| (s, e))
            .collect();
        for (s, e) in overlapping {
            self.shared_file_ranges.remove(&s);
            new_start = new_start.min(s);
            new_end = new_end.max(e);
        }
        self.shared_file_ranges.insert(new_start, new_end);
    }

    fn take_overlapping_shared(&mut self, start: u64, end: u64) -> Vec<(u64, u64)> {
        if start >= end {
            return Vec::new();
        }
        let overlapping: Vec<(u64, u64)> = self
            .shared_file_ranges
            .iter()
            .filter(|(&s, &e)| e > start && s < end)
            .map(|(&s, &e)| (s, e))
            .collect();
        let mut cut = Vec::new();
        for (s, e) in overlapping {
            self.shared_file_ranges.remove(&s);
            if s < start {
                self.shared_file_ranges.insert(s, start);
            }
            if e > end {
                self.shared_file_ranges.insert(end, e);
            }
            cut.push((s.max(start), e.min(end)));
        }
        cut
    }

    fn record_range(&mut self, start: u64, end: u64) {
        if start >= end {
            return;
        }
        let mut new_start = start;
        let mut new_end = end;
        let overlapping: Vec<(u64, u64)> = self
            .mapped_user_ranges
            .iter()
            .filter(|(&s, &e)| e >= new_start && s <= new_end)
            .map(|(&s, &e)| (s, e))
            .collect();
        for (s, e) in overlapping {
            self.mapped_user_ranges.remove(&s);
            new_start = new_start.min(s);
            new_end = new_end.max(e);
        }
        self.mapped_user_ranges.insert(new_start, new_end);
    }

    fn remove_range(&mut self, start: u64, end: u64) {
        if start >= end {
            return;
        }
        let overlapping: Vec<(u64, u64)> = self
            .mapped_user_ranges
            .iter()
            .filter(|(&s, &e)| e > start && s < end)
            .map(|(&s, &e)| (s, e))
            .collect();
        for (s, e) in overlapping {
            self.mapped_user_ranges.remove(&s);
            if s < start {
                self.mapped_user_ranges.insert(s, start);
            }
            if e > end {
                self.mapped_user_ranges.insert(end, e);
            }
        }
    }
}

/// Recycled KVM vCPU descriptor + `kvm_run` mapping held inside `KvmVmShared`
/// so rapid `pthread_create`/`pthread_join` loops (`keyctl02`) reuse vCPU slots
/// instead of monotonically hitting `KVM_MAX_VCPUS`.
///
/// Field declaration order guarantees `vcpu_run` unmaps before `vcpu_fd` closes.
struct PooledKvmVcpu {
    vcpu_run: MmapRegion,
    vcpu_fd: OwnedFd,
    vcpu_id: u32,
}

// SAFETY: `PooledKvmVcpu` holds exclusively owned `vcpu_run` and `vcpu_fd` with no
// thread-local bindings; moving it between threads when recycling a vCPU is sound.
unsafe impl Send for PooledKvmVcpu {}

/// Shared VM-level KVM resources held via `Arc` by every `KvmVcpu` thread.
///
/// Field declaration order guarantees safe teardown:
/// All live and pooled `KvmVcpu`s drop their `vcpu_run` and `vcpu_fd` before `vm_fd` closes;
/// `vm_fd` closes before `ram`/`ro_shared` unmap, and `kvm_fd` closes last.
struct KvmVmShared {
    idle_vcpus: Mutex<Vec<PooledKvmVcpu>>,
    vm_fd: OwnedFd,
    ram: Arc<SharedKvmRam>,
    pt_ext: Arc<MmapRegion>,
    ro_shared: Option<Arc<MmapRegion>>,
    sparse_slot_registered: AtomicBool,
    kvm_fd: OwnedFd,
    pt_state: RwLock<PageTableState>,
    pt_generation: AtomicU64,
    pml4_gpa: u64,
    vcpu_mmap_size: usize,
    sync_regs_enabled: bool,
    xsave_supported: bool,
    debugregs_supported: bool,
    vcpu_events_supported: bool,
    mp_state_supported: bool,
    entry_trampoline_gpa: u64,
    iret_trampoline_gpa: u64,
    lstar: u64,
    cpuid: Option<KvmCpuid2Fixed<128>>,
    xcr0_mask: u64,
    cached_tsc_khz: AtomicU64,
    next_vcpu_id: AtomicU32,
    vvar: Mutex<Option<VvarData>>,
}

impl KvmVmShared {
    /// Register KVM slot 3 (`SPARSE_POOL_GPA`) lazily on first sparse 48-bit VA allocation.
    /// Must be called while holding `self.pt_state.write()`.
    fn ensure_sparse_slot(&self) -> Result<(), MemoryError> {
        if self.sparse_slot_registered.load(Ordering::Acquire) {
            return Ok(());
        }
        let mem_slot3 = KvmUserspaceMemoryRegion {
            slot: 3,
            flags: 0,
            guest_phys_addr: SPARSE_POOL_GPA,
            memory_size: self.ram.sparse_region.len as u64,
            userspace_addr: self.ram.sparse_region.ptr as u64,
        };
        // SAFETY: `self.ram.sparse_region` is owned by `SharedKvmRam` and dropped after `vm_fd`.
        let rc = unsafe {
            ioctl(
                self.vm_fd.0,
                KVM_SET_USER_MEMORY_REGION,
                &mem_slot3 as *const KvmUserspaceMemoryRegion,
            )
        };
        if rc < 0 {
            return Err(MemoryError::OutOfBounds {
                addr: SPARSE_POOL_GPA,
                len: self.ram.sparse_region.len,
            });
        }
        self.sparse_slot_registered.store(true, Ordering::Release);
        Ok(())
    }

    /// Reset all architectural GPRs, FPU/SSE/AVX/XSAVE state, debug registers DR0-DR7,
    /// TLS/GS/TSC_AUX MSRs, pending vCPU exceptions/interrupts, and MP state so a
    /// recycled `PooledKvmVcpu` or warm-reset VM can never inherit or leak dirty state
    /// from an exited thread.
    fn sanitize_vcpu_state(&self, vcpu_fd: i32) -> Result<(), KvmError> {
        static ZERO_REGS: KvmRegs = KvmRegs {
            rax: 0,
            rbx: 0,
            rcx: 0,
            rdx: 0,
            rsi: 0,
            rdi: 0,
            rsp: 0,
            rbp: 0,
            r8: 0,
            r9: 0,
            r10: 0,
            r11: 0,
            r12: 0,
            r13: 0,
            r14: 0,
            r15: 0,
            rip: 0,
            rflags: 0,
        };
        static CLEAN_XSAVE: std::sync::LazyLock<KvmXsave> =
            std::sync::LazyLock::new(KvmXsave::clean_reset);
        static CLEAN_FPU: std::sync::LazyLock<KvmFpu> =
            std::sync::LazyLock::new(KvmFpu::clean_reset);
        static CLEAN_DR: KvmDebugregs = KvmDebugregs::clean_reset();
        // SAFETY: `ZERO_REGS` is a valid zero-initialized `kvm_regs` struct.
        let rc = unsafe { ioctl(vcpu_fd, KVM_SET_REGS, &ZERO_REGS as *const KvmRegs) };
        if rc < 0 {
            return Err(KvmError::IoctlFailed {
                op: "KVM_SET_REGS(sanitize)",
                errno: last_errno(),
            });
        }

        if self.xsave_supported {
            // SAFETY: `CLEAN_XSAVE` is a valid 4096-byte `struct kvm_xsave` buffer.
            let rc = unsafe { ioctl(vcpu_fd, KVM_SET_XSAVE, &*CLEAN_XSAVE as *const KvmXsave) };
            if rc < 0 {
                // SAFETY: Fallback to legacy 416-byte `struct kvm_fpu` reset.
                let frc = unsafe { ioctl(vcpu_fd, KVM_SET_FPU, &*CLEAN_FPU as *const KvmFpu) };
                if frc < 0 {
                    return Err(KvmError::IoctlFailed {
                        op: "KVM_SET_FPU(sanitize)",
                        errno: last_errno(),
                    });
                }
            }
        } else {
            // SAFETY: `CLEAN_FPU` is a valid 416-byte `struct kvm_fpu` reset state.
            let rc = unsafe { ioctl(vcpu_fd, KVM_SET_FPU, &*CLEAN_FPU as *const KvmFpu) };
            if rc < 0 {
                return Err(KvmError::IoctlFailed {
                    op: "KVM_SET_FPU(sanitize)",
                    errno: last_errno(),
                });
            }
        }

        if self.debugregs_supported {
            // SAFETY: `CLEAN_DR` is a valid 128-byte `struct kvm_debugregs` reset state.
            let rc = unsafe { ioctl(vcpu_fd, KVM_SET_DEBUGREGS, &CLEAN_DR as *const KvmDebugregs) };
            if rc < 0 {
                return Err(KvmError::IoctlFailed {
                    op: "KVM_SET_DEBUGREGS(sanitize)",
                    errno: last_errno(),
                });
            }
        }

        let zero_msrs = KvmMsrsFixed {
            nmsrs: 3,
            pad: 0,
            entries: [
                KvmMsrEntry {
                    index: MSR_FS_BASE,
                    reserved: 0,
                    data: 0,
                },
                KvmMsrEntry {
                    index: MSR_GS_BASE,
                    reserved: 0,
                    data: 0,
                },
                KvmMsrEntry {
                    index: MSR_KERNEL_GS_BASE,
                    reserved: 0,
                    data: 0,
                },
            ],
        };
        // SAFETY: `zero_msrs` holds 3 valid architectural MSR entries matching `nmsrs = 3`.
        let rc = unsafe { ioctl(vcpu_fd, KVM_SET_MSRS, &zero_msrs as *const KvmMsrsFixed<3>) };
        if rc < 0 {
            return Err(KvmError::IoctlFailed {
                op: "KVM_SET_MSRS(sanitize_gs_fs)",
                errno: last_errno(),
            });
        }
        // Best-effort clear `MSR_TSC_AUX` (supported on hosts exposing RDTSCP).
        let tsc_aux = KvmMsrsFixed {
            nmsrs: 1,
            pad: 0,
            entries: [KvmMsrEntry {
                index: MSR_TSC_AUX,
                reserved: 0,
                data: 0,
            }],
        };
        // SAFETY: `tsc_aux` holds 1 valid MSR entry matching `nmsrs = 1`.
        let _ = unsafe { ioctl(vcpu_fd, KVM_SET_MSRS, &tsc_aux as *const KvmMsrsFixed<1>) };

        if self.vcpu_events_supported {
            let clean_events = KvmVcpuEvents::default();
            // SAFETY: `clean_events` is a zeroed 64-byte `struct kvm_vcpu_events` clearing
            // any pending exceptions, injected interrupts, NMIs, or SIPIs.
            let _ = unsafe {
                ioctl(
                    vcpu_fd,
                    KVM_SET_VCPU_EVENTS,
                    &clean_events as *const KvmVcpuEvents,
                )
            };
        }

        if self.mp_state_supported {
            let mp = KvmMpState {
                mp_state: KVM_MP_STATE_RUNNABLE,
            };
            // SAFETY: `mp` sets the vCPU MP state back to runnable.
            let _ = unsafe { ioctl(vcpu_fd, KVM_SET_MP_STATE, &mp as *const KvmMpState) };
        }

        Ok(())
    }
    /// Exclusive mutable view of the supervisor-only overflow PT pool (`slot 2`).
    ///
    /// # Safety
    /// Caller MUST hold `self.pt_state` write lock.
    unsafe fn pt_ext_slice_mut(&self) -> &mut [u8] {
        // SAFETY: `pt_ext` is owned for the lifetime of `KvmVmShared` and serialized by `pt_state` write lock.
        unsafe { std::slice::from_raw_parts_mut(self.pt_ext.ptr, self.pt_ext.len) }
    }

    /// Shared read-only view of the supervisor-only overflow PT pool (`slot 2`).
    ///
    /// # Safety
    /// Caller MUST hold `self.pt_state` read or write lock.
    unsafe fn pt_ext_slice(&self) -> &[u8] {
        // SAFETY: `pt_ext` is owned for the lifetime of `KvmVmShared` and protected by `pt_state`.
        unsafe { std::slice::from_raw_parts(self.pt_ext.ptr, self.pt_ext.len) }
    }
    fn create_vcpu(self: &Arc<Self>) -> Result<KvmVcpu, KvmError> {
        self.create_vcpu_with_fs_base(0)
    }

    fn create_vcpu_with_fs_base(
        self: &Arc<Self>,
        initial_fs_base: u64,
    ) -> Result<KvmVcpu, KvmError> {
        CACHED_TID.with(|c| c.set(0));
        let (vcpu_id, vcpu_fd, vcpu_run, reused) =
            if let Some(pooled) = self.idle_vcpus.lock().unwrap().pop() {
                (pooled.vcpu_id, pooled.vcpu_fd, pooled.vcpu_run, true)
            } else {
                let vcpu_id = self.next_vcpu_id.fetch_add(1, Ordering::SeqCst);
                // SAFETY: `KVM_CREATE_VCPU` creates a new vCPU with unique `vcpu_id` on a live VM fd.
                let vcpu_raw = unsafe { ioctl(self.vm_fd.0, KVM_CREATE_VCPU, u64::from(vcpu_id)) };
                if vcpu_raw < 0 {
                    return Err(KvmError::IoctlFailed {
                        op: "KVM_CREATE_VCPU",
                        errno: last_errno(),
                    });
                }
                let vcpu_fd = OwnedFd(vcpu_raw);
                let vcpu_run = MmapRegion::map_vcpu_run(vcpu_fd.0, self.vcpu_mmap_size)?;
                (vcpu_id, vcpu_fd, vcpu_run, false)
            };

        if reused {
            // SAFETY: `vcpu_run.ptr` is an exclusively owned `KvmRun` mapping for this vCPU.
            unsafe {
                let run = &mut *(vcpu_run.ptr as *mut KvmRun);
                core::ptr::write_volatile(&mut run.immediate_exit, 0);
                run.s.regs.regs = KvmRegs::default();
                run.kvm_dirty_regs = 0;
                run.kvm_valid_regs = if self.sync_regs_enabled {
                    KVM_SYNC_X86_REGS
                } else {
                    0
                };
            }
            self.sanitize_vcpu_state(vcpu_fd.0)?;
        } else if let Some(ref cpuid) = self.cpuid {
            // SAFETY: `cpuid.nent` was populated by `KVM_GET_SUPPORTED_CPUID` (<= 128).
            let rc = unsafe {
                ioctl(
                    vcpu_fd.0,
                    KVM_SET_CPUID2,
                    cpuid as *const KvmCpuid2Fixed<128>,
                )
            };
            if rc < 0 {
                return Err(KvmError::IoctlFailed {
                    op: "KVM_SET_CPUID2",
                    errno: last_errno(),
                });
            }
        }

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
            type_: 0xB,
            present: 1,
            dpl: 0,
            db: 0,
            s: 1,
            l: 1,
            g: 1,
            avl: 0,
            unusable: 0,
            padding: 0,
        };
        let data_seg = KvmSegment {
            base: 0,
            limit: 0xFFFF_FFFF,
            selector: 0x10,
            type_: 0x3,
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
        sregs.fs.base = initial_fs_base;
        sregs.gs = data_seg;
        sregs.ss = data_seg;
        sregs.tr = KvmSegment {
            base: PER_VCPU_TSS_BASE + (u64::from(vcpu_id) % PER_VCPU_TSS_SLOTS) * 128,
            limit: 103,
            selector: 0x30,
            type_: 0xB,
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
        sregs.cr3 = self.pml4_gpa;
        sregs.cr0 = 0x8001_0033; // PE | MP | ET | NE | WP | PG
        sregs.cr2 = 0;
        sregs.cr4 = if self.xcr0_mask != 0 {
            0x0620 | CR4_OSXSAVE // PAE | OSFXSR | OSXMMEXCPT | OSXSAVE
        } else {
            0x0620 // PAE | OSFXSR | OSXMMEXCPT
        };
        sregs.cr8 = 0;
        sregs.efer = 0x0D01; // SCE | LME | LMA | NXE
        sregs.interrupt_bitmap = [0; 4];

        // SAFETY: `sregs` is a valid long-mode x86_64 configuration.
        let rc = unsafe { ioctl(vcpu_fd.0, KVM_SET_SREGS, &sregs as *const KvmSregs) };
        if rc < 0 {
            return Err(KvmError::IoctlFailed {
                op: "KVM_SET_SREGS",
                errno: last_errno(),
            });
        }

        if self.xcr0_mask != 0 {
            let mut xcrs = KvmXcrs {
                nr_xcrs: 1,
                flags: 0,
                xcrs: [KvmXcr::default(); 16],
                padding: [0; 16],
            };
            xcrs.xcrs[0] = KvmXcr {
                xcr: XCR_XFEATURE_ENABLED_MASK,
                reserved: 0,
                value: self.xcr0_mask,
            };
            // SAFETY: `xcrs` has `nr_xcrs = 1` with `XCR0` validated against `KVM_GET_SUPPORTED_CPUID` leaf 0xD.
            let rc = unsafe { ioctl(vcpu_fd.0, KVM_SET_XCRS, &xcrs as *const KvmXcrs) };
            if rc < 0 {
                return Err(KvmError::IoctlFailed {
                    op: "KVM_SET_XCRS",
                    errno: last_errno(),
                });
            }
        }

        let star: u64 = (0x001Bu64 << 48) | (0x0008u64 << 32);
        let fmask: u64 = 0x0000_0000_0000_0700;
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
                    data: self.lstar,
                },
                KvmMsrEntry {
                    index: MSR_CSTAR,
                    reserved: 0,
                    data: self.lstar,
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

        install_kvm_kick_signal_handler();
        let kick_state = Arc::new(KvmKickState {
            vcpu_tid: AtomicI32::new(0),
            interrupt_pending: AtomicBool::new(false),
            run_ptr: Mutex::new(Some(vcpu_run.ptr as usize)),
            futex_kicker: Arc::clone(&self.ram.futex_kicker),
        });
        let seen_pt_generation = self.pt_generation.load(Ordering::Acquire);
        Ok(KvmVcpu {
            slot: Some(PooledKvmVcpu {
                vcpu_run,
                vcpu_fd,
                vcpu_id,
            }),
            shared: Arc::clone(self),
            vcpu_id,
            sregs,
            last_regs: KvmRegs::default(),
            sregs_dirty: false,
            seen_pt_generation,
            kick_state,
        })
    }
}

/// Single hardware KVM vCPU bound 1:1 to a host OS thread, sharing guest RAM and
/// 4-level W^X page tables with peer vCPUs inside the same `KvmVm`.
///
/// Field declaration order ensures `slot` (`vcpu_run`, then `vcpu_fd`) drops or recycles
/// before `shared` (`vm_fd` + guest RAM) drops.
pub struct KvmVcpu {
    slot: Option<PooledKvmVcpu>,
    shared: Arc<KvmVmShared>,
    vcpu_id: u32,
    sregs: KvmSregs,
    last_regs: KvmRegs,
    sregs_dirty: bool,
    seen_pt_generation: u64,
    kick_state: Arc<KvmKickState>,
}

impl Drop for KvmVcpu {
    fn drop(&mut self) {
        self.kick_state.vcpu_tid.store(0, Ordering::Release);
        // Clear `run_ptr` under the mutex BEFORE `slot` drops or is returned to `idle_vcpus`.
        *self.kick_state.run_ptr.lock().unwrap() = None;
        if self.vcpu_id != 0 && Arc::strong_count(&self.shared) > 1 {
            if let Some(pooled) = self.slot.take() {
                let mut pool = self.shared.idle_vcpus.lock().unwrap();
                if pool.len() < 256 {
                    pool.push(pooled);
                }
            }
        }
    }
}

// SAFETY: `KvmVcpu` owns its `slot` (`vcpu_run` and `vcpu_fd`) exclusively and shares
// `KvmVmShared` via `Arc`. Moving a `KvmVcpu` to a dedicated host `std::thread` is sound.
unsafe impl Send for KvmVcpu {}

impl KvmVcpu {
    #[inline]
    fn vcpu_fd_raw(&self) -> i32 {
        self.slot.as_ref().expect("live KvmVcpu slot").vcpu_fd.0
    }

    #[inline]
    fn vcpu_run_ptr(&self) -> *mut u8 {
        self.slot.as_ref().expect("live KvmVcpu slot").vcpu_run.ptr
    }

    pub fn vcpu_id(&self) -> u32 {
        self.vcpu_id
    }

    pub fn kicker(&self) -> KvmVcpuKicker {
        KvmVcpuKicker {
            state: Arc::clone(&self.kick_state),
        }
    }

    pub fn sync_regs_enabled(&self) -> bool {
        self.shared.sync_regs_enabled
    }

    /// Spawn a peer hardware vCPU inside the same KVM VM sharing guest RAM and page tables.
    pub fn spawn_vcpu(&self) -> Result<KvmVcpu, KvmError> {
        self.shared.create_vcpu()
    }

    pub fn ro_shared_addr(&self) -> Option<(u64, u64)> {
        self.shared
            .ro_shared
            .as_ref()
            .map(|r| (RO_SHARED_GPA, r.len as u64))
    }

    pub fn ro_shared_copy(&self) -> Option<Vec<u8>> {
        self.shared
            .ro_shared
            .as_ref()
            .map(|r| r.as_slice().to_vec())
    }

    /// Query the vCPU's TSC frequency in kHz via `KVM_GET_TSC_KHZ` (cached per VM).
    pub fn tsc_khz(&self) -> u64 {
        let cached = self.shared.cached_tsc_khz.load(Ordering::Acquire);
        if cached != 0 {
            return cached;
        }
        // SAFETY: `KVM_GET_TSC_KHZ` takes no pointer arguments.
        let khz = unsafe { ioctl(self.vcpu_fd_raw(), KVM_GET_TSC_KHZ, 0u64) };
        let val = if khz > 0 {
            khz as u64
        } else {
            calibrate_host_tsc_khz()
        };
        self.shared.cached_tsc_khz.store(val, Ordering::Release);
        val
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
        let rc = unsafe { ioctl(self.vcpu_fd_raw(), KVM_GET_MSRS, &mut msrs as *mut KvmMsrsFixed<1>) };
        if rc == 1 {
            Some(msrs.entries[0].data)
        } else {
            None
        }
    }

    /// Populate the Ring-3 read-only `vvar` page at `vvar_addr`.
    pub fn populate_vvar(
        &mut self,
        vvar_addr: u64,
        pid: u32,
        tid: u32,
    ) -> Result<VvarData, KvmError> {
        let tsc_khz = self.tsc_khz();
        let (tsc_mult, tsc_shift) = VvarData::mult_shift_from_khz(tsc_khz);
        // Read host clocks BEFORE sampling guest TSC so vDSO `clock_gettime`
        // (which computes `base + (rdtsc - base_tsc) * mult >> shift`) can never
        // run ahead of host `SYS_clock_gettime` and travel backwards across
        // mixed vDSO/syscall reads (`clock_gettime04`).
        let (mono_sec, mono_nsec) = process::host_clock_monotonic();
        let (real_sec, real_nsec) = process::host_clock_realtime();
        let tsc_after = self.read_guest_tsc();
        let (flags, base_tsc) = match tsc_after {
            Some(t1) if tsc_mult > 0 => (VVAR_FLAG_TSC_VALID, t1),
            _ => (0, 0),
        };
        let vvar = VvarData {
            seq: 0,
            pid,
            tid,
            cpu_id: self.vcpu_id,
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
        self.shared.ram.write_bytes(vvar_addr, &page)?;
        *self.shared.vvar.lock().unwrap() = Some(vvar);
        Ok(vvar)
    }

    /// Mark the shared `vvar` page as multi-threaded so Ring-3 `__vdso_gettid` falls
    /// back to `SYS_gettid` and each guest thread observes its own TID.
    pub fn mark_vvar_multithreaded(&self, vvar_addr: u64) {
        let mut guard = self.shared.vvar.lock().unwrap();
        if let Some(ref mut vvar) = *guard {
            if (vvar.flags & VVAR_FLAG_MULTITHREADED) == 0 {
                vvar.flags |= VVAR_FLAG_MULTITHREADED;
                let _ = self.shared.ram.write_bytes(vvar_addr, &vvar.to_page());
            }
        }
    }

    /// Enable or disable `CR4.TSD` (`PR_TSC_SIGSEGV`) on this vCPU so Ring-3 `RDTSC`/`RDTSCP`
    /// traps with `#GP(0)` -> `SIGSEGV`, and mirror `VVAR_FLAG_TSC_VALID` when `vvar_addr != 0`.
    pub fn set_tsc_sigsegv_mode(&mut self, enabled: bool) {
        const CR4_TSD: u64 = 1 << 2;
        let next = if enabled {
            self.sregs.cr4 | CR4_TSD
        } else {
            self.sregs.cr4 & !CR4_TSD
        };
        if next != self.sregs.cr4 {
            self.sregs.cr4 = next;
            self.sregs_dirty = true;
        }
    }

    pub fn set_vvar_tsc_valid(&self, vvar_addr: u64, enabled: bool) {
        if vvar_addr == 0 {
            return;
        }
        let mut guard = self.shared.vvar.lock().unwrap();
        if let Some(ref mut vvar) = *guard {
            let next_flags = if enabled && vvar.tsc_mult > 0 {
                vvar.flags | VVAR_FLAG_TSC_VALID
            } else {
                vvar.flags & !VVAR_FLAG_TSC_VALID
            };
            if next_flags != vvar.flags {
                vvar.flags = next_flags;
                let _ = self.shared.ram.write_bytes(vvar_addr, &vvar.to_page());
            }
        }
    }

    /// Reset user virtual memory and vCPU execution state in place for warm VM reuse.
    pub fn reset(&mut self) -> Result<(), KvmError> {
        let ram_len = self.shared.ram.len() as u64;
        {
            let mut st = self.shared.pt_state.write().unwrap();
            let shared_ranges = std::mem::take(&mut st.shared_file_ranges);
            for (s, e_raw) in shared_ranges {
                let e = e_raw.min(ram_len);
                if e > s {
                    let _ = self.shared.ram.restore_anon_overlay(s, e - s);
                }
            }
            let ranges = std::mem::take(&mut st.mapped_user_ranges);
            let sparse_pages = std::mem::take(&mut st.sparse_va_to_pa);
            let sparse_shared = std::mem::take(&mut st.sparse_shared_vas);
            st.sparse_free_frames.clear();
            st.sparse_next_pa = SPARSE_POOL_GPA;
            self.shared.ram.sparse_map.write().unwrap().clear();
            // SAFETY: Holding `pt_state` mutex serializes all supervisor RAM and overflow PT pool access.
            let pt_ext = unsafe { self.shared.pt_ext_slice_mut() };
            // SAFETY: Holding `pt_state` mutex serializes all supervisor RAM access.
            unsafe {
                self.shared
                    .ram
                    .with_supervisor_mut(|sup| -> Result<(), KvmError> {
                        for (start, end_raw) in ranges {
                            let end = end_raw.min(ram_len);
                            let mut cur = start;
                            while cur < end {
                                st.pt.unmap_page_ext(sup, pt_ext, cur)?;
                                cur += PAGE_SIZE;
                            }
                            if end > start {
                                let _ = self.shared.ram.reclaim_anon_range(start, end - start);
                            }
                        }
                        for (va, pa) in sparse_pages {
                            st.pt.unmap_page_ext(sup, pt_ext, va)?;
                            if sparse_shared.contains(&va) {
                                self.shared.ram.restore_anon_sparse_pa(pa, PAGE_SIZE);
                            } else {
                                self.shared.ram.reclaim_sparse_frame(pa);
                            }
                        }
                        Ok(())
                    })?;
            }
        }
        self.shared.pt_generation.fetch_add(1, Ordering::Release);
        self.sregs.fs.base = 0;
        self.sregs.gs.base = 0;
        self.sregs.cr2 = 0;
        self.sregs.cr8 = 0;
        self.sregs.cr4 = if self.shared.xcr0_mask != 0 {
            0x0620 | CR4_OSXSAVE
        } else {
            0x0620
        };
        self.sregs.interrupt_bitmap = [0; 4];
        self.sregs_dirty = true;
        self.shared.sanitize_vcpu_state(self.vcpu_fd_raw())?;
        if self.shared.xcr0_mask != 0 {
            let mut xcrs = KvmXcrs {
                nr_xcrs: 1,
                flags: 0,
                xcrs: [KvmXcr::default(); 16],
                padding: [0; 16],
            };
            xcrs.xcrs[0] = KvmXcr {
                xcr: XCR_XFEATURE_ENABLED_MASK,
                reserved: 0,
                value: self.shared.xcr0_mask,
            };
            // SAFETY: `xcrs` restores validated `XCR0` mask after warm VM reset.
            let _ = unsafe { ioctl(self.vcpu_fd_raw(), KVM_SET_XCRS, &xcrs as *const KvmXcrs) };
        }
        self.last_regs = KvmRegs::default();
        // SAFETY: `self.vcpu_run_ptr()` points to our exclusively owned `KvmRun` mapping.
        unsafe {
            let run = &mut *(self.vcpu_run_ptr() as *mut KvmRun);
            run.s.regs.regs = KvmRegs::default();
            run.kvm_dirty_regs = 0;
            run.kvm_valid_regs = if self.shared.sync_regs_enabled {
                KVM_SYNC_X86_REGS
            } else {
                0
            };
        }
        Ok(())
    }

    /// Execute `f` while holding ALL VM-level locks (`pt_state`, `sparse_map`,
    /// `futex_kicker.waiter_tids`, `vvar`, `idle_vcpus`) in canonical order so no
    /// sibling vCPU thread can leave any VM lock held across a host `fork()`.
    pub fn with_pt_locked<R>(&self, f: impl FnOnce() -> R) -> R {
        let _pt = self.shared.pt_state.write().unwrap();
        let _sparse = self.shared.ram.sparse_map.write().unwrap();
        let _waiters = self.shared.ram.futex_kicker.waiter_tids.lock().unwrap();
        let _vvar = self.shared.vvar.lock().unwrap();
        let _pool = self.shared.idle_vcpus.lock().unwrap();
        f()
    }

    /// Snapshot all mapped user virtual pages, live page-table permissions, and `FS.base`.
    pub fn snapshot_user_memory(&self) -> VmMemorySnapshot {
        let ram_len = self.shared.ram.len() as u64;
        let st = self.shared.pt_state.read().unwrap();
        // SAFETY: Holding `pt_state` read lock prevents concurrent supervisor RAM/PT writes.
        let sup = unsafe { self.shared.ram.supervisor_slice() };
        // SAFETY: Holding `pt_state` read lock prevents concurrent overflow PT pool writes.
        let pt_ext = unsafe { self.shared.pt_ext_slice() };
        let mut unique_pages = BTreeSet::new();
        for (&start, &end_raw) in &st.mapped_user_ranges {
            let end = end_raw.min(ram_len);
            let mut cur = start;
            while cur < end {
                unique_pages.insert(cur);
                cur += PAGE_SIZE;
            }
        }
        let mut pages = Vec::with_capacity(unique_pages.len() + st.sparse_va_to_pa.len());
        for va in unique_pages {
            if let Some(perms) = st.pt.lookup_page_ext(sup, pt_ext, va) {
                let mut data = vec![0u8; PAGE_SIZE as usize];
                if self.shared.ram.read_bytes(va, &mut data).is_ok() {
                    pages.push(SnapshotPage { va, perms, data });
                }
            }
        }
        for (&va, &pa) in &st.sparse_va_to_pa {
            if let Some(perms) = st.pt.lookup_page_ext(sup, pt_ext, va) {
                let mut data = vec![0u8; PAGE_SIZE as usize];
                if self.shared.ram.read_sparse_pa(pa, &mut data).is_ok() {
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

    /// Restore a `VmMemorySnapshot` into a freshly created VM.
    pub fn restore_user_memory(&mut self, snap: &VmMemorySnapshot) -> Result<(), KvmError> {
        for page in &snap.pages {
            self.map_pages(page.va, PAGE_SIZE, page.perms)?;
            self.shared.ram.write_bytes(page.va, &page.data)?;
        }
        self.set_fs_base(snap.fs_base)?;
        Ok(())
    }

    /// Arm the vCPU to drop into Ring 3 via `sysretq` with full `GuestRegs`
    /// (`rcx` = return RIP, `r11` = RFLAGS).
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
            rip: self.shared.entry_trampoline_gpa,
            rflags: 0x0000_0000_0000_0002,
        };
        self.commit_regs(regs, "KVM_SET_REGS(enter_ring3_with_regs)")
    }

    /// Restore ALL 16 x86_64 GPRs (including `RCX` and `R11`), `RSP`, `RIP`, and `RFLAGS`
    /// cleanly into Ring 3 via our per-vCPU `iretq` trampoline (used by `rt_sigreturn`).
    pub fn resume_from_sigreturn(&mut self, restored: &GuestRegs) -> Result<(), KvmError> {
        if restored.rip >= 0x0000_8000_0000_0000 {
            return Err(KvmError::NonCanonicalReturnRip(restored.rip));
        }
        // Per-vCPU 64-byte Ring-0 iret frame slot in `[RING0_STACK_BOTTOM .. RING0_STACK_BOTTOM + 4096)`.
        let slot_idx = u64::from(self.vcpu_id % 64);
        let frame_gpa = RING0_STACK_BOTTOM + slot_idx * 64;
        let frame: [u64; 5] = [
            restored.rip,
            0x002B, // User 64-bit CS (DPL 3)
            (restored.rflags & 0x003F_FFFF) | 0x202,
            restored.rsp,
            0x0023, // User SS (DPL 3)
        ];
        {
            let _guard = self.shared.pt_state.write().unwrap();
            // SAFETY: Holding `pt_state` write lock serializes supervisor RAM writes; `frame_gpa..+40` is
            // within mapped Ring-0 stack `[0x4000..0x5000)` well below `TSS.RSP0 = 0x6000`.
            unsafe {
                self.shared.ram.with_supervisor_mut(|sup| {
                    let off = frame_gpa as usize;
                    for (i, word) in frame.iter().enumerate() {
                        sup[off + i * 8..off + (i + 1) * 8].copy_from_slice(&word.to_le_bytes());
                    }
                });
            }
        }
        let regs = KvmRegs {
            rax: restored.rax,
            rbx: restored.rbx,
            rcx: restored.rcx,
            rdx: restored.rdx,
            rsi: restored.rsi,
            rdi: restored.rdi,
            rsp: frame_gpa,
            rbp: restored.rbp,
            r8: restored.r8,
            r9: restored.r9,
            r10: restored.r10,
            r11: restored.r11,
            r12: restored.r12,
            r13: restored.r13,
            r14: restored.r14,
            r15: restored.r15,
            rip: self.shared.iret_trampoline_gpa,
            rflags: 0x0000_0000_0000_0002,
        };
        self.commit_regs(regs, "KVM_SET_REGS(resume_from_sigreturn)")
    }

    /// Arm the vCPU to drop into Ring 3 at `(entry_rip, initial_rsp)` on the first `run()`.
    pub fn enter_ring3(&mut self, entry_rip: u64, initial_rsp: u64) -> Result<(), KvmError> {
        if entry_rip >= 0x0000_8000_0000_0000 {
            return Err(KvmError::NonCanonicalReturnRip(entry_rip));
        }
        let regs = KvmRegs {
            rip: self.shared.entry_trampoline_gpa,
            rcx: entry_rip,
            r11: 0x0000_0000_0000_0202,
            rsp: initial_rsp,
            rflags: 0x0000_0000_0000_0002,
            ..Default::default()
        };
        self.commit_regs(regs, "KVM_SET_REGS(enter_ring3)")
    }

    fn commit_regs(&mut self, regs: KvmRegs, op: &'static str) -> Result<(), KvmError> {
        self.last_regs = regs;
        if self.shared.sync_regs_enabled {
            // SAFETY: `self.vcpu_run_ptr()` points to our exclusively owned `KvmRun` mapping.
            unsafe {
                let run = &mut *(self.vcpu_run_ptr() as *mut KvmRun);
                run.s.regs.regs = regs;
                run.kvm_dirty_regs = KVM_SYNC_X86_REGS;
                run.kvm_valid_regs = KVM_SYNC_X86_REGS;
            }
        } else {
            // SAFETY: `regs` is a valid `kvm_regs` struct passed to `KVM_SET_REGS`.
            let rc = unsafe { ioctl(self.vcpu_fd_raw(), KVM_SET_REGS, &regs as *const KvmRegs) };
            if rc < 0 {
                return Err(KvmError::IoctlFailed {
                    op,
                    errno: last_errno(),
                });
            }
        }
        self.flush_sregs_if_dirty()
    }

    /// Resume Ring-3 execution after completing a syscall with return value `ret`.
    #[inline]
    pub fn complete_syscall(&mut self, ret: i64) -> Result<(), KvmError> {
        self.last_regs.rax = ret as u64;
        if self.shared.sync_regs_enabled {
            // SAFETY: `self.vcpu_run_ptr()` points to our exclusively owned `KvmRun` mapping.
            unsafe {
                let run = &mut *(self.vcpu_run_ptr() as *mut KvmRun);
                run.s.regs.regs.rax = ret as u64;
                run.kvm_dirty_regs |= KVM_SYNC_X86_REGS;
                run.kvm_valid_regs = KVM_SYNC_X86_REGS;
            }
        } else {
            // SAFETY: `self.last_regs` holds the updated guest GPR state.
            let rc = unsafe {
                ioctl(
                    self.vcpu_fd_raw(),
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
        Ok(())
    }

    fn flush_sregs_if_dirty(&mut self) -> Result<(), KvmError> {
        let cur_gen = self.shared.pt_generation.load(Ordering::Acquire);
        if cur_gen != self.seen_pt_generation {
            self.sregs_dirty = true;
            self.seen_pt_generation = cur_gen;
        }
        if !self.sregs_dirty {
            return Ok(());
        }
        // Toggle architectural CR3.PWT (bit 3) so KVM sees `sregs.cr3 != vcpu->arch.cr3`
        // and unconditionally issues `KVM_REQ_TLB_FLUSH_GUEST` on both AMD SVM and Intel VMX
        // (Linux KVM skips TLB invalidation in `KVM_SET_SREGS` when CR0/CR3/CR4/EFER are unchanged).
        self.sregs.cr3 ^= 0x8;
        // SAFETY: `self.sregs` is maintained valid and writing it back flushes KVM TLB + FS.base.
        let rc = unsafe { ioctl(self.vcpu_fd_raw(), KVM_SET_SREGS, &self.sregs as *const KvmSregs) };
        if rc < 0 {
            return Err(KvmError::IoctlFailed {
                op: "KVM_SET_SREGS(flush)",
                errno: last_errno(),
            });
        }
        self.sregs_dirty = false;
        Ok(())
    }

    /// Execute the vCPU natively until a Ring-3 `syscall`, CPU fault, interrupt, or halt occurs.
    pub fn run_until_exit(&mut self) -> Result<VmExit, KvmError> {
        self.flush_sregs_if_dirty()?;
        #[cfg(target_os = "linux")]
        let my_tid = CACHED_TID.with(|c| {
            let mut tid = c.get();
            if tid == 0 {
                // SAFETY: `SYS_GETTID` takes no arguments and returns the calling thread's kernel TID.
                tid = unsafe { crate::kvm_sys::syscall(crate::kvm_sys::SYS_GETTID) as i32 };
                c.set(tid);
            }
            tid
        });
        #[cfg(not(target_os = "linux"))]
        let my_tid = 0i32;
        loop {
            self.kick_state.vcpu_tid.store(my_tid, Ordering::Release);
            let async_pending = {
                #[cfg(target_os = "linux")]
                {
                    ASYNC_SIGUSR2_ARMED_COUNT.load(Ordering::Acquire) > 0
                        && ASYNC_SIGUSR2_FLAG.load(Ordering::Acquire)
                }
                #[cfg(not(target_os = "linux"))]
                {
                    false
                }
            };
            if self.kick_state.interrupt_pending.load(Ordering::Acquire) || async_pending {
                // SAFETY: `self.vcpu_run_ptr()` points to our exclusively owned `KvmRun` mapping.
                unsafe {
                    core::ptr::write_volatile(
                        &mut (*(self.vcpu_run_ptr() as *mut KvmRun)).immediate_exit,
                        1,
                    );
                }
            }
            // SAFETY: `self.vcpu_fd_raw()` is a configured KVM vCPU with mapped `kvm_run` page.
            let rc = unsafe { ioctl(self.vcpu_fd_raw(), KVM_RUN, 0u64) };
            self.kick_state.vcpu_tid.store(0, Ordering::Release);
            // SAFETY: `self.vcpu_run_ptr()` points to our exclusively owned `KvmRun` mapping.
            unsafe {
                core::ptr::write_volatile(
                    &mut (*(self.vcpu_run_ptr() as *mut KvmRun)).immediate_exit,
                    0,
                );
            }
            if rc < 0 {
                let err = last_errno();
                if err == hypercage_abi::errno::EINTR {
                    if let Some(intr_exit) = self.try_take_ring3_interrupt() {
                        return Ok(intr_exit);
                    }
                    continue;
                }
                return Err(KvmError::IoctlFailed {
                    op: "KVM_RUN",
                    errno: err,
                });
            }

            // SAFETY: `self.vcpu_run_ptr()` points to the kernel-mapped `struct kvm_run`.
            let exit_reason = unsafe { (*(self.vcpu_run_ptr() as *const KvmRun)).exit_reason };

            match exit_reason {
                KVM_EXIT_IO => {
                    // SAFETY: `exit_reason == KVM_EXIT_IO` guarantees `payload.io` is active.
                    let (io_dir, io_port) = unsafe {
                        let io = &(*(self.vcpu_run_ptr() as *const KvmRun)).payload.io;
                        (io.direction, io.port)
                    };
                    if io_dir == KVM_EXIT_IO_OUT && io_port == PORT_SYSCALL {
                        let regs = if self.shared.sync_regs_enabled {
                            // SAFETY: `KVM_SYNC_X86_REGS` was requested via `kvm_valid_regs`.
                            unsafe { (*(self.vcpu_run_ptr() as *const KvmRun)).s.regs.regs }
                        } else {
                            let mut regs = KvmRegs::default();
                            // SAFETY: `KVM_GET_REGS` fills `regs` from the paused vCPU.
                            let rc = unsafe {
                                ioctl(self.vcpu_fd_raw(), KVM_GET_REGS, &mut regs as *mut KvmRegs)
                            };
                            if rc < 0 {
                                return Err(KvmError::IoctlFailed {
                                    op: "KVM_GET_REGS",
                                    errno: last_errno(),
                                });
                            }
                            regs
                        };
                        if regs.rcx >= 0x0000_8000_0000_0000 {
                            return Err(KvmError::NonCanonicalReturnRip(regs.rcx));
                        }
                        self.last_regs = regs;
                        return Ok(VmExit::Syscall(to_guest_regs(&regs)));
                    }
                    if io_dir != KVM_EXIT_IO_OUT {
                        return Err(KvmError::UnexpectedExit {
                            reason: exit_reason,
                            detail: u64::from(io_port),
                        });
                    }
                    let (vector, name, has_err_code) = match io_port {
                        PORT_FAULT_DE => (0, "#DE Divide Error", false),
                        PORT_FAULT_BP => (3, "#BP Breakpoint", false),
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
                        let _ = ioctl(self.vcpu_fd_raw(), KVM_GET_REGS, &mut regs as *mut KvmRegs);
                        let _ = ioctl(self.vcpu_fd_raw(), KVM_GET_SREGS, &mut sregs as *mut KvmSregs);
                    }
                    let (error_code, fault_rip, user_rflags, user_rsp) = if has_err_code {
                        let err = self.read_raw_u64(regs.rsp).unwrap_or(0);
                        let rip = self.read_raw_u64(regs.rsp.saturating_add(8)).unwrap_or(regs.rip);
                        let rfl = self
                            .read_raw_u64(regs.rsp.saturating_add(24))
                            .unwrap_or(regs.rflags);
                        let rsp = self
                            .read_raw_u64(regs.rsp.saturating_add(32))
                            .unwrap_or(regs.rsp);
                        (err, rip, rfl, rsp)
                    } else {
                        let rip = self.read_raw_u64(regs.rsp).unwrap_or(regs.rip);
                        let rfl = self
                            .read_raw_u64(regs.rsp.saturating_add(16))
                            .unwrap_or(regs.rflags);
                        let rsp = self
                            .read_raw_u64(regs.rsp.saturating_add(24))
                            .unwrap_or(regs.rsp);
                        (0, rip, rfl, rsp)
                    };
                    let mut fault_regs = to_guest_regs(&regs);
                    fault_regs.rip = fault_rip;
                    fault_regs.rsp = user_rsp;
                    fault_regs.rflags = user_rflags | 0x202;
                    return Ok(VmExit::GuestFault {
                        vector,
                        name,
                        rip: fault_rip,
                        cr2: sregs.cr2,
                        error_code,
                        regs: fault_regs,
                    });
                }
                KVM_EXIT_INTR => {
                    if let Some(intr_exit) = self.try_take_ring3_interrupt() {
                        return Ok(intr_exit);
                    }
                    continue;
                }
                KVM_EXIT_HLT | KVM_EXIT_SHUTDOWN => return Ok(VmExit::Halted),
                KVM_EXIT_FAIL_ENTRY => {
                    // SAFETY: `exit_reason == KVM_EXIT_FAIL_ENTRY` guarantees `fail_entry` is active.
                    let fail_reason = unsafe {
                        (*(self.vcpu_run_ptr() as *const KvmRun))
                            .payload
                            .fail_entry
                            .hardware_entry_failure_reason
                    };
                    return Err(KvmError::UnexpectedExit {
                        reason: exit_reason,
                        detail: fail_reason,
                    });
                }
                KVM_EXIT_INTERNAL_ERROR => {
                    // SAFETY: `exit_reason == KVM_EXIT_INTERNAL_ERROR` guarantees `internal` is active.
                    let internal_sub = unsafe {
                        (*(self.vcpu_run_ptr() as *const KvmRun))
                            .payload
                            .internal
                            .suberror
                    };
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

    fn try_take_ring3_interrupt(&mut self) -> Option<VmExit> {
        let kick_pending = self
            .kick_state
            .interrupt_pending
            .swap(false, Ordering::AcqRel);
        let async_pending = take_async_sigusr2_flag();
        if !kick_pending && !async_pending {
            return None;
        }
        let mut sregs = KvmSregs::default();
        // SAFETY: `self.vcpu_fd_raw()` is a valid KVM vCPU and `sregs` is a writable stack output.
        let src = unsafe { ioctl(self.vcpu_fd_raw(), KVM_GET_SREGS, &mut sregs as *mut KvmSregs) };
        if src < 0 || (sregs.cs.selector & 3) != 3 {
            // Interrupted while in Ring-0 trampoline (will exit via `KVM_EXIT_IO` immediately).
            return None;
        }
        let mut regs = KvmRegs::default();
        // SAFETY: `self.vcpu_fd_raw()` is a valid KVM vCPU and `regs` is a writable stack output.
        let rrc = unsafe { ioctl(self.vcpu_fd_raw(), KVM_GET_REGS, &mut regs as *mut KvmRegs) };
        if rrc < 0 {
            return None;
        }
        self.last_regs = regs;
        // Restore Ring-0 `self.sregs` before the next trampoline entry (`enter_ring3_with_regs`
        // or `resume_from_sigreturn`) so `CS=0x08` invariant holds across all `VmExit` variants.
        self.sregs_dirty = true;
        Some(VmExit::Interrupt(to_guest_regs(&regs)))
    }

    /// Duplicate this VM's already-open `/dev/kvm` file descriptor and create a fresh
    /// child `KvmVm` without reopening `/dev/kvm` (so `fork()` succeeds inside Landlock).
    pub fn fork_child_vm(&self, config: KvmConfig) -> Result<KvmVm, KvmError> {
        // SAFETY: `self.shared.kvm_fd.0` is a valid open `/dev/kvm` fd.
        let dup_raw = unsafe { fcntl(self.shared.kvm_fd.0, F_DUPFD_CLOEXEC, 0i32) };
        if dup_raw < 0 {
            return Err(KvmError::OpenKvmFailed(last_errno()));
        }
        KvmVm::from_kvm_fd(OwnedFd(dup_raw), config)
    }

    /// Fast copy-on-write child `KvmVm` creation immediately after host `fork()`.
    ///
    /// Reuses the child process's already-COW-inherited `ram`, `pt_ext`, `ro_shared`,
    /// and `sparse_region` mappings (which already contain all supervisor tables,
    /// guest page tables, and user pages) in a fresh KVM VM file descriptor, avoiding
    /// O(mapped_pages) heap snapshotting, reallocation, and page-table reconstruction.
    pub fn fork_child_vm_cow(&self) -> Result<KvmVm, KvmError> {
        // SAFETY: `self.shared.kvm_fd.0` is a valid open `/dev/kvm` fd.
        let dup_raw = unsafe { fcntl(self.shared.kvm_fd.0, F_DUPFD_CLOEXEC, 0i32) };
        if dup_raw < 0 {
            return Err(KvmError::OpenKvmFailed(last_errno()));
        }
        let kvm_fd = OwnedFd(dup_raw);

        // SAFETY: `KVM_CREATE_VM` creates a new VM fd bound to this forked child's `mm`.
        let vm_raw = unsafe { ioctl(kvm_fd.0, KVM_CREATE_VM, 0u64) };
        if vm_raw < 0 {
            return Err(KvmError::IoctlFailed {
                op: "KVM_CREATE_VM",
                errno: last_errno(),
            });
        }
        let vm_fd = OwnedFd(vm_raw);

        let ram = Arc::clone(&self.shared.ram);
        let pt_ext = Arc::clone(&self.shared.pt_ext);
        let ro_shared = self.shared.ro_shared.as_ref().map(Arc::clone);

        let mem_slot0 = KvmUserspaceMemoryRegion {
            slot: 0,
            flags: 0,
            guest_phys_addr: 0,
            memory_size: ram.region.len as u64,
            userspace_addr: ram.region.ptr as u64,
        };
        // SAFETY: `ram` is kept alive in `KvmVmShared` and dropped after `vm_fd`.
        let rc = unsafe {
            ioctl(
                vm_fd.0,
                KVM_SET_USER_MEMORY_REGION,
                &mem_slot0 as *const KvmUserspaceMemoryRegion,
            )
        };
        if rc < 0 {
            return Err(KvmError::IoctlFailed {
                op: "KVM_SET_USER_MEMORY_REGION(slot0_cow)",
                errno: last_errno(),
            });
        }

        if let Some(ref ro) = ro_shared {
            let mem_slot1 = KvmUserspaceMemoryRegion {
                slot: 1,
                flags: KVM_MEM_READONLY,
                guest_phys_addr: RO_SHARED_GPA,
                memory_size: ro.len as u64,
                userspace_addr: ro.ptr as u64,
            };
            // SAFETY: `ro` is read-only and kept alive in `KvmVmShared` until after `vm_fd` closes.
            let rc = unsafe {
                ioctl(
                    vm_fd.0,
                    KVM_SET_USER_MEMORY_REGION,
                    &mem_slot1 as *const KvmUserspaceMemoryRegion,
                )
            };
            if rc < 0 {
                return Err(KvmError::IoctlFailed {
                    op: "KVM_SET_USER_MEMORY_REGION(slot1_ro_cow)",
                    errno: last_errno(),
                });
            }
        }

        let mem_slot2 = KvmUserspaceMemoryRegion {
            slot: 2,
            flags: 0,
            guest_phys_addr: PT_EXT_GPA,
            memory_size: pt_ext.len as u64,
            userspace_addr: pt_ext.ptr as u64,
        };
        // SAFETY: `pt_ext` is kept alive in `KvmVmShared` and dropped after `vm_fd`.
        let rc = unsafe {
            ioctl(
                vm_fd.0,
                KVM_SET_USER_MEMORY_REGION,
                &mem_slot2 as *const KvmUserspaceMemoryRegion,
            )
        };
        if rc < 0 {
            return Err(KvmError::IoctlFailed {
                op: "KVM_SET_USER_MEMORY_REGION(slot2_pt_ext_cow)",
                errno: last_errno(),
            });
        }

        let pt_state_cloned = self.shared.pt_state.read().unwrap().clone();

        let need_sparse_slot = pt_state_cloned.sparse_next_pa > SPARSE_POOL_GPA
            || !pt_state_cloned.sparse_va_to_pa.is_empty();
        if need_sparse_slot {
            let mem_slot3 = KvmUserspaceMemoryRegion {
                slot: 3,
                flags: 0,
                guest_phys_addr: SPARSE_POOL_GPA,
                memory_size: ram.sparse_region.len as u64,
                userspace_addr: ram.sparse_region.ptr as u64,
            };
            // SAFETY: `ram.sparse_region` is kept alive in `KvmVmShared` and dropped after `vm_fd`.
            let rc = unsafe {
                ioctl(
                    vm_fd.0,
                    KVM_SET_USER_MEMORY_REGION,
                    &mem_slot3 as *const KvmUserspaceMemoryRegion,
                )
            };
            if rc < 0 {
                return Err(KvmError::IoctlFailed {
                    op: "KVM_SET_USER_MEMORY_REGION(slot3_sparse_cow)",
                    errno: last_errno(),
                });
            }
        }

        // Clear any stale parent thread TIDs from the forked child's private futex kicker.
        ram.futex_kicker.waiter_tids.lock().unwrap().clear();

        let vvar_cloned = *self.shared.vvar.lock().unwrap();

        let shared = Arc::new(KvmVmShared {
            idle_vcpus: Mutex::new(Vec::new()),
            vm_fd,
            ram,
            pt_ext,
            ro_shared,
            sparse_slot_registered: AtomicBool::new(need_sparse_slot),
            kvm_fd,
            pt_state: RwLock::new(pt_state_cloned),
            pt_generation: AtomicU64::new(self.shared.pt_generation.load(Ordering::Acquire)),
            pml4_gpa: self.shared.pml4_gpa,
            vcpu_mmap_size: self.shared.vcpu_mmap_size,
            sync_regs_enabled: self.shared.sync_regs_enabled,
            xsave_supported: self.shared.xsave_supported,
            debugregs_supported: self.shared.debugregs_supported,
            vcpu_events_supported: self.shared.vcpu_events_supported,
            mp_state_supported: self.shared.mp_state_supported,
            entry_trampoline_gpa: self.shared.entry_trampoline_gpa,
            iret_trampoline_gpa: self.shared.iret_trampoline_gpa,
            lstar: self.shared.lstar,
            cpuid: self.shared.cpuid,
            xcr0_mask: self.shared.xcr0_mask,
            cached_tsc_khz: AtomicU64::new(self.shared.cached_tsc_khz.load(Ordering::Acquire)),
            next_vcpu_id: AtomicU32::new(0),
            vvar: Mutex::new(vvar_cloned),
        });

        let vcpu0 = shared.create_vcpu_with_fs_base(self.sregs.fs.base)?;
        Ok(KvmVm { vcpu0 })
    }

    fn check_guest_pages(&self, addr: u64, len: usize, write: bool) -> Result<(), MemoryError> {
        if addr < USER_MIN_ADDR {
            return Err(MemoryError::OutOfBounds { addr, len });
        }
        let end = addr
            .checked_add(len as u64)
            .ok_or(MemoryError::OutOfBounds { addr, len })?;
        let is_low = end <= self.shared.ram.len() as u64;
        let is_sparse = addr >= SPARSE_VA_MIN && end <= SPARSE_VA_TOP;
        if !is_low && !is_sparse {
            return Err(MemoryError::OutOfBounds { addr, len });
        }
        let st = self.shared.pt_state.read().unwrap();
        // SAFETY: Holding `pt_state` read lock prevents concurrent supervisor page-table writes.
        let sup = unsafe { self.shared.ram.supervisor_slice() };
        // SAFETY: Holding `pt_state` read lock prevents concurrent overflow PT pool writes.
        let pt_ext = unsafe { self.shared.pt_ext_slice() };
        let mut page = addr & !(PAGE_SIZE - 1);
        while page < end {
            match st.pt.lookup_page_ext(sup, pt_ext, page) {
                Some(p) => {
                    if write && !p.write {
                        return Err(MemoryError::ReadOnly { addr: page });
                    }
                    if !write && !p.read {
                        return Err(MemoryError::OutOfBounds { addr: page, len });
                    }
                }
                None => return Err(MemoryError::OutOfBounds { addr: page, len }),
            }
            page = page.saturating_add(PAGE_SIZE);
        }
        Ok(())
    }

    fn read_raw_u64(&self, addr: u64) -> Option<u64> {
        let off = addr as usize;
        if addr < USER_MIN_ADDR {
            let _guard = self.shared.pt_state.read().unwrap();
            // SAFETY: Holding `pt_state` read lock prevents concurrent supervisor RAM writes.
            let sup = unsafe { self.shared.ram.supervisor_slice() };
            if off.checked_add(8)? <= sup.len() {
                return Some(u64::from_le_bytes(sup[off..off + 8].try_into().ok()?));
            }
            return None;
        }
        let mut buf = [0u8; 8];
        self.shared.ram.read_bytes(addr, &mut buf).ok()?;
        Some(u64::from_le_bytes(buf))
    }
}

impl GuestMemory for KvmVcpu {
    fn ram_size(&self) -> u64 {
        self.shared.ram.len() as u64
    }

    fn supports_sparse_va(&self) -> bool {
        self.shared.ram.sparse_len() > 0
    }

    fn shared_memory(&self) -> Option<Arc<dyn SharedGuestMemory>> {
        Some(Arc::clone(&self.shared.ram) as Arc<dyn SharedGuestMemory>)
    }

    fn read_bytes(&self, addr: u64, buf: &mut [u8]) -> Result<(), MemoryError> {
        if buf.is_empty() {
            return Ok(());
        }
        if let Some(ref ro) = self.shared.ro_shared {
            if addr >= RO_SHARED_GPA && addr < RO_SHARED_GPA + ro.len as u64 {
                let rel = (addr - RO_SHARED_GPA) as usize;
                let end = rel
                    .checked_add(buf.len())
                    .ok_or(MemoryError::OutOfBounds { addr, len: buf.len() })?;
                if end > ro.len {
                    return Err(MemoryError::OutOfBounds { addr, len: buf.len() });
                }
                buf.copy_from_slice(&ro.as_slice()[rel..end]);
                return Ok(());
            }
        }
        self.check_guest_pages(addr, buf.len(), false)?;
        self.shared.ram.read_bytes(addr, buf)
    }

    fn write_bytes(&mut self, addr: u64, data: &[u8]) -> Result<(), MemoryError> {
        if data.is_empty() {
            return Ok(());
        }
        if let Some(ref ro) = self.shared.ro_shared {
            if addr >= RO_SHARED_GPA && addr < RO_SHARED_GPA + ro.len as u64 {
                return Err(MemoryError::ReadOnly { addr });
            }
        }
        self.check_guest_pages(addr, data.len(), true)?;
        self.shared.ram.write_bytes(addr, data)
    }

    fn map_pages(&mut self, addr: u64, len: u64, perms: PagePerms) -> Result<(), MemoryError> {
        if (addr & 0xFFF) != 0 || (len & 0xFFF) != 0 {
            return Err(MemoryError::Unaligned { addr });
        }
        let end = addr.checked_add(len).ok_or(MemoryError::OutOfBounds {
            addr,
            len: len as usize,
        })?;
        let is_low = addr >= USER_MIN_ADDR && end <= self.shared.ram.len() as u64;
        let is_sparse = addr >= SPARSE_VA_MIN && end <= SPARSE_VA_TOP;
        if !is_low && !is_sparse {
            return Err(MemoryError::OutOfBounds {
                addr,
                len: len as usize,
            });
        }
        if len == 0 {
            return Ok(());
        }
        if !perms.read && !perms.write && !perms.exec {
            return self.unmap_pages(addr, len);
        }
        let mut needs_tlb_flush = false;
        {
            let mut st = self.shared.pt_state.write().unwrap();
            // SAFETY: Holding `pt_state` mutex serializes all overflow PT writes.
            let pt_ext = unsafe { self.shared.pt_ext_slice_mut() };
            if is_low {
                // SAFETY: Holding `pt_state` mutex serializes all supervisor RAM writes.
                unsafe {
                    self.shared
                        .ram
                        .with_supervisor_mut(|sup| -> Result<(), MemoryError> {
                            let mut cur = addr;
                            while cur < end {
                                if st.pt.map_page_check_tlb_ext(sup, pt_ext, cur, cur, perms)? {
                                    needs_tlb_flush = true;
                                }
                                cur += PAGE_SIZE;
                            }
                            Ok(())
                        })?;
                }
                st.record_range(addr, end);
            } else {
                self.shared.ensure_sparse_slot()?;
                // Allocate on-demand physical frames from slot 3 for newly committed sparse pages.
                let mut newly_added: Vec<(u64, u64)> = Vec::new();
                // SAFETY: Holding `pt_state` mutex serializes all supervisor RAM writes.
                let map_res = unsafe {
                    self.shared
                        .ram
                        .with_supervisor_mut(|sup| -> Result<(), MemoryError> {
                            let mut cur = addr;
                            while cur < end {
                                let pa = if let Some(&existing) = st.sparse_va_to_pa.get(&cur) {
                                    existing
                                } else {
                                    let frame = st.alloc_sparse_frame().ok_or(
                                        MemoryError::OutOfBounds {
                                            addr: cur,
                                            len: PAGE_SIZE as usize,
                                        },
                                    )?;
                                    st.sparse_va_to_pa.insert(cur, frame);
                                    newly_added.push((cur, frame));
                                    frame
                                };
                                if st.pt.map_page_check_tlb_ext(sup, pt_ext, cur, pa, perms)? {
                                    needs_tlb_flush = true;
                                }
                                cur += PAGE_SIZE;
                            }
                            Ok(())
                        })
                };
                if let Err(err) = map_res {
                    // Roll back frames allocated during this failing call so no physical frames leak.
                    for (va, pa) in newly_added {
                        st.sparse_va_to_pa.remove(&va);
                        self.shared.ram.reclaim_sparse_frame(pa);
                        st.sparse_free_frames.push(pa);
                    }
                    return Err(err);
                }
                if !newly_added.is_empty() {
                    let mut smap = self.shared.ram.sparse_map.write().unwrap();
                    for (va, pa) in newly_added {
                        smap.insert(va, pa);
                    }
                }
            }
        }
        if needs_tlb_flush {
            let next_gen = self.shared.pt_generation.fetch_add(1, Ordering::Release) + 1;
            self.seen_pt_generation = next_gen;
            self.sregs_dirty = true;
        }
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
        let is_low = addr >= USER_MIN_ADDR && end <= self.shared.ram.len() as u64;
        let is_sparse = addr >= SPARSE_VA_MIN && end <= SPARSE_VA_TOP;
        if !is_low && !is_sparse {
            return Err(MemoryError::OutOfBounds {
                addr,
                len: len as usize,
            });
        }
        if len == 0 {
            return Ok(());
        }
        if is_low {
            {
                let mut st = self.shared.pt_state.write().unwrap();
                // SAFETY: Holding `pt_state` mutex serializes all overflow PT writes.
                let pt_ext = unsafe { self.shared.pt_ext_slice_mut() };
                // SAFETY: Holding `pt_state` mutex serializes all supervisor RAM writes.
                unsafe {
                    self.shared
                        .ram
                        .with_supervisor_mut(|sup| -> Result<(), MemoryError> {
                            let mut cur = addr;
                            while cur < end {
                                st.pt.unmap_page_ext(sup, pt_ext, cur)?;
                                cur += PAGE_SIZE;
                            }
                            Ok(())
                        })?;
                }
                st.remove_range(addr, end);
                let shared_cuts = st.take_overlapping_shared(addr, end);
                for (cs, ce) in shared_cuts {
                    let _ = self.shared.ram.restore_anon_overlay(cs, ce - cs);
                }
                let _ = self.shared.ram.reclaim_anon_range(addr, end - addr);
            }
            let next_gen = self.shared.pt_generation.fetch_add(1, Ordering::Release) + 1;
            self.seen_pt_generation = next_gen;
            self.sregs_dirty = true;
            return Ok(());
        }
        // Sparse 48-bit VA unmap: O(log N + K) where K = backed pages in [addr, end).
        // Untouched 32 GiB `PROT_NONE` reservations allocate zero frames and unmap in ~1 us!
        let mut flushed = false;
        {
            let mut st = self.shared.pt_state.write().unwrap();
            let backed: Vec<(u64, u64)> = st
                .sparse_va_to_pa
                .range(addr..end)
                .map(|(&va, &pa)| (va, pa))
                .collect();
            if !backed.is_empty() {
                // SAFETY: Holding `pt_state` mutex serializes all overflow PT writes.
                let pt_ext = unsafe { self.shared.pt_ext_slice_mut() };
                // SAFETY: Holding `pt_state` mutex serializes all supervisor RAM writes.
                unsafe {
                    self.shared
                        .ram
                        .with_supervisor_mut(|sup| -> Result<(), MemoryError> {
                            for &(va, _) in &backed {
                                if st.pt.unmap_page_check_tlb_ext(sup, pt_ext, va)? {
                                    flushed = true;
                                }
                            }
                            Ok(())
                        })?;
                }
                let mut smap = self.shared.ram.sparse_map.write().unwrap();
                for (va, pa) in backed {
                    st.sparse_va_to_pa.remove(&va);
                    smap.remove(&va);
                    if st.sparse_shared_vas.remove(&va) {
                        self.shared.ram.restore_anon_sparse_pa(pa, PAGE_SIZE);
                    } else {
                        self.shared.ram.reclaim_sparse_frame(pa);
                    }
                    st.sparse_free_frames.push(pa);
                }
            }
        }
        if flushed {
            let next_gen = self.shared.pt_generation.fetch_add(1, Ordering::Release) + 1;
            self.seen_pt_generation = next_gen;
            self.sregs_dirty = true;
        }
        Ok(())
    }

    fn protect_none_pages(&mut self, addr: u64, len: u64) -> Result<(), MemoryError> {
        if (addr & 0xFFF) != 0 || (len & 0xFFF) != 0 {
            return Err(MemoryError::Unaligned { addr });
        }
        let end = addr.checked_add(len).ok_or(MemoryError::OutOfBounds {
            addr,
            len: len as usize,
        })?;
        let is_low = addr >= USER_MIN_ADDR && end <= self.shared.ram.len() as u64;
        let is_sparse = addr >= SPARSE_VA_MIN && end <= SPARSE_VA_TOP;
        if !is_low && !is_sparse {
            return Err(MemoryError::OutOfBounds {
                addr,
                len: len as usize,
            });
        }
        if len == 0 {
            return Ok(());
        }
        let mut flushed = false;
        if is_low {
            {
                let mut st = self.shared.pt_state.write().unwrap();
                // SAFETY: Holding `pt_state` write lock serializes all overflow PT writes.
                let pt_ext = unsafe { self.shared.pt_ext_slice_mut() };
                // SAFETY: Holding `pt_state` write lock serializes all supervisor RAM writes.
                unsafe {
                    self.shared
                        .ram
                        .with_supervisor_mut(|sup| -> Result<(), MemoryError> {
                            let mut cur = addr;
                            while cur < end {
                                if st.pt.unmap_page_check_tlb_ext(sup, pt_ext, cur)? {
                                    flushed = true;
                                }
                                cur += PAGE_SIZE;
                            }
                            Ok(())
                        })?;
                }
            }
        } else {
            let mut st = self.shared.pt_state.write().unwrap();
            let backed: Vec<u64> = st.sparse_va_to_pa.range(addr..end).map(|(&va, _)| va).collect();
            if !backed.is_empty() {
                // SAFETY: Holding `pt_state` write lock serializes all overflow PT writes.
                let pt_ext = unsafe { self.shared.pt_ext_slice_mut() };
                // SAFETY: Holding `pt_state` write lock serializes all supervisor RAM writes.
                unsafe {
                    self.shared
                        .ram
                        .with_supervisor_mut(|sup| -> Result<(), MemoryError> {
                            for va in backed {
                                if st.pt.unmap_page_check_tlb_ext(sup, pt_ext, va)? {
                                    flushed = true;
                                }
                            }
                            Ok(())
                        })?;
                }
            }
        }
        if flushed {
            let next_gen = self.shared.pt_generation.fetch_add(1, Ordering::Release) + 1;
            self.seen_pt_generation = next_gen;
            self.sregs_dirty = true;
        }
        Ok(())
    }

    fn map_shared_file(
        &mut self,
        addr: u64,
        len: u64,
        raw_fd: i32,
        file_offset: u64,
        writable: bool,
    ) -> Result<bool, MemoryError> {
        if addr >= SPARSE_VA_MIN {
            if (addr & 0xFFF) != 0 || (len & 0xFFF) != 0 || (file_offset & 0xFFF) != 0 {
                return Err(MemoryError::Unaligned { addr });
            }
            let end = addr.checked_add(len).ok_or(MemoryError::OutOfBounds {
                addr,
                len: len as usize,
            })?;
            if end > SPARSE_VA_TOP {
                return Err(MemoryError::OutOfBounds {
                    addr,
                    len: len as usize,
                });
            }
            if len == 0 || raw_fd < 0 {
                return Ok(false);
            }
            let page_count = len / PAGE_SIZE;
            let mut st = self.shared.pt_state.write().unwrap();
            self.shared.ensure_sparse_slot()?;
            let Some(base_pa) = st.alloc_contiguous_sparse_frames(page_count) else {
                return Ok(false);
            };
            let map_res = self
                .shared
                .ram
                .map_shared_file_sparse_pa(base_pa, len, raw_fd, file_offset, writable);
            match map_res {
                Ok(true) => {}
                Ok(false) => {
                    // Roll back the contiguous bump allocation since no frames were committed.
                    if st.sparse_next_pa == base_pa.saturating_add(len) {
                        st.sparse_next_pa = base_pa;
                    }
                    return Ok(false);
                }
                Err(e) => {
                    if st.sparse_next_pa == base_pa.saturating_add(len) {
                        st.sparse_next_pa = base_pa;
                    }
                    return Err(e);
                }
            }
            let mut smap = self.shared.ram.sparse_map.write().unwrap();
            let mut cur_va = addr;
            let mut cur_pa = base_pa;
            while cur_va < end {
                if let Some(old_pa) = st.sparse_va_to_pa.insert(cur_va, cur_pa) {
                    if st.sparse_shared_vas.remove(&cur_va) {
                        self.shared.ram.restore_anon_sparse_pa(old_pa, PAGE_SIZE);
                    } else {
                        self.shared.ram.reclaim_sparse_frame(old_pa);
                    }
                    st.sparse_free_frames.push(old_pa);
                }
                st.sparse_shared_vas.insert(cur_va);
                smap.insert(cur_va, cur_pa);
                cur_va += PAGE_SIZE;
                cur_pa += PAGE_SIZE;
            }
            let next_gen = self.shared.pt_generation.fetch_add(1, Ordering::Release) + 1;
            self.seen_pt_generation = next_gen;
            self.sregs_dirty = true;
            return Ok(true);
        }
        let ok = self
            .shared
            .ram
            .map_shared_file_overlay(addr, len, raw_fd, file_offset, writable)?;
        if ok {
            let mut st = self.shared.pt_state.write().unwrap();
            st.record_shared_range(addr, addr.saturating_add(len));
            let next_gen = self.shared.pt_generation.fetch_add(1, Ordering::Release) + 1;
            self.seen_pt_generation = next_gen;
            self.sregs_dirty = true;
        }
        Ok(ok)
    }

    fn map_private_file(
        &mut self,
        addr: u64,
        len: u64,
        raw_fd: i32,
        file_offset: u64,
    ) -> Result<bool, MemoryError> {
        if addr >= SPARSE_VA_MIN {
            return Ok(false);
        }
        let ok = self
            .shared
            .ram
            .map_private_file_overlay(addr, len, raw_fd, file_offset)?;
        if ok {
            let mut st = self.shared.pt_state.write().unwrap();
            st.record_shared_range(addr, addr.saturating_add(len));
        }
        Ok(ok)
    }

    fn unmap_shared_file(&mut self, addr: u64, len: u64) -> Result<(), MemoryError> {
        if len == 0 {
            return Ok(());
        }
        let end = addr.checked_add(len).ok_or(MemoryError::OutOfBounds {
            addr,
            len: len as usize,
        })?;
        if addr >= SPARSE_VA_MIN {
            if end > SPARSE_VA_TOP {
                return Err(MemoryError::OutOfBounds {
                    addr,
                    len: len as usize,
                });
            }
            let mut st = self.shared.pt_state.write().unwrap();
            let shared_vas: Vec<u64> = st
                .sparse_shared_vas
                .range(addr..end)
                .copied()
                .collect();
            for va in shared_vas {
                st.sparse_shared_vas.remove(&va);
                if let Some(&pa) = st.sparse_va_to_pa.get(&va) {
                    self.shared.ram.restore_anon_sparse_pa(pa, PAGE_SIZE);
                }
            }
            return Ok(());
        }
        if addr < USER_MIN_ADDR || end > self.shared.ram.len() as u64 {
            return Err(MemoryError::OutOfBounds {
                addr,
                len: len as usize,
            });
        }
        let cuts = {
            let mut st = self.shared.pt_state.write().unwrap();
            st.take_overlapping_shared(addr, end)
        };
        for (cs, ce) in cuts {
            self.shared.ram.restore_anon_overlay(cs, ce - cs)?;
        }
        Ok(())
    }

    fn reclaim_anon_pages(&mut self, addr: u64, len: u64) -> Result<(), MemoryError> {
        if len == 0 {
            return Ok(());
        }
        if addr >= SPARSE_VA_MIN {
            let end = addr.checked_add(len).ok_or(MemoryError::OutOfBounds {
                addr,
                len: len as usize,
            })?;
            if end > SPARSE_VA_TOP {
                return Err(MemoryError::OutOfBounds {
                    addr,
                    len: len as usize,
                });
            }
            let page_start = (addr + PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
            let page_end = end & !(PAGE_SIZE - 1);
            let mut st = self.shared.pt_state.write().unwrap();
            // Zero any partial unaligned head/tail sub-page ranges.
            if addr < page_start {
                let pva = addr & !(PAGE_SIZE - 1);
                if let Some(&pa) = st.sparse_va_to_pa.get(&pva) {
                    let head_off = (addr - pva) as usize;
                    let zlen = (page_start.min(end) - addr) as usize;
                    let zeros = [0u8; PAGE_SIZE as usize];
                    let _ = self
                        .shared
                        .ram
                        .write_sparse_pa(pa + head_off as u64, &zeros[..zlen]);
                }
            }
            if page_start < page_end {
                let backed: Vec<(u64, u64)> = st
                    .sparse_va_to_pa
                    .range(page_start..page_end)
                    .map(|(&va, &pa)| (va, pa))
                    .collect();
                let mut run_start = 0u64;
                let mut run_len = 0u64;
                for (va, pa) in backed {
                    if st.sparse_shared_vas.remove(&va) {
                        if run_len > 0 {
                            self.shared.ram.reclaim_sparse_range(run_start, run_len);
                            run_len = 0;
                        }
                        self.shared.ram.restore_anon_sparse_pa(pa, PAGE_SIZE);
                    } else if run_len > 0 && run_start.saturating_add(run_len) == pa {
                        run_len = run_len.saturating_add(PAGE_SIZE);
                    } else {
                        if run_len > 0 {
                            self.shared.ram.reclaim_sparse_range(run_start, run_len);
                        }
                        run_start = pa;
                        run_len = PAGE_SIZE;
                    }
                }
                if run_len > 0 {
                    self.shared.ram.reclaim_sparse_range(run_start, run_len);
                }
            }
            if page_end < end && page_end >= page_start {
                if let Some(&pa) = st.sparse_va_to_pa.get(&page_end) {
                    let zlen = (end - page_end) as usize;
                    let zeros = [0u8; PAGE_SIZE as usize];
                    let _ = self.shared.ram.write_sparse_pa(pa, &zeros[..zlen]);
                }
            }
            return Ok(());
        }
        let end = addr.checked_add(len).ok_or(MemoryError::OutOfBounds {
            addr,
            len: len as usize,
        })?;
        if addr < USER_MIN_ADDR || end > self.shared.ram.len() as u64 {
            return Err(MemoryError::OutOfBounds {
                addr,
                len: len as usize,
            });
        }
        let cuts = {
            let mut st = self.shared.pt_state.write().unwrap();
            st.take_overlapping_shared(addr, end)
        };
        for (cs, ce) in cuts {
            self.shared.ram.restore_anon_overlay(cs, ce - cs)?;
        }
        self.shared.ram.reclaim_anon_range(addr, len)
    }

    fn set_fs_base(&mut self, base: u64) -> Result<(), MemoryError> {
        self.sregs.fs.base = base;
        self.sregs_dirty = true;
        Ok(())
    }

    fn fs_base(&self) -> u64 {
        self.sregs.fs.base
    }

    fn read_vvar_clock(&self, clk_id: i32) -> Option<(i64, i64)> {
        let vvar = (*self.shared.vvar.lock().unwrap())?;
        if (vvar.flags & VVAR_FLAG_TSC_VALID) == 0 {
            return None;
        }
        let (base_sec, base_nsec) = match clk_id {
            0 | 5 => (vvar.real_sec, vvar.real_nsec),
            1 | 4 | 6 | 7 => (vvar.mono_sec, vvar.mono_nsec),
            _ => return None,
        };
        let tsc = self.read_guest_tsc()?;
        let delta_tsc = tsc.saturating_sub(vvar.base_tsc);
        let delta_ns =
            ((u128::from(delta_tsc) * u128::from(vvar.tsc_mult)) >> vvar.tsc_shift) as u64;
        let total_ns = (base_nsec.max(0) as u64).saturating_add(delta_ns);
        let sec = base_sec.saturating_add((total_ns / 1_000_000_000) as i64);
        let nsec = (total_ns % 1_000_000_000) as i64;
        Some((sec, nsec))
    }
}

impl HypervisorVcpu for KvmVcpu {
    fn arch(&self) -> Arch {
        Arch::X86_64
    }

    fn vcpu_id(&self) -> u32 {
        self.vcpu_id
    }

    fn enter_user(&mut self, entry_pc: u64, initial_sp: u64) -> Result<(), String> {
        self.enter_ring3(entry_pc, initial_sp)
            .map_err(|e| e.to_string())
    }

    fn enter_user_with_regs(&mut self, regs: &VcpuRegs) -> Result<(), String> {
        match regs {
            VcpuRegs::X86_64(r) => self.enter_ring3_with_regs(r).map_err(|e| e.to_string()),
            VcpuRegs::Aarch64(_) => Err("KvmVcpu requires x86_64 VcpuRegs".to_string()),
        }
    }

    fn run_until_exit(&mut self) -> Result<HypervisorExit, String> {
        match KvmVcpu::run_until_exit(self).map_err(|e| e.to_string())? {
            VmExit::Syscall(r) => Ok(HypervisorExit::Syscall(VcpuRegs::X86_64(r))),
            VmExit::GuestFault {
                vector,
                name,
                rip,
                cr2,
                error_code,
                ..
            } => Ok(HypervisorExit::GuestFault {
                vector,
                name,
                pc: rip,
                fault_addr: cr2,
                error_code,
            }),
            VmExit::Interrupt(r) => Ok(HypervisorExit::Interrupted(VcpuRegs::X86_64(r))),
            VmExit::Halted => Ok(HypervisorExit::Halted),
        }
    }

    fn complete_syscall(&mut self, ret: i64) -> Result<(), String> {
        KvmVcpu::complete_syscall(self, ret).map_err(|e| e.to_string())
    }

    fn set_tsc_sigsegv(&mut self, enabled: bool) {
        self.set_tsc_sigsegv_mode(enabled);
    }
}

/// Live x86_64 `/dev/kvm` micro-VM running Ring-3 user code with zero guest kernel.
/// Owns primary vCPU 0 and can spawn additional 1:1 hardware vCPUs via `spawn_vcpu()`.
pub struct KvmVm {
    vcpu0: KvmVcpu,
}

impl KvmVm {
    /// Open `/dev/kvm`, create a VM + vCPU 0, build supervisor/user 4-level page tables,
    /// install the Ring-0 `SYSCALL`/`SYSRETQ`/`IRETQ` trampoline, and configure long mode.
    pub fn new(config: KvmConfig) -> Result<Self, KvmError> {
        let dev_kvm = CString::new("/dev/kvm").unwrap();
        // SAFETY: `dev_kvm` is a NUL-terminated path literal.
        let kvm_raw = unsafe { open(dev_kvm.as_ptr(), O_RDWR | O_CLOEXEC) };
        if kvm_raw < 0 {
            return Err(KvmError::OpenKvmFailed(last_errno()));
        }
        Self::from_kvm_fd(OwnedFd(kvm_raw), config)
    }

    /// Create a fresh child `KvmVm` using this VM's already-open `/dev/kvm` fd so
    /// `fork()` works inside a Landlock-confined `--sandbox` without reopening `/dev/kvm`.
    pub fn fork_child_vm(&self, config: KvmConfig) -> Result<Self, KvmError> {
        self.vcpu0.fork_child_vm(config)
    }

    /// Fast copy-on-write child `KvmVm` creation immediately after host `fork()`.
    pub fn fork_child_vm_cow(&self) -> Result<Self, KvmError> {
        self.vcpu0.fork_child_vm_cow()
    }

    fn from_kvm_fd(kvm_fd: OwnedFd, config: KvmConfig) -> Result<Self, KvmError> {
        if config.ram_size < 8 * 1024 * 1024 || (config.ram_size & 0xFFF) != 0 {
            return Err(KvmError::InvalidConfig(
                "ram_size must be page-aligned and >= 8 MiB",
            ));
        }
        if config.ram_size > RO_SHARED_GPA {
            return Err(KvmError::InvalidConfig(
                "ram_size must be <= 16 GiB (below RO_SHARED_GPA)",
            ));
        }

        // SAFETY: `KVM_GET_API_VERSION` takes no pointer arguments.
        let api = unsafe { ioctl(kvm_fd.0, KVM_GET_API_VERSION, 0u64) };
        if api != KVM_API_VERSION {
            return Err(KvmError::UnsupportedApiVersion(api));
        }

        // SAFETY: `KVM_CHECK_EXTENSION` takes only a scalar capability ID.
        let sync_caps = unsafe { ioctl(kvm_fd.0, KVM_CHECK_EXTENSION, KVM_CAP_SYNC_REGS) };
        let sync_regs_enabled = sync_caps > 0 && ((sync_caps as u64) & KVM_SYNC_X86_REGS) != 0;
        // SAFETY: `KVM_CHECK_EXTENSION` takes only a scalar capability ID.
        let xcrs_supported = unsafe { ioctl(kvm_fd.0, KVM_CHECK_EXTENSION, KVM_CAP_XCRS) } > 0;
        // SAFETY: `KVM_CHECK_EXTENSION` takes only a scalar capability ID.
        let xsave_supported = unsafe { ioctl(kvm_fd.0, KVM_CHECK_EXTENSION, KVM_CAP_XSAVE) } > 0;
        // SAFETY: `KVM_CHECK_EXTENSION` takes only a scalar capability ID.
        let debugregs_supported =
            unsafe { ioctl(kvm_fd.0, KVM_CHECK_EXTENSION, KVM_CAP_DEBUGREGS) } > 0;
        // SAFETY: `KVM_CHECK_EXTENSION` takes only a scalar capability ID.
        let vcpu_events_supported =
            unsafe { ioctl(kvm_fd.0, KVM_CHECK_EXTENSION, KVM_CAP_VCPU_EVENTS) } > 0;
        // SAFETY: `KVM_CHECK_EXTENSION` takes only a scalar capability ID.
        let mp_state_supported =
            unsafe { ioctl(kvm_fd.0, KVM_CHECK_EXTENSION, KVM_CAP_MP_STATE) } > 0;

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
        // SAFETY: `KvmVmShared` field drop order closes `vm_fd` before unmapping `ram`.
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

        let ro_shared = if let Some(ref data) = config.ro_shared_region {
            if (data.len() as u64) > (PT_EXT_GPA - RO_SHARED_GPA) {
                return Err(KvmError::InvalidConfig(
                    "ro_shared_region exceeds slot 1 bounds (8 GiB max)",
                ));
            }
            let region = MmapRegion::alloc_readonly_copy(data)?;
            let mem_slot1 = KvmUserspaceMemoryRegion {
                slot: 1,
                flags: KVM_MEM_READONLY,
                guest_phys_addr: RO_SHARED_GPA,
                memory_size: region.len as u64,
                userspace_addr: region.ptr as u64,
            };
            // SAFETY: `region` is registered as `KVM_MEM_READONLY` and dropped after `vm_fd`.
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

        // Slot 2: Supervisor-only overflow page-table pool (`MAP_NORESERVE`, 0 RSS until touched).
        // Registered eagerly so live multi-vCPU hardware page-table walkers can never observe a
        // newly-spilled `PT_EXT_GPA` table pointer before slot 2 exists in KVM.
        let pt_ext = MmapRegion::alloc_anon_noreserve(PT_EXT_POOL_SIZE as usize)?;
        let mem_slot2 = KvmUserspaceMemoryRegion {
            slot: 2,
            flags: 0,
            guest_phys_addr: PT_EXT_GPA,
            memory_size: pt_ext.len as u64,
            userspace_addr: pt_ext.ptr as u64,
        };
        // SAFETY: `pt_ext` is owned by `KvmVmShared` and dropped after `vm_fd`.
        let rc = unsafe {
            ioctl(
                vm_fd.0,
                KVM_SET_USER_MEMORY_REGION,
                &mem_slot2 as *const KvmUserspaceMemoryRegion,
            )
        };
        if rc < 0 {
            return Err(KvmError::IoctlFailed {
                op: "KVM_SET_USER_MEMORY_REGION(slot2_pt_ext)",
                errno: last_errno(),
            });
        }

        // Slot 3: On-demand sparse 48-bit VA physical frame pool (`MAP_NORESERVE`, 0 RSS until touched;
        // KVM slot registered lazily on first sparse 48-bit allocation to avoid 2+ GiB KVM rmap
        // allocation/teardown overhead on fork-heavy workloads that never touch sparse VAs).
        let sparse_pool_size = config
            .ram_size
            .saturating_mul(8)
            .max(SPARSE_POOL_MIN_SIZE)
            .min(RO_SHARED_GPA);
        let sparse_region = MmapRegion::alloc_anon_noreserve(sparse_pool_size as usize)?;

        // SAFETY: `KVM_GET_VCPU_MMAP_SIZE` takes no pointer arguments.
        let mmap_size = unsafe { ioctl(kvm_fd.0, KVM_GET_VCPU_MMAP_SIZE, 0u64) };
        if mmap_size <= 0 {
            return Err(KvmError::IoctlFailed {
                op: "KVM_GET_VCPU_MMAP_SIZE",
                errno: last_errno(),
            });
        }

        static CACHED_CPUID: OnceLock<Option<(KvmCpuid2Fixed<128>, u64)>> = OnceLock::new();
        let (cpuid, xcr0_mask) = match *CACHED_CPUID.get_or_init(|| {
            let mut cpuid_buf = KvmCpuid2Fixed::<128> {
                nent: 128,
                padding: 0,
                entries: [kvm_sys::KvmCpuidEntry2::default(); 128],
            };
            // SAFETY: `cpuid_buf` has space for 128 entries matching `cpuid_buf.nent`.
            if unsafe {
                ioctl(
                    kvm_fd.0,
                    KVM_GET_SUPPORTED_CPUID,
                    &mut cpuid_buf as *mut KvmCpuid2Fixed<128>,
                )
            } == 0
            {
                let xcr0 = sanitize_cpuid(&mut cpuid_buf, xcrs_supported);
                Some((cpuid_buf, xcr0))
            } else {
                None
            }
        }) {
            Some((buf, xcr0)) => (Some(buf), xcr0),
            None => (None, 0),
        };

        // Write Ring-0 trampoline, GDT, TSS64, IDT, and supervisor page tables.
        let (tramp_bytes, tramp_layout) = trampoline_image();
        assert!(tramp_bytes.len() <= PAGE_SIZE as usize);
        let tramp_off = TRAMPOLINE_GPA as usize;
        ram.as_mut_slice()[tramp_off..tramp_off + tramp_bytes.len()].copy_from_slice(tramp_bytes);
        write_descriptor_tables(ram.as_mut_slice(), &tramp_layout)?;
        let mut pt =
            PageTableManager::init_with_ext_pool(ram.as_mut_slice(), PT_EXT_GPA, pt_ext.len as u64)?;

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

        let pml4_gpa = pt.pml4_gpa;
        let sparse_pool_end = SPARSE_POOL_GPA + sparse_region.len as u64;
        let shared = Arc::new(KvmVmShared {
            idle_vcpus: Mutex::new(Vec::new()),
            vm_fd,
            ram: Arc::new(SharedKvmRam {
                region: ram,
                sparse_region,
                sparse_map: RwLock::new(BTreeMap::new()),
                futex_kicker: Arc::new(SharedFutexKickState::new()),
            }),
            pt_ext: Arc::new(pt_ext),
            ro_shared: ro_shared.map(Arc::new),
            sparse_slot_registered: AtomicBool::new(false),
            kvm_fd,
            pt_state: RwLock::new(PageTableState {
                pt,
                mapped_user_ranges: BTreeMap::new(),
                shared_file_ranges: BTreeMap::new(),
                sparse_va_to_pa: BTreeMap::new(),
                sparse_shared_vas: BTreeSet::new(),
                sparse_next_pa: SPARSE_POOL_GPA,
                sparse_pool_end,
                sparse_free_frames: Vec::new(),
            }),
            pt_generation: AtomicU64::new(0),
            pml4_gpa,
            vcpu_mmap_size: mmap_size as usize,
            sync_regs_enabled,
            xsave_supported,
            debugregs_supported,
            vcpu_events_supported,
            mp_state_supported,
            entry_trampoline_gpa: TRAMPOLINE_GPA + tramp_layout.entry_to_ring3_off,
            iret_trampoline_gpa: TRAMPOLINE_GPA + tramp_layout.iret_to_ring3_off,
            lstar: TRAMPOLINE_GPA + tramp_layout.syscall_handler_off,
            cpuid,
            xcr0_mask,
            cached_tsc_khz: AtomicU64::new(0),
            next_vcpu_id: AtomicU32::new(0),
            vvar: Mutex::new(None),
        });

        let vcpu0 = shared.create_vcpu()?;
        Ok(Self { vcpu0 })
    }

    pub fn vcpu0(&self) -> &KvmVcpu {
        &self.vcpu0
    }

    pub fn vcpu0_mut(&mut self) -> &mut KvmVcpu {
        &mut self.vcpu0
    }

    pub fn kicker(&self) -> KvmVcpuKicker {
        self.vcpu0.kicker()
    }

    /// Spawn a new hardware vCPU sharing this VM's guest RAM and 4-level W^X page tables.
    pub fn spawn_vcpu(&self) -> Result<KvmVcpu, KvmError> {
        self.vcpu0.spawn_vcpu()
    }

    pub fn sync_regs_enabled(&self) -> bool {
        self.vcpu0.sync_regs_enabled()
    }

    pub fn reset(&mut self) -> Result<(), KvmError> {
        self.vcpu0.reset()
    }

    pub fn ro_shared_addr(&self) -> Option<(u64, u64)> {
        self.vcpu0.ro_shared_addr()
    }

    pub fn ro_shared_copy(&self) -> Option<Vec<u8>> {
        self.vcpu0.ro_shared_copy()
    }

    pub fn tsc_khz(&self) -> u64 {
        self.vcpu0.tsc_khz()
    }

    pub fn read_guest_tsc(&self) -> Option<u64> {
        self.vcpu0.read_guest_tsc()
    }

    pub fn populate_vvar(
        &mut self,
        vvar_addr: u64,
        pid: u32,
        tid: u32,
    ) -> Result<VvarData, KvmError> {
        self.vcpu0.populate_vvar(vvar_addr, pid, tid)
    }

    pub fn mark_vvar_multithreaded(&self, vvar_addr: u64) {
        self.vcpu0.mark_vvar_multithreaded(vvar_addr);
    }

    pub fn set_tsc_sigsegv_mode(&mut self, enabled: bool) {
        self.vcpu0.set_tsc_sigsegv_mode(enabled);
    }

    pub fn set_vvar_tsc_valid(&self, vvar_addr: u64, enabled: bool) {
        self.vcpu0.set_vvar_tsc_valid(vvar_addr, enabled);
    }

    pub fn with_pt_locked<R>(&self, f: impl FnOnce() -> R) -> R {
        self.vcpu0.with_pt_locked(f)
    }

    pub fn snapshot_user_memory(&self) -> VmMemorySnapshot {
        self.vcpu0.snapshot_user_memory()
    }

    pub fn restore_user_memory(&mut self, snap: &VmMemorySnapshot) -> Result<(), KvmError> {
        self.vcpu0.restore_user_memory(snap)
    }

    pub fn enter_ring3_with_regs(&mut self, guest_regs: &GuestRegs) -> Result<(), KvmError> {
        self.vcpu0.enter_ring3_with_regs(guest_regs)
    }

    pub fn resume_from_sigreturn(&mut self, restored: &GuestRegs) -> Result<(), KvmError> {
        self.vcpu0.resume_from_sigreturn(restored)
    }

    pub fn enter_ring3(&mut self, entry_rip: u64, initial_rsp: u64) -> Result<(), KvmError> {
        self.vcpu0.enter_ring3(entry_rip, initial_rsp)
    }

    pub fn complete_syscall(&mut self, ret: i64) -> Result<(), KvmError> {
        self.vcpu0.complete_syscall(ret)
    }

    pub fn run_until_exit(&mut self) -> Result<VmExit, KvmError> {
        self.vcpu0.run_until_exit()
    }
}

impl GuestMemory for KvmVm {
    fn ram_size(&self) -> u64 {
        self.vcpu0.ram_size()
    }

    fn supports_sparse_va(&self) -> bool {
        self.vcpu0.supports_sparse_va()
    }

    fn shared_memory(&self) -> Option<Arc<dyn SharedGuestMemory>> {
        self.vcpu0.shared_memory()
    }

    fn read_bytes(&self, addr: u64, buf: &mut [u8]) -> Result<(), MemoryError> {
        self.vcpu0.read_bytes(addr, buf)
    }

    fn write_bytes(&mut self, addr: u64, data: &[u8]) -> Result<(), MemoryError> {
        self.vcpu0.write_bytes(addr, data)
    }

    fn map_pages(&mut self, addr: u64, len: u64, perms: PagePerms) -> Result<(), MemoryError> {
        self.vcpu0.map_pages(addr, len, perms)
    }

    fn unmap_pages(&mut self, addr: u64, len: u64) -> Result<(), MemoryError> {
        self.vcpu0.unmap_pages(addr, len)
    }

    fn protect_none_pages(&mut self, addr: u64, len: u64) -> Result<(), MemoryError> {
        self.vcpu0.protect_none_pages(addr, len)
    }

    fn map_shared_file(
        &mut self,
        addr: u64,
        len: u64,
        raw_fd: i32,
        file_offset: u64,
        writable: bool,
    ) -> Result<bool, MemoryError> {
        self.vcpu0
            .map_shared_file(addr, len, raw_fd, file_offset, writable)
    }

    fn map_private_file(
        &mut self,
        addr: u64,
        len: u64,
        raw_fd: i32,
        file_offset: u64,
    ) -> Result<bool, MemoryError> {
        self.vcpu0
            .map_private_file(addr, len, raw_fd, file_offset)
    }

    fn unmap_shared_file(&mut self, addr: u64, len: u64) -> Result<(), MemoryError> {
        self.vcpu0.unmap_shared_file(addr, len)
    }

    fn reclaim_anon_pages(&mut self, addr: u64, len: u64) -> Result<(), MemoryError> {
        self.vcpu0.reclaim_anon_pages(addr, len)
    }

    fn set_fs_base(&mut self, base: u64) -> Result<(), MemoryError> {
        self.vcpu0.set_fs_base(base)
    }

    fn fs_base(&self) -> u64 {
        self.vcpu0.fs_base()
    }

    fn read_vvar_clock(&self, clk_id: i32) -> Option<(i64, i64)> {
        self.vcpu0.read_vvar_clock(clk_id)
    }
}

impl HypervisorVcpu for KvmVm {
    fn arch(&self) -> Arch {
        self.vcpu0.arch()
    }

    fn vcpu_id(&self) -> u32 {
        self.vcpu0.vcpu_id()
    }

    fn enter_user(&mut self, entry_pc: u64, initial_sp: u64) -> Result<(), String> {
        self.vcpu0.enter_user(entry_pc, initial_sp)
    }

    fn enter_user_with_regs(&mut self, regs: &VcpuRegs) -> Result<(), String> {
        self.vcpu0.enter_user_with_regs(regs)
    }

    fn run_until_exit(&mut self) -> Result<HypervisorExit, String> {
        HypervisorVcpu::run_until_exit(&mut self.vcpu0)
    }

    fn complete_syscall(&mut self, ret: i64) -> Result<(), String> {
        HypervisorVcpu::complete_syscall(&mut self.vcpu0, ret)
    }
}

impl HypervisorBackend for KvmVm {
    type Vcpu = KvmVcpu;

    fn arch(&self) -> Arch {
        Arch::X86_64
    }

    fn create_vcpu(&self) -> Result<Self::Vcpu, String> {
        self.spawn_vcpu().map_err(|e| e.to_string())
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

/// Sanitize host KVM CPUID leaves and compute the safe guest `XCR0` feature mask.
///
/// Enables host-supported XSAVE/OSXSAVE/AVX/FMA/F16C/AVX2/BMI1/BMI2 (and AVX-512 when
/// both `KVM_CAP_XCRS` and host CPUID leaf `0xD` support XCR0 bits `0xE7`), while keeping
/// VMM-managed or unsupported extensions (`FSGSBASE`, `MPX`, `PKU`/`OSPKE`, `CET`, `AMX`)
/// masked off.
fn sanitize_cpuid<const N: usize>(cpuid: &mut KvmCpuid2Fixed<N>, xcrs_supported: bool) -> u64 {
    const XCR0_SSE_AVX: u64 = 0x7; // x87 (0) | SSE (1) | AVX (2)
    const XCR0_AVX512: u64 = 0xE0; // opmask (5) | ZMM_Hi256 (6) | Hi16_ZMM (7)

    let n = (cpuid.nent as usize).min(N);
    let mut host_xcr0 = 0u64;
    let mut host_has_xsave_avx = false;
    for entry in &cpuid.entries[..n] {
        if entry.function == 0x0000_0001 {
            let xsave_avx = (1u32 << 26) | (1u32 << 28);
            host_has_xsave_avx = (entry.ecx & xsave_avx) == xsave_avx;
        } else if entry.function == 0x0000_000D && entry.index == 0 {
            host_xcr0 = (u64::from(entry.edx) << 32) | u64::from(entry.eax);
        }
    }

    let enabled_xcr0 = if xcrs_supported && host_has_xsave_avx && (host_xcr0 & XCR0_SSE_AVX) == XCR0_SSE_AVX {
        let mut mask = XCR0_SSE_AVX;
        if (host_xcr0 & XCR0_AVX512) == XCR0_AVX512 {
            mask |= XCR0_AVX512;
        }
        mask
    } else {
        0
    };
    let avx_enabled = (enabled_xcr0 & XCR0_SSE_AVX) == XCR0_SSE_AVX;
    let avx512_enabled = (enabled_xcr0 & XCR0_AVX512) == XCR0_AVX512;

    for entry in &mut cpuid.entries[..n] {
        match entry.function {
            0x0000_0001 => {
                if !avx_enabled {
                    let clear_ecx = (1u32 << 12)
                        | (1u32 << 26)
                        | (1u32 << 27)
                        | (1u32 << 28)
                        | (1u32 << 29);
                    entry.ecx &= !clear_ecx;
                }
            }
            0x0000_0007 if entry.index == 0 => {
                // Always clear FSGSBASE (bit 0: VMM tracks FS.base via arch_prctl) and MPX (bit 14).
                let mut clear_ebx = (1u32 << 0) | (1u32 << 14);
                if !avx_enabled {
                    clear_ebx |= 1u32 << 5; // AVX2
                }
                if !avx512_enabled {
                    clear_ebx |= (1u32 << 16)
                        | (1u32 << 17)
                        | (1u32 << 21)
                        | (1u32 << 26)
                        | (1u32 << 27)
                        | (1u32 << 28)
                        | (1u32 << 30)
                        | (1u32 << 31);
                }
                entry.ebx &= !clear_ebx;

                // Always clear PKU/OSPKE (bits 3, 4) and CET_SS (bit 7).
                let mut clear_ecx = (1u32 << 3) | (1u32 << 4) | (1u32 << 7);
                if !avx512_enabled {
                    clear_ecx |= (1u32 << 1)
                        | (1u32 << 6)
                        | (1u32 << 9)
                        | (1u32 << 10)
                        | (1u32 << 11)
                        | (1u32 << 12)
                        | (1u32 << 14);
                }
                entry.ecx &= !clear_ecx;

                // Always clear CET_IBT (bit 20) and AMX (bits 22, 24, 25).
                let mut clear_edx = (1u32 << 20) | (1u32 << 22) | (1u32 << 24) | (1u32 << 25);
                if !avx512_enabled {
                    clear_edx |= (1u32 << 2) | (1u32 << 3) | (1u32 << 8) | (1u32 << 23);
                }
                entry.edx &= !clear_edx;
            }
            0x0000_000D if entry.index == 0 => {
                if avx_enabled {
                    entry.eax = enabled_xcr0 as u32;
                    entry.edx = (enabled_xcr0 >> 32) as u32;
                } else {
                    entry.eax = 0;
                    entry.ebx = 0;
                    entry.ecx = 0;
                    entry.edx = 0;
                }
            }
            0x0000_000D if entry.index == 1 => {
                if !avx_enabled {
                    entry.eax = 0;
                    entry.ebx = 0;
                    entry.ecx = 0;
                    entry.edx = 0;
                } else {
                    // Clear supervisor XSS bits (ECX/EDX) so guest only uses user XCR0 states.
                    entry.ecx = 0;
                    entry.edx = 0;
                }
            }
            0x0000_000D => {
                let keep_subleaf = (avx_enabled && entry.index == 2)
                    || (avx512_enabled && matches!(entry.index, 5..=7));
                if !keep_subleaf {
                    entry.eax = 0;
                    entry.ebx = 0;
                    entry.ecx = 0;
                    entry.edx = 0;
                }
            }
            _ => {}
        }
    }
    enabled_xcr0
}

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
            2_500_000
        }
    })
}

#[cfg(target_arch = "x86_64")]
fn host_rdtsc() -> u64 {
    // SAFETY: `rdtsc` is an unprivileged x86_64 instruction that reads the timestamp counter.
    unsafe { core::arch::x86_64::_rdtsc() }
}

#[cfg(not(target_arch = "x86_64"))]
fn host_rdtsc() -> u64 {
    0
}
