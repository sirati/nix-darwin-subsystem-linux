#![deny(unsafe_op_in_unsafe_fn)]
#![deny(clippy::undocumented_unsafe_blocks)]

//! Pure-Rust macOS Apple Silicon `Hypervisor.framework` (`HVF`) backend for HyperCage.
//!
//! Mirrors `hypercage-kvm` over the shared `hypercage-abi::hypervisor` traits:
//! ZERO guest kernel runs inside HVF. Unmodified Linux AArch64 ELFs run directly
//! in hardware EL0 with W^X 3-level (16 KiB) or 4-level (4 KiB) Stage-1 page tables
//! and a minimal `VBAR_EL1` vector trampoline reflecting `SVC #0` (`EC = 0x15`)
//! straight into the `#![forbid(unsafe_code)]` `hypercage-kernel` syscall translator.
//!
//! On non-macOS hosts (such as Linux CI/dev), the AArch64 page-table builder,
//! `ESR_EL1` / `SVC #0` decoder, EL1 vector trampoline, ELF64 AArch64 loader,
//! and syscall ABI translator compile and run unit tests natively without linking
//! Apple's `Hypervisor.framework`.

pub mod darwin_user_x86;
pub mod exception;
pub mod hvf_sys;
pub mod in_memory;
pub mod page_tables;
pub mod vmx;
pub mod x86_fs_emu;

pub use darwin_user_x86::{DarwinUserX86Vcpu, DarwinUserX86Vm, DARWIN_USER_VA_BASE};
pub use hypercage_safety;
pub use hypercage_x86_pt;
pub use in_memory::{InMemoryVcpu, InMemoryVm};
pub use vmx::{HvfX86Vcpu, HvfX86Vm};

use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use hypercage_abi::hypervisor::{
    Aarch64Regs, Arch, HypervisorBackend, HypervisorExit, HypervisorVcpu, VcpuRegs,
};
use hypercage_abi::memory::{GuestMemory, MemoryError, PagePerms, SharedGuestMemory};
use hypercage_abi::syscall::{
    CLOCK_BOOTTIME, CLOCK_MONOTONIC, CLOCK_MONOTONIC_COARSE, CLOCK_MONOTONIC_RAW, CLOCK_REALTIME,
    CLOCK_REALTIME_COARSE,
};
use hypercage_abi::vdso::{VvarData, VVAR_FLAG_MULTITHREADED, VVAR_FLAG_TSC_VALID};

use crate::exception::{
    build_el1_vector_table, DecodedEsr, EC_DABT_CUR, EC_DABT_LOW, EC_IABT_CUR, EC_IABT_LOW,
    HVC_IMM_SYSCALL, VBAR_TLB_FLUSH_OFFSET,
};
use crate::hvf_sys::HvReturn;
use crate::page_tables::{Aarch64PageTableManager, Granule, USER_MIN_ADDR, VBAR_GPA};

/// Configuration for a HyperCage Apple Silicon HVF micro-VM.
#[derive(Debug, Clone)]
pub struct HvfConfig {
    /// Guest RAM size in bytes (must be granule-aligned and >= 8 MiB).
    pub ram_size: u64,
    /// Stage-1 page-table granule (`Size16KiB` native on Apple Silicon, or `Size4KiB`).
    pub granule: Granule,
}

impl Default for HvfConfig {
    fn default() -> Self {
        Self {
            ram_size: 64 * 1024 * 1024,
            // Default to 4 KiB Stage-1 pages (`AT_PAGESZ = 4096`) over 16 KiB
            // Apple Silicon Stage-2 IPA windows for maximum Linux AArch64 ELF compatibility.
            granule: Granule::Size4KiB,
        }
    }
}

/// Errors returned by `Hypervisor.framework` VM/vCPU setup or execution.
#[derive(Debug)]
pub enum HvfError {
    UnsupportedPlatform,
    HypervisorUnavailable(&'static str),
    SptmAdmissionDenied(hypercage_safety::Stage2Refusal),
    InvalidConfig(&'static str),
    HvfCallFailed { op: &'static str, code: HvReturn },
    MmapFailed,
    Memory(MemoryError),
    WrongArchitecture,
}

impl fmt::Display for HvfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedPlatform => {
                write!(f, "Hypervisor.framework backend is only available on macOS")
            }
            Self::HypervisorUnavailable(msg) => {
                write!(f, "Hypervisor.framework unavailable on this host: {msg}")
            }
            Self::SptmAdmissionDenied(reason) => {
                write!(f, "Stage-2 SPTM admission policy denied mapping: {reason:?}")
            }
            Self::InvalidConfig(msg) => write!(f, "invalid HVF configuration: {msg}"),
            Self::HvfCallFailed { op, code } => {
                write!(f, "Hypervisor.framework {op} failed (hv_return_t={code:#x})")
            }
            Self::MmapFailed => write!(f, "guest RAM mmap failed"),
            Self::Memory(e) => write!(f, "guest memory error: {e}"),
            Self::WrongArchitecture => write!(f, "expected AArch64 VcpuRegs for HVF vCPU"),
        }
    }
}

/// 16 KiB-aligned external Stage-2 IPA window allocator with free-list coalescing
/// and `FileIdentity`-keyed read-only slot deduplication.
///
/// Mirrors `hl_shared.c`'s external IPA window model: 4 KiB Stage-1 guest pages map
/// over 16 KiB Apple Silicon Stage-2 windows, and `FileIdentity::AnonymousShm`
/// (Darwin `DTYPE_PSXSHM` `st_dev == 0 && st_ino == 0`) is NEVER deduplicated.
#[derive(Debug, Clone)]
pub struct ExternalIpaAllocator {
    granule: u64,
    free_ranges: Vec<(u64, u64)>,
    ro_slots: BTreeMap<(u64, u64), (u64, u64)>,
}

impl ExternalIpaAllocator {
    pub const APPLE_STAGE2_GRANULE: u64 = 16384;
    pub const DEFAULT_BASE_IPA: u64 = 0x0000_0004_0000_0000;
    pub const DEFAULT_SPAN: u64 = 0x0000_0004_0000_0000; // 16 GiB external IPA window

    pub fn new(base_ipa: u64, span: u64) -> Self {
        let g = Self::APPLE_STAGE2_GRANULE;
        let aligned_base = (base_ipa + (g - 1)) & !(g - 1);
        let aligned_end = base_ipa.saturating_add(span) & !(g - 1);
        let free_ranges = if aligned_end > aligned_base {
            vec![(aligned_base, aligned_end)]
        } else {
            Vec::new()
        };
        Self {
            granule: g,
            free_ranges,
            ro_slots: BTreeMap::new(),
        }
    }

    pub fn default_apple_silicon() -> Self {
        Self::new(Self::DEFAULT_BASE_IPA, Self::DEFAULT_SPAN)
    }

    /// Allocate a 16 KiB-aligned Stage-2 IPA window of at least `len` bytes.
    pub fn alloc(&mut self, len: u64) -> Option<u64> {
        if len == 0 {
            return None;
        }
        let aligned = len.checked_add(self.granule - 1)? & !(self.granule - 1);
        for i in 0..self.free_ranges.len() {
            let (s, e) = self.free_ranges[i];
            if e - s >= aligned {
                let ipa = s;
                if s + aligned == e {
                    self.free_ranges.remove(i);
                } else {
                    self.free_ranges[i].0 = s + aligned;
                }
                return Some(ipa);
            }
        }
        None
    }

    /// Return a previously allocated IPA window to the free list and coalesce neighbors.
    pub fn free(&mut self, ipa: u64, len: u64) {
        if len == 0 {
            return;
        }
        let aligned = len.saturating_add(self.granule - 1) & !(self.granule - 1);
        let end = ipa.saturating_add(aligned);
        self.free_ranges.push((ipa, end));
        self.free_ranges.sort_unstable_by_key(|&(s, _)| s);
        let mut merged: Vec<(u64, u64)> = Vec::with_capacity(self.free_ranges.len());
        for (s, e) in self.free_ranges.drain(..) {
            if let Some(last) = merged.last_mut() {
                if s <= last.1 {
                    last.1 = last.1.max(e);
                    continue;
                }
            }
            merged.push((s, e));
        }
        self.free_ranges = merged;
    }

    /// Allocate or reuse a read-only Stage-2 IPA slot for `identity`.
    ///
    /// Regular files (`FileIdentity::Regular { dev, ino }`) share one RO Stage-2
    /// IPA slot; `FileIdentity::AnonymousShm` ALWAYS receives a fresh non-aliased slot!
    pub fn alloc_or_reuse_ro(
        &mut self,
        identity: hypercage_safety::FileIdentity,
        len: u64,
    ) -> Option<(u64, bool)> {
        match identity {
            hypercage_safety::FileIdentity::Regular { dev, ino } => {
                if let Some(&(ipa, cached_len)) = self.ro_slots.get(&(dev, ino)) {
                    if cached_len >= len {
                        return Some((ipa, true));
                    }
                }
                let ipa = self.alloc(len)?;
                self.ro_slots.insert((dev, ino), (ipa, len));
                Some((ipa, false))
            }
            hypercage_safety::FileIdentity::AnonymousShm { .. } => {
                let ipa = self.alloc(len)?;
                Some((ipa, false))
            }
        }
    }
}

impl std::error::Error for HvfError {}

impl From<MemoryError> for HvfError {
    fn from(e: MemoryError) -> Self {
        Self::Memory(e)
    }
}

/// Shared guest physical RAM backing an HVF VM (or in-memory platform-neutral test VM).
pub struct SharedHvfRam {
    buf: Box<[AtomicU8]>,
    rmw_lock: Mutex<()>,
}

impl SharedHvfRam {
    pub fn new(len: usize) -> Self {
        let mut v = Vec::with_capacity(len);
        v.resize_with(len, || AtomicU8::new(0));
        Self {
            buf: v.into_boxed_slice(),
            rmw_lock: Mutex::new(()),
        }
    }

    pub fn len(&self) -> usize {
        self.buf.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    fn slice_user(&self, addr: u64, len: usize) -> Result<&[AtomicU8], MemoryError> {
        if addr < USER_MIN_ADDR {
            return Err(MemoryError::OutOfBounds { addr, len });
        }
        let start = addr as usize;
        let end = start
            .checked_add(len)
            .ok_or(MemoryError::OutOfBounds { addr, len })?;
        if end > self.buf.len() {
            return Err(MemoryError::OutOfBounds { addr, len });
        }
        Ok(&self.buf[start..end])
    }
}

impl SharedGuestMemory for SharedHvfRam {
    fn ram_size(&self) -> u64 {
        self.buf.len() as u64
    }

    fn read_bytes(&self, addr: u64, buf: &mut [u8]) -> Result<(), MemoryError> {
        if buf.is_empty() {
            return Ok(());
        }
        let src = self.slice_user(addr, buf.len())?;
        for (dst, s) in buf.iter_mut().zip(src.iter()) {
            *dst = s.load(Ordering::Relaxed);
        }
        Ok(())
    }

    fn write_bytes(&self, addr: u64, data: &[u8]) -> Result<(), MemoryError> {
        if data.is_empty() {
            return Ok(());
        }
        let dst = self.slice_user(addr, data.len())?;
        for (d, &src) in dst.iter().zip(data.iter()) {
            d.store(src, Ordering::Relaxed);
        }
        Ok(())
    }

    fn atomic_load_u32(&self, addr: u64, order: Ordering) -> Result<u32, MemoryError> {
        if (addr & 3) != 0 {
            return Err(MemoryError::Unaligned { addr });
        }
        let src = self.slice_user(addr, 4)?;
        let mut bytes = [0u8; 4];
        for (i, b) in src.iter().enumerate() {
            bytes[i] = b.load(order);
        }
        Ok(u32::from_le_bytes(bytes))
    }

    fn atomic_store_u32(&self, addr: u64, val: u32, order: Ordering) -> Result<(), MemoryError> {
        if (addr & 3) != 0 {
            return Err(MemoryError::Unaligned { addr });
        }
        let dst = self.slice_user(addr, 4)?;
        for (d, b) in dst.iter().zip(val.to_le_bytes()) {
            d.store(b, order);
        }
        Ok(())
    }

    fn atomic_fetch_or_u32(
        &self,
        addr: u64,
        val: u32,
        order: Ordering,
    ) -> Result<u32, MemoryError> {
        let _guard = self.rmw_lock.lock().unwrap();
        let old = self.atomic_load_u32(addr, order)?;
        self.atomic_store_u32(addr, old | val, order)?;
        Ok(old)
    }

    fn atomic_fetch_and_u32(
        &self,
        addr: u64,
        val: u32,
        order: Ordering,
    ) -> Result<u32, MemoryError> {
        let _guard = self.rmw_lock.lock().unwrap();
        let old = self.atomic_load_u32(addr, order)?;
        self.atomic_store_u32(addr, old & val, order)?;
        Ok(old)
    }

    fn atomic_compare_exchange_u32(
        &self,
        addr: u64,
        current: u32,
        new: u32,
    ) -> Result<Result<u32, u32>, MemoryError> {
        let _guard = self.rmw_lock.lock().unwrap();
        let cur = self.atomic_load_u32(addr, Ordering::SeqCst)?;
        if cur == current {
            self.atomic_store_u32(addr, new, Ordering::SeqCst)?;
            Ok(Ok(cur))
        } else {
            Ok(Err(cur))
        }
    }
}

/// Live macOS `mmap`-backed guest RAM implementing `SharedGuestMemory` for multi-vCPU
/// atomics, `FUTEX_LOCK_PI`, and `io_uring` `SQPOLL` without holding `&mut HvfVcpu`.
#[cfg(target_os = "macos")]
pub struct SharedHvfMacosRam {
    ptr: *mut u8,
    len: usize,
}

#[cfg(target_os = "macos")]
// SAFETY: `ptr` points to a page-aligned `mmap` allocation kept alive until all
// `Arc<SharedHvfMacosRam>` references drop; user atomic accesses are bounds- and
// alignment-checked within `[USER_MIN_ADDR, len)`.
unsafe impl Send for SharedHvfMacosRam {}
#[cfg(target_os = "macos")]
// SAFETY: Shared read/write/atomic accessors enforce `[USER_MIN_ADDR, len)` bounds
// and alignment; overlay updates occur under `HvfVmShared::pt_state`.
unsafe impl Sync for SharedHvfMacosRam {}

#[cfg(target_os = "macos")]
impl Drop for SharedHvfMacosRam {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            // SAFETY: `ptr` was allocated by `mmap(..., self.len, ...)` and no references remain.
            unsafe {
                crate::hvf_sys::munmap(self.ptr, self.len);
            }
        }
    }
}

#[cfg(target_os = "macos")]
impl SharedHvfMacosRam {
    pub(crate) fn from_raw(ptr: *mut u8, len: usize) -> Self {
        Self { ptr, len }
    }

    /// Raw pointer to base of guest RAM (for x86_64 VMX supervisor page-table slice under lock).
    #[cfg(target_arch = "x86_64")]
    pub(crate) fn as_mut_ptr(&self) -> *mut u8 {
        self.ptr
    }

    fn check_user_range(&self, addr: u64, len: usize) -> Result<usize, MemoryError> {
        if addr < USER_MIN_ADDR {
            return Err(MemoryError::OutOfBounds { addr, len });
        }
        let start = addr as usize;
        let end = start
            .checked_add(len)
            .ok_or(MemoryError::OutOfBounds { addr, len })?;
        if end > self.len {
            return Err(MemoryError::OutOfBounds { addr, len });
        }
        Ok(start)
    }

    #[cfg(target_arch = "aarch64")]
    #[allow(clippy::too_many_arguments)]
    fn map_file_overlay(
        &self,
        addr: u64,
        len: u64,
        raw_fd: i32,
        file_offset: u64,
        shared: bool,
        writable: bool,
        page_size: u64,
    ) -> Result<bool, MemoryError> {
        use crate::hvf_sys::{mmap, MAP_FAILED, MAP_FIXED, MAP_SHARED, PROT_READ, PROT_WRITE};
        use hypercage_safety::{
            PagePerms as CheckedPerms, ShareMode, Stage2AdmissionPolicy, Stage2MapRequest,
            VmRegionInfo, VM_PROT_READ, VM_PROT_WRITE,
        };
        if (addr & (page_size - 1)) != 0
            || (len & (page_size - 1)) != 0
            || (file_offset & (page_size - 1)) != 0
        {
            return Err(MemoryError::Unaligned { addr });
        }
        if len == 0 {
            return Ok(true);
        }
        let start = self.check_user_range(addr, len as usize)?;
        let req_perms = if writable {
            CheckedPerms::USER_RW
        } else {
            CheckedPerms::USER_RO
        };
        let region_info = hypercage_sys::query_vm_region(
            self.ptr.wrapping_add(start) as u64,
            len,
        )
        .unwrap_or(VmRegionInfo {
            base: addr,
            size: len,
            external_pager: true,
            share_mode: if shared { ShareMode::Shared } else { ShareMode::Cow },
            shadow_depth: 0,
            is_submap: false,
            protection: if writable {
                VM_PROT_READ | VM_PROT_WRITE
            } else {
                VM_PROT_READ
            },
            max_protection: VM_PROT_READ | VM_PROT_WRITE,
        });
        let req = Stage2MapRequest {
            ipa: addr,
            len,
            granule: page_size,
            perms: req_perms,
            is_private_file_cow: !shared,
        };
        // Enforce Apple Silicon SPTM Stage-2 admission rules: never overlay
        // `MAP_PRIVATE` COW file pages inside `hv_vm_map`'d Stage-2 RAM.
        if !Stage2AdmissionPolicy::strict_sptm()
            .validate_mapping(&req, &region_info)
            .is_allowed()
        {
            return Ok(false);
        }
        let prot = if writable {
            PROT_READ | PROT_WRITE
        } else {
            PROT_READ
        };
        let flags = MAP_FIXED | MAP_SHARED;
        // SAFETY: `[start, start + len)` lies strictly inside our `mmap`-allocated guest RAM
        // and passed `Stage2AdmissionPolicy::strict_sptm()` validation.
        let res = unsafe {
            mmap(
                self.ptr.add(start),
                len as usize,
                prot,
                flags,
                raw_fd,
                file_offset as i64,
            )
        };
        Ok(res != MAP_FAILED)
    }

    #[cfg(target_arch = "aarch64")]
    fn restore_anon_overlay(&self, addr: u64, len: u64, page_size: u64) -> Result<(), MemoryError> {
        use crate::hvf_sys::{mmap, MAP_ANON, MAP_FAILED, MAP_FIXED, MAP_PRIVATE, PROT_READ, PROT_WRITE};
        if (addr & (page_size - 1)) != 0 || (len & (page_size - 1)) != 0 {
            return Err(MemoryError::Unaligned { addr });
        }
        if len == 0 {
            return Ok(());
        }
        let start = self.check_user_range(addr, len as usize)?;
        // SAFETY: Restores fresh zeroed private anonymous RAM over `[start, start + len)`.
        let res = unsafe {
            mmap(
                self.ptr.add(start),
                len as usize,
                PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANON | MAP_FIXED,
                -1,
                0,
            )
        };
        if res == MAP_FAILED {
            Err(MemoryError::OutOfBounds {
                addr,
                len: len as usize,
            })
        } else {
            Ok(())
        }
    }
}

#[cfg(target_os = "macos")]
impl SharedGuestMemory for SharedHvfMacosRam {
    fn ram_size(&self) -> u64 {
        self.len as u64
    }

    fn read_bytes(&self, addr: u64, buf: &mut [u8]) -> Result<(), MemoryError> {
        if buf.is_empty() {
            return Ok(());
        }
        let start = self.check_user_range(addr, buf.len())?;
        // SAFETY: `[start, start + buf.len())` is bounds-checked within live `self.ptr`.
        unsafe {
            core::ptr::copy_nonoverlapping(self.ptr.add(start), buf.as_mut_ptr(), buf.len());
        }
        Ok(())
    }

    fn write_bytes(&self, addr: u64, data: &[u8]) -> Result<(), MemoryError> {
        if data.is_empty() {
            return Ok(());
        }
        let start = self.check_user_range(addr, data.len())?;
        // SAFETY: `[start, start + data.len())` is bounds-checked within live `self.ptr`.
        unsafe {
            core::ptr::copy_nonoverlapping(data.as_ptr(), self.ptr.add(start), data.len());
        }
        Ok(())
    }

    fn atomic_load_u32(&self, addr: u64, order: Ordering) -> Result<u32, MemoryError> {
        if (addr & 3) != 0 {
            return Err(MemoryError::Unaligned { addr });
        }
        let start = self.check_user_range(addr, 4)?;
        // SAFETY: 4-byte aligned, bounds-checked guest RAM word.
        let atom = unsafe { &*(self.ptr.add(start) as *const AtomicU32) };
        Ok(atom.load(order))
    }

    fn atomic_store_u32(&self, addr: u64, val: u32, order: Ordering) -> Result<(), MemoryError> {
        if (addr & 3) != 0 {
            return Err(MemoryError::Unaligned { addr });
        }
        let start = self.check_user_range(addr, 4)?;
        // SAFETY: 4-byte aligned, bounds-checked guest RAM word.
        let atom = unsafe { &*(self.ptr.add(start) as *const AtomicU32) };
        atom.store(val, order);
        Ok(())
    }

    fn atomic_fetch_or_u32(
        &self,
        addr: u64,
        val: u32,
        order: Ordering,
    ) -> Result<u32, MemoryError> {
        if (addr & 3) != 0 {
            return Err(MemoryError::Unaligned { addr });
        }
        let start = self.check_user_range(addr, 4)?;
        // SAFETY: 4-byte aligned, bounds-checked guest RAM word.
        let atom = unsafe { &*(self.ptr.add(start) as *const AtomicU32) };
        Ok(atom.fetch_or(val, order))
    }

    fn atomic_fetch_and_u32(
        &self,
        addr: u64,
        val: u32,
        order: Ordering,
    ) -> Result<u32, MemoryError> {
        if (addr & 3) != 0 {
            return Err(MemoryError::Unaligned { addr });
        }
        let start = self.check_user_range(addr, 4)?;
        // SAFETY: 4-byte aligned, bounds-checked guest RAM word.
        let atom = unsafe { &*(self.ptr.add(start) as *const AtomicU32) };
        Ok(atom.fetch_and(val, order))
    }

    fn atomic_compare_exchange_u32(
        &self,
        addr: u64,
        current: u32,
        new: u32,
    ) -> Result<Result<u32, u32>, MemoryError> {
        if (addr & 3) != 0 {
            return Err(MemoryError::Unaligned { addr });
        }
        let start = self.check_user_range(addr, 4)?;
        // SAFETY: 4-byte aligned, bounds-checked guest RAM word.
        let atom = unsafe { &*(self.ptr.add(start) as *const AtomicU32) };
        Ok(atom.compare_exchange(current, new, Ordering::SeqCst, Ordering::SeqCst))
    }
}

/// Minimum virtual address for sparse 48-bit high-VA reservations (64 GiB),
/// allowing Go (`0x00c0_0000_0000`) and Firefox/SpiderMonkey multi-GiB `PROT_NONE`
/// reservations to commit physical frames on demand without exhausting low identity RAM.
pub const SPARSE_VA_MIN: u64 = 0x0000_0010_0000_0000;

struct HvfVvarState {
    vvar: VvarData,
    anchor: Instant,
}

struct HvfVmShared {
    granule: Granule,
    ram_size: u64,
    /// Upper bound of the low identity-mapped zone `[USER_MIN_ADDR .. low_ram_limit)`.
    /// Pages in `[low_ram_limit .. ram_size)` form the on-demand physical frame pool
    /// backing sparse 48-bit virtual addresses `>= SPARSE_VA_MIN`.
    low_ram_limit: u64,
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    ram: Arc<SharedHvfMacosRam>,
    #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
    ram: Arc<SharedHvfRam>,
    pt_state: Mutex<HvfPtState>,
    pt_gen: AtomicU64,
    vvar: Mutex<Option<HvfVvarState>>,
    next_vcpu_id: AtomicU32,
}

// SAFETY: Guest RAM (`SharedHvfMacosRam` / `SharedHvfRam`) is `Send + Sync`, and
// supervisor page-table RAM `[0, USER_MIN_ADDR)` is serialized by `pt_state` mutex.
unsafe impl Send for HvfVmShared {}
// SAFETY: All interior mutable state inside `HvfVmShared` is protected by `Mutex` or atomics.
unsafe impl Sync for HvfVmShared {}

struct HvfPtState {
    pt: Aarch64PageTableManager,
    mapped_user_ranges: BTreeMap<u64, u64>,
    shared_file_ranges: Vec<(u64, u64)>,
    sparse_va_to_pa: BTreeMap<u64, u64>,
    sparse_next_pa: u64,
    sparse_free_frames: Vec<u64>,
    #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
    supervisor_ram: Vec<u8>,
}

impl HvfPtState {
    fn record_mapped(&mut self, start: u64, end: u64) {
        let prev = self.mapped_user_ranges.entry(start).or_insert(end);
        if end > *prev {
            *prev = end;
        }
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    fn record_shared(&mut self, start: u64, end: u64) {
        if end > start {
            self.shared_file_ranges.push((start, end));
        }
    }

    fn take_overlapping_shared(&mut self, start: u64, end: u64) -> Vec<(u64, u64)> {
        let mut cuts = Vec::new();
        let mut next = Vec::with_capacity(self.shared_file_ranges.len());
        for (s, e) in self.shared_file_ranges.drain(..) {
            if e <= start || s >= end {
                next.push((s, e));
            } else {
                cuts.push((s.max(start), e.min(end)));
                if s < start {
                    next.push((s, start));
                }
                if e > end {
                    next.push((end, e));
                }
            }
        }
        self.shared_file_ranges = next;
        cuts
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
impl Drop for HvfVmShared {
    fn drop(&mut self) {
        use crate::hvf_sys::{hv_vm_destroy, hv_vm_unmap};
        // SAFETY: All `HvfVcpu`s drop before `Arc<HvfVmShared>` reaches zero, so unmapping
        // IPA 0 and destroying the HVF VM happens before `SharedHvfMacosRam::drop` calls `munmap`.
        unsafe {
            let _ = hv_vm_unmap(0, self.ram_size as usize);
            let _ = hv_vm_destroy();
        }
    }
}

/// Multi-vCPU macOS Apple Silicon `Hypervisor.framework` micro-VM.
pub struct HvfVm {
    shared: Arc<HvfVmShared>,
}

/// Thread-safe handle to asynchronously interrupt a running `HvfVcpu` (e.g., to
/// deliver an incoming cross-process Linux signal while the guest is in EL0).
#[derive(Clone, Default)]
pub struct HvfVcpuKicker {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    raw_vcpu: Arc<Mutex<Option<hvf_sys::HvVcpuId>>>,
    kick_requested: Arc<AtomicBool>,
}

impl HvfVcpuKicker {
    /// Create a no-op kicker for non-AArch64 backends (such as `DarwinUserX86`).
    pub fn noop() -> Self {
        Self {
            #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
            raw_vcpu: Arc::new(Mutex::new(None)),
            kick_requested: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Request the owning vCPU to exit EL0 so the VMM loop can inspect pending signals.
    pub fn kick(&self) {
        self.kick_requested.store(true, Ordering::Release);
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        {
            if let Ok(g) = self.raw_vcpu.lock() {
                if let Some(id) = *g {
                    // SAFETY: `self.raw_vcpu` mutex is held while `HvfVcpu::drop` clears it
                    // before calling `hv_vcpu_destroy`, so `id` is guaranteed live here.
                    unsafe {
                        let _ = hvf_sys::hv_vcpus_exit(&id, 1);
                    }
                }
            }
        }
    }
}

/// Single hardware HVF vCPU thread executing unmodified AArch64 Linux binaries in EL0.
pub struct HvfVcpu {
    vcpu_id: u32,
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    raw_vcpu: hvf_sys::HvVcpuId,
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    exit_ptr: *mut hvf_sys::HvVcpuExit,
    tpidr_el0: u64,
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    last_pt_gen: u64,
    kicker: HvfVcpuKicker,
    shared: Arc<HvfVmShared>,
}

// SAFETY: Each `HvfVcpu` owns its distinct HVF vCPU handle exclusively; Apple's
// `Hypervisor.framework` requires running a vCPU on the thread that created it (or
// transferring ownership before `hv_vcpu_run`), and `Arc<HvfVmShared>` is `Send + Sync`.
unsafe impl Send for HvfVcpu {}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
impl Drop for HvfVcpu {
    fn drop(&mut self) {
        // Clear kicker slot first so no concurrent `hv_vcpus_exit` can race `hv_vcpu_destroy`.
        if let Ok(mut g) = self.kicker.raw_vcpu.lock() {
            *g = None;
        }
        // SAFETY: `self.raw_vcpu` is uniquely owned by this `HvfVcpu` and destroyed before `HvfVmShared`.
        unsafe {
            let _ = hvf_sys::hv_vcpu_destroy(self.raw_vcpu);
        }
    }
}

impl HvfVm {
    /// Create a live Apple Silicon `Hypervisor.framework` VM (`#[cfg(all(target_os = "macos", target_arch = "aarch64"))]`),
    /// returning `Err(HvfError::UnsupportedPlatform)` on non-Apple-Silicon hosts.
    pub fn new(config: HvfConfig) -> Result<Self, HvfError> {
        let ps = config.granule.page_size();
        if config.ram_size < 8 * 1024 * 1024 || (config.ram_size & (ps - 1)) != 0 {
            return Err(HvfError::InvalidConfig(
                "ram_size must be granule-aligned and >= 8 MiB",
            ));
        }

        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        {
            use crate::hvf_sys::{
                hv_vm_create, hv_vm_destroy, hv_vm_map, mmap, munmap, HV_MEMORY_EXEC,
                HV_MEMORY_READ, HV_MEMORY_WRITE, HV_SUCCESS, MAP_ANON, MAP_FAILED, MAP_PRIVATE,
                PROT_READ, PROT_WRITE,
            };
            use hypercage_safety::{PagePerms as CheckedPerms, Stage2MapRequest, Stage2Verdict};

            // SAFETY: `mmap` allocates zeroed anonymous RAM for guest physical address 0.
            let ram_ptr = unsafe {
                mmap(
                    core::ptr::null_mut(),
                    config.ram_size as usize,
                    PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANON,
                    -1,
                    0,
                )
            };
            if ram_ptr == MAP_FAILED {
                return Err(HvfError::MmapFailed);
            }

            // Mandatory SPTM Stage-2 admission guard via `mach_vm_region_recurse`
            // BEFORE calling `hv_vm_map` (prevents macOS 26/27 `sptm_map_page` panics).
            // Large anonymous `mmap` ranges (>= 256 MiB) can span multiple contiguous
            // Mach VM entries on macOS, so validate every sub-region covering `[ram_ptr, end)`.
            {
                let mut offset: u64 = 0;
                while offset < config.ram_size {
                    let cur_addr = (ram_ptr as u64).wrapping_add(offset);
                    let remaining = config.ram_size - offset;
                    let Ok(region) = hypercage_sys::query_vm_region(cur_addr, remaining) else {
                        break;
                    };
                    let region_end = region.base.saturating_add(region.size);
                    if region.base > cur_addr || region_end <= cur_addr {
                        // SAFETY: `ram_ptr` was allocated above and is not mapped into HVF.
                        unsafe {
                            munmap(ram_ptr, config.ram_size as usize);
                        }
                        return Err(HvfError::SptmAdmissionDenied(
                            hypercage_safety::Stage2Refusal::RegionDoesNotCoverRequest,
                        ));
                    }
                    let chunk = remaining.min(region_end - cur_addr);
                    let req = Stage2MapRequest {
                        ipa: offset,
                        len: chunk,
                        granule: ExternalIpaAllocator::APPLE_STAGE2_GRANULE,
                        perms: CheckedPerms::USER_RW,
                        is_private_file_cow: false,
                    };
                    if let Stage2Verdict::Deny(reason) =
                        hypercage_sys::validate_stage2_region(&req, &region)
                    {
                        // SAFETY: `ram_ptr` was allocated above and is not mapped into HVF.
                        unsafe {
                            munmap(ram_ptr, config.ram_size as usize);
                        }
                        return Err(HvfError::SptmAdmissionDenied(reason));
                    }
                    offset += chunk;
                }
            }

            // SAFETY: Creates the process-wide Apple HVF VM instance.
            let rc = unsafe { hv_vm_create(core::ptr::null_mut()) };
            if rc != HV_SUCCESS {
                // SAFETY: `ram_ptr` was just returned by `mmap(..., config.ram_size, ...)` and is not mapped into HVF.
                unsafe {
                    munmap(ram_ptr, config.ram_size as usize);
                }
                return Err(HvfError::HvfCallFailed {
                    op: "hv_vm_create",
                    code: rc,
                });
            }

            // SAFETY: Maps `[0, ram_size)` IPA backed by `ram_ptr` (dropped after `hv_vm_destroy`).
            let rc = unsafe {
                hv_vm_map(
                    ram_ptr as *mut core::ffi::c_void,
                    0,
                    config.ram_size as usize,
                    HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC,
                )
            };
            if rc != HV_SUCCESS {
                // SAFETY: `hv_vm_create` succeeded and `hv_vm_map` failed, so tearing down the VM and unmapping `ram_ptr` releases all allocations cleanly.
                unsafe {
                    let _ = hv_vm_destroy();
                    munmap(ram_ptr, config.ram_size as usize);
                }
                return Err(HvfError::HvfCallFailed {
                    op: "hv_vm_map",
                    code: rc,
                });
            }

            // SAFETY: Exclusively owned RAM slice during VM initialization.
            let ram_slice =
                unsafe { core::slice::from_raw_parts_mut(ram_ptr, config.ram_size as usize) };
            let vbar = build_el1_vector_table();
            let vbar_off = VBAR_GPA as usize;
            ram_slice[vbar_off..vbar_off + vbar.len()].copy_from_slice(&vbar);
            let pt = Aarch64PageTableManager::init(ram_slice, config.granule)?;

            let low_ram_limit = if config.ram_size >= 64 * 1024 * 1024 {
                (config.ram_size / 2) & !(ps - 1)
            } else {
                config.ram_size
            };
            Ok(Self {
                shared: Arc::new(HvfVmShared {
                    granule: config.granule,
                    ram_size: config.ram_size,
                    low_ram_limit,
                    ram: Arc::new(SharedHvfMacosRam::from_raw(
                        ram_ptr,
                        config.ram_size as usize,
                    )),
                    pt_state: Mutex::new(HvfPtState {
                        pt,
                        mapped_user_ranges: BTreeMap::new(),
                        shared_file_ranges: Vec::new(),
                        sparse_va_to_pa: BTreeMap::new(),
                        sparse_next_pa: low_ram_limit,
                        sparse_free_frames: Vec::new(),
                    }),
                    pt_gen: AtomicU64::new(0),
                    vvar: Mutex::new(None),
                    next_vcpu_id: AtomicU32::new(0),
                }),
            })
        }

        #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
        {
            let _ = (
                build_el1_vector_table,
                VBAR_GPA,
                VBAR_TLB_FLUSH_OFFSET,
                HVC_IMM_SYSCALL,
                DecodedEsr::decode,
            );
            Err(HvfError::UnsupportedPlatform)
        }
    }

    /// Create an in-memory platform-neutral `HvfVm` on non-Apple-Silicon hosts for verifying
    /// AArch64 Stage-1 page tables, `vvar` clock timekeeping, multi-vCPU shared RAM,
    /// `atomic_compare_exchange_u32` (PI futex), and file overlay API parity in CI.
    #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
    pub fn new_in_memory(config: HvfConfig) -> Result<Self, HvfError> {
        let ps = config.granule.page_size();
        if config.ram_size < 8 * 1024 * 1024 || (config.ram_size & (ps - 1)) != 0 {
            return Err(HvfError::InvalidConfig(
                "ram_size must be granule-aligned and >= 8 MiB",
            ));
        }
        let mut supervisor_ram = vec![0u8; USER_MIN_ADDR as usize];
        let vbar = build_el1_vector_table();
        let vbar_off = VBAR_GPA as usize;
        supervisor_ram[vbar_off..vbar_off + vbar.len()].copy_from_slice(&vbar);
        let pt = Aarch64PageTableManager::init(&mut supervisor_ram, config.granule)?;
        let low_ram_limit = if config.ram_size >= 64 * 1024 * 1024 {
            (config.ram_size / 2) & !(ps - 1)
        } else {
            config.ram_size
        };
        Ok(Self {
            shared: Arc::new(HvfVmShared {
                granule: config.granule,
                ram_size: config.ram_size,
                low_ram_limit,
                ram: Arc::new(SharedHvfRam::new(config.ram_size as usize)),
                    pt_state: Mutex::new(HvfPtState {
                        pt,
                        mapped_user_ranges: BTreeMap::new(),
                        shared_file_ranges: Vec::new(),
                        sparse_va_to_pa: BTreeMap::new(),
                        sparse_next_pa: low_ram_limit,
                        sparse_free_frames: Vec::new(),
                        supervisor_ram,
                    }),
                    pt_gen: AtomicU64::new(0),
                    vvar: Mutex::new(None),
                    next_vcpu_id: AtomicU32::new(0),
                }),
            })
        }

        /// Spawn an in-memory AArch64 `HvfVcpu` sharing this VM's RAM and Stage-1 page tables
        /// (for non-Apple-Silicon parity testing of `clone(CLONE_THREAD)` / multi-vCPU workflows).
        #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
        pub fn spawn_in_memory_vcpu(&self) -> HvfVcpu {
            let vcpu_id = self.shared.next_vcpu_id.fetch_add(1, Ordering::SeqCst);
            HvfVcpu {
                vcpu_id,
                tpidr_el0: 0,
                kicker: HvfVcpuKicker::default(),
                shared: Arc::clone(&self.shared),
            }
        }

    /// Spawn a new AArch64 vCPU inside this HVF VM.
    pub fn spawn_vcpu(&self) -> Result<HvfVcpu, HvfError> {
        let vcpu_id = self.shared.next_vcpu_id.fetch_add(1, Ordering::SeqCst);

        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        {
            use crate::hvf_sys::{
                hv_vcpu_create, hv_vcpu_destroy, hv_vcpu_set_sys_reg, HvSysReg, HvVcpuExit,
                HvVcpuId, HV_SUCCESS,
            };

            let mut raw_vcpu: HvVcpuId = 0;
            let mut exit_ptr: *mut HvVcpuExit = core::ptr::null_mut();
            // SAFETY: Passing `NULL` uses Apple HVF's default vCPU config without leaking
            // an OS object from `hv_vcpu_config_create()`; `hv_vcpu_create` populates
            // `raw_vcpu` and `exit_ptr`.
            let rc = unsafe { hv_vcpu_create(&mut raw_vcpu, &mut exit_ptr, core::ptr::null_mut()) };
            if rc != HV_SUCCESS {
                return Err(HvfError::HvfCallFailed {
                    op: "hv_vcpu_create",
                    code: rc,
                });
            }

            let root_gpa = self.shared.pt_state.lock().unwrap().pt.root_gpa;
            let sys_regs = [
                (HvSysReg::MairEl1, Granule::mair_el1()),
                (HvSysReg::TcrEl1, self.shared.granule.tcr_el1()),
                (HvSysReg::Ttbr0El1, root_gpa),
                (HvSysReg::Ttbr1El1, 0),
                (HvSysReg::VbarEl1, VBAR_GPA),
                (HvSysReg::SpEl1, crate::page_tables::EL1_STACK_TOP),
                (HvSysReg::CntkctlEl1, 0x3), // EL0VCTEN | EL0PCTEN: allow zero-exit EL0 CNTVCT_EL0/CNTFRQ_EL0 vDSO reads!
                (HvSysReg::CpacrEl1, 3 << 20), // Enable FP/SIMD (NEON) in EL0 + EL1
                (HvSysReg::SctlrEl1, Granule::sctlr_el1()),
            ];
            for (reg, val) in sys_regs {
                // SAFETY: `raw_vcpu` is a live HVF vCPU handle.
                let rc = unsafe { hv_vcpu_set_sys_reg(raw_vcpu, reg, val) };
                if rc != HV_SUCCESS {
                    // SAFETY: `raw_vcpu` was created above and has not been exposed to any caller.
                    unsafe {
                        let _ = hv_vcpu_destroy(raw_vcpu);
                    }
                    return Err(HvfError::HvfCallFailed {
                        op: "hv_vcpu_set_sys_reg",
                        code: rc,
                    });
                }
            }

            Ok(HvfVcpu {
                vcpu_id,
                raw_vcpu,
                exit_ptr,
                tpidr_el0: 0,
                last_pt_gen: 0,
                kicker: HvfVcpuKicker {
                    raw_vcpu: Arc::new(Mutex::new(Some(raw_vcpu))),
                    kick_requested: Arc::new(AtomicBool::new(false)),
                },
                shared: Arc::clone(&self.shared),
            })
        }

        #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
        {
            let _ = vcpu_id;
            Err(HvfError::UnsupportedPlatform)
        }
    }
}

impl HypervisorBackend for HvfVm {
    type Vcpu = HvfVcpu;

    fn arch(&self) -> Arch {
        Arch::Aarch64
    }

    fn create_vcpu(&self) -> Result<Self::Vcpu, String> {
        self.spawn_vcpu().map_err(|e| e.to_string())
    }
}

impl HvfVcpu {
    /// Clone a thread-safe kicker handle to wake this vCPU out of `hv_vcpu_run()`.
    pub fn kicker(&self) -> HvfVcpuKicker {
        self.kicker.clone()
    }

    /// Read live EL0 `Aarch64Regs` after a synchronous hardware fault so the
    /// VMM can deliver `SIGSEGV`/`SIGILL`/`SIGBUS`/`SIGTRAP` to a guest handler.
    pub fn read_fault_regs(&self, fallback_pc: u64) -> Option<hypercage_abi::hypervisor::Aarch64Regs> {
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        {
            use crate::hvf_sys::{hv_vcpu_get_reg, hv_vcpu_get_sys_reg, HvReg, HvSysReg};
            let mut sp_el0 = 0u64;
            let mut spsr_el1 = 0u64;
            let mut tpidr = self.tpidr_el0;
            // SAFETY: Reading saved EL0 system registers on paused HVF vCPU.
            unsafe {
                let _ = hv_vcpu_get_sys_reg(self.raw_vcpu, HvSysReg::SpEl0, &mut sp_el0);
                let _ = hv_vcpu_get_sys_reg(self.raw_vcpu, HvSysReg::SpsrEl1, &mut spsr_el1);
                let _ = hv_vcpu_get_sys_reg(self.raw_vcpu, HvSysReg::TpidrEl0, &mut tpidr);
            }
            let mut regs = hypercage_abi::hypervisor::Aarch64Regs {
                x: [0u64; 31],
                sp: sp_el0,
                pc: fallback_pc,
                pstate: spsr_el1 & !0x1F,
                tpidr_el0: tpidr,
            };
            for i in 0..31 {
                // SAFETY: Reading GPR X0..X30 on paused HVF vCPU.
                unsafe {
                    let _ = hv_vcpu_get_reg(self.raw_vcpu, HvReg::gpr(i).unwrap(), &mut regs.x[i]);
                }
            }
            Some(regs)
        }
        #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
        {
            let _ = fallback_pc;
            None
        }
    }

    /// Populate the read-only `vvar` page with live monotonic/realtime anchors and
    /// `pid`/`tid`, enabling zero-exit EL0 `__kernel_clock_gettime`/`__kernel_getpid`/`__kernel_gettid`
    /// and synchronized `read_vvar_clock()` reads.
    pub fn populate_vvar(
        &mut self,
        vvar_addr: u64,
        pid: u32,
        tid: u32,
    ) -> Result<VvarData, MemoryError> {
        let anchor = Instant::now();
        let real = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        // Apple Silicon CNTVCT_EL0 runs at 24 MHz (24_000 kHz); when running on macOS
        // hardware the base counter is sampled via `CNTVCT_EL0`, else 0 for monotonic anchor.
        let (base_cnt, freq_khz) = Self::sample_arm_counter();
        let (tsc_mult, tsc_shift) = VvarData::mult_shift_from_khz(freq_khz);
        let (host_mono_sec, host_mono_nsec) = hypercage_sys::host_clock_monotonic();
        let (mono_sec, mono_nsec) = if host_mono_sec > 0 || host_mono_nsec > 0 {
            (host_mono_sec, host_mono_nsec)
        } else {
            (1, 0)
        };
        let vvar = VvarData {
            seq: 2,
            pid,
            tid,
            cpu_id: self.vcpu_id,
            node_id: 0,
            tsc_shift,
            tsc_mult,
            flags: if base_cnt > 0 { VVAR_FLAG_TSC_VALID } else { 0 },
            base_tsc: base_cnt,
            mono_sec,
            mono_nsec,
            real_sec: real.as_secs() as i64,
            real_nsec: i64::from(real.subsec_nanos()),
        };
        self.write_bytes(vvar_addr, &vvar.to_page())?;
        *self.shared.vvar.lock().unwrap() = Some(HvfVvarState { vvar, anchor });
        Ok(vvar)
    }

    /// Flip `VVAR_FLAG_MULTITHREADED` on the shared `vvar` page so EL0 `__kernel_gettid`
    /// falls back to `SYS_gettid` after `clone(CLONE_THREAD)`.
    pub fn mark_vvar_multithreaded(&self, vvar_addr: u64) {
        let mut guard = self.shared.vvar.lock().unwrap();
        if let Some(ref mut st) = *guard {
            if (st.vvar.flags & VVAR_FLAG_MULTITHREADED) == 0 {
                st.vvar.flags |= VVAR_FLAG_MULTITHREADED;
                let _ = self.shared.ram.write_bytes(vvar_addr, &st.vvar.to_page());
            }
        }
    }

    /// Reset user virtual memory, file overlays, and `vvar` state in place for warm VM reuse.
    pub fn reset(&mut self) -> Result<(), HvfError> {
        let ps = self.shared.granule.page_size();
        let ram_len = self.shared.ram_size;
        {
            let mut st = self.shared.pt_state.lock().unwrap();
            let shared_ranges = std::mem::take(&mut st.shared_file_ranges);
            #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
            for (s, e_raw) in shared_ranges {
                let e = e_raw.min(ram_len);
                if e > s {
                    let _ = self.shared.ram.restore_anon_overlay(s, e - s, ps);
                }
            }
            #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
            let _ = shared_ranges;

            let ranges = std::mem::take(&mut st.mapped_user_ranges);
            #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
            {
                // SAFETY: `pt_state` mutex serializes supervisor RAM writes.
                let sup = unsafe {
                    core::slice::from_raw_parts_mut(self.shared.ram.ptr, USER_MIN_ADDR as usize)
                };
                for (start, end_raw) in ranges {
                    let end = end_raw.min(ram_len);
                    let mut cur = start;
                    while cur < end {
                        st.pt.unmap_page(sup, cur)?;
                        cur += ps;
                    }
                    if end > start {
                        // SAFETY: `[start, end)` is within user RAM.
                        unsafe {
                            core::ptr::write_bytes(
                                self.shared.ram.ptr.add(start as usize),
                                0,
                                (end - start) as usize,
                            );
                        }
                    }
                }
                let sparse_entries: Vec<(u64, u64)> =
                    std::mem::take(&mut st.sparse_va_to_pa).into_iter().collect();
                for (va, pa) in sparse_entries {
                    st.pt.unmap_page(sup, va)?;
                    // SAFETY: `[pa, pa + ps)` is within guest RAM sparse pool.
                    unsafe {
                        core::ptr::write_bytes(self.shared.ram.ptr.add(pa as usize), 0, ps as usize);
                    }
                }
                st.sparse_free_frames.clear();
                st.sparse_next_pa = self.shared.low_ram_limit;
            }
            #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
            {
                let HvfPtState {
                    pt,
                    supervisor_ram,
                    sparse_va_to_pa,
                    sparse_free_frames,
                    sparse_next_pa,
                    ..
                } = &mut *st;
                let zeros = vec![0u8; ps as usize];
                for (start, end_raw) in ranges {
                    let end = end_raw.min(ram_len);
                    let mut cur = start;
                    while cur < end {
                        pt.unmap_page(supervisor_ram, cur)?;
                        let _ = self.shared.ram.write_bytes(cur, &zeros);
                        cur += ps;
                    }
                }
                for (va, pa) in std::mem::take(sparse_va_to_pa) {
                    pt.unmap_page(supervisor_ram, va)?;
                    let _ = self.shared.ram.write_bytes(pa, &zeros);
                }
                sparse_free_frames.clear();
                *sparse_next_pa = self.shared.low_ram_limit;
            }
        }
        *self.shared.vvar.lock().unwrap() = None;
        self.tpidr_el0 = 0;
        Ok(())
    }

    /// Clone a lightweight VM handle sharing guest RAM and Stage-1 page tables
    /// so a `clone(CLONE_VM | CLONE_THREAD)` worker thread can call `spawn_vcpu()`
    /// ON the new host OS thread (required by Apple Silicon `Hypervisor.framework`).
    pub fn clone_vm_handle(&self) -> HvfVm {
        HvfVm {
            shared: Arc::clone(&self.shared),
        }
    }

    /// Return the currently mapped user virtual address ranges `(start, end)`.
    pub fn mapped_ranges(&self) -> Vec<(u64, u64)> {
        self.shared
            .pt_state
            .lock()
            .unwrap()
            .mapped_user_ranges
            .iter()
            .map(|(&s, &e)| (s, e))
            .collect()
    }

    /// Read NEON/FP-SIMD register bank (`Q0..=Q31`, `FPSR`, `FPCR`) on Apple Silicon HVF.
    pub fn get_simd_regs(&self) -> Result<hypercage_abi::hypervisor::Aarch64SimdRegs, HvfError> {
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        {
            use crate::hvf_sys::{hv_vcpu_get_reg, hv_vcpu_get_simd_fp_reg, HvReg};
            let mut out = hypercage_abi::hypervisor::Aarch64SimdRegs::default();
            for i in 0..32u32 {
                // SAFETY: `self.raw_vcpu` is a live AArch64 HVF vCPU handle.
                unsafe {
                    let _ = hv_vcpu_get_simd_fp_reg(self.raw_vcpu, i, &mut out.vregs[i as usize]);
                }
            }
            let mut fpsr = 0u64;
            let mut fpcr = 0u64;
            // SAFETY: Reading `FPSR` and `FPCR` on paused vCPU.
            unsafe {
                let _ = hv_vcpu_get_reg(self.raw_vcpu, HvReg::Fpsr, &mut fpsr);
                let _ = hv_vcpu_get_reg(self.raw_vcpu, HvReg::Fpcr, &mut fpcr);
            }
            out.fpsr = fpsr as u32;
            out.fpcr = fpcr as u32;
            Ok(out)
        }
        #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
        {
            Ok(hypercage_abi::hypervisor::Aarch64SimdRegs::default())
        }
    }

    /// Write NEON/FP-SIMD register bank (`Q0..=Q31`, `FPSR`, `FPCR`) on Apple Silicon HVF.
    pub fn set_simd_regs(
        &mut self,
        simd: &hypercage_abi::hypervisor::Aarch64SimdRegs,
    ) -> Result<(), HvfError> {
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        {
            use crate::hvf_sys::{hv_vcpu_set_reg, hv_vcpu_set_simd_fp_reg, HvReg};
            for i in 0..32u32 {
                // SAFETY: `self.raw_vcpu` is a live AArch64 HVF vCPU handle.
                unsafe {
                    let _ = hv_vcpu_set_simd_fp_reg(self.raw_vcpu, i, simd.vregs[i as usize]);
                }
            }
            // SAFETY: Writing `FPSR` and `FPCR` on paused vCPU.
            unsafe {
                let _ = hv_vcpu_set_reg(self.raw_vcpu, HvReg::Fpsr, u64::from(simd.fpsr));
                let _ = hv_vcpu_set_reg(self.raw_vcpu, HvReg::Fpcr, u64::from(simd.fpcr));
            }
            Ok(())
        }
        #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
        {
            let _ = simd;
            Ok(())
        }
    }

    fn sample_arm_counter() -> (u64, u64) {
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        {
            let cnt: u64;
            let freq: u64;
            // SAFETY: `cntvct_el0` and `cntfrq_el0` are always readable from EL0 on AArch64.
            unsafe {
                core::arch::asm!("mrs {}, cntvct_el0", out(reg) cnt, options(nomem, nostack));
                core::arch::asm!("mrs {}, cntfrq_el0", out(reg) freq, options(nomem, nostack));
            }
            (cnt, (freq / 1000).max(1))
        }
        #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
        {
            (0, 24_000)
        }
    }
}

impl GuestMemory for HvfVcpu {
    fn ram_size(&self) -> u64 {
        self.shared.low_ram_limit
    }

    fn supports_sparse_va(&self) -> bool {
        self.shared.ram_size > self.shared.low_ram_limit
    }

    fn shared_memory(&self) -> Option<Arc<dyn SharedGuestMemory>> {
        Some(Arc::clone(&self.shared.ram) as Arc<dyn SharedGuestMemory>)
    }

    fn read_bytes(&self, addr: u64, buf: &mut [u8]) -> Result<(), MemoryError> {
        if buf.is_empty() {
            return Ok(());
        }
        let end = addr.checked_add(buf.len() as u64).ok_or(MemoryError::OutOfBounds {
            addr,
            len: buf.len(),
        })?;
        if end <= self.shared.low_ram_limit {
            return self.shared.ram.read_bytes(addr, buf);
        }
        if addr < SPARSE_VA_MIN {
            return Err(MemoryError::OutOfBounds {
                addr,
                len: buf.len(),
            });
        }
        let ps = self.shared.granule.page_size();
        let st = self.shared.pt_state.lock().unwrap();
        let mut off = 0usize;
        while off < buf.len() {
            let cur_va = addr + off as u64;
            let page_va = cur_va & !(ps - 1);
            let page_off = (cur_va - page_va) as usize;
            let chunk = ((ps as usize) - page_off).min(buf.len() - off);
            let Some(&pa) = st.sparse_va_to_pa.get(&page_va) else {
                return Err(MemoryError::OutOfBounds {
                    addr: cur_va,
                    len: chunk,
                });
            };
            self.shared
                .ram
                .read_bytes(pa + page_off as u64, &mut buf[off..off + chunk])?;
            off += chunk;
        }
        Ok(())
    }

    fn write_bytes(&mut self, addr: u64, data: &[u8]) -> Result<(), MemoryError> {
        if data.is_empty() {
            return Ok(());
        }
        let end = addr.checked_add(data.len() as u64).ok_or(MemoryError::OutOfBounds {
            addr,
            len: data.len(),
        })?;
        if end <= self.shared.low_ram_limit {
            return self.shared.ram.write_bytes(addr, data);
        }
        if addr < SPARSE_VA_MIN {
            return Err(MemoryError::OutOfBounds {
                addr,
                len: data.len(),
            });
        }
        let ps = self.shared.granule.page_size();
        let st = self.shared.pt_state.lock().unwrap();
        let mut off = 0usize;
        while off < data.len() {
            let cur_va = addr + off as u64;
            let page_va = cur_va & !(ps - 1);
            let page_off = (cur_va - page_va) as usize;
            let chunk = ((ps as usize) - page_off).min(data.len() - off);
            let Some(&pa) = st.sparse_va_to_pa.get(&page_va) else {
                return Err(MemoryError::OutOfBounds {
                    addr: cur_va,
                    len: chunk,
                });
            };
            self.shared
                .ram
                .write_bytes(pa + page_off as u64, &data[off..off + chunk])?;
            off += chunk;
        }
        Ok(())
    }

    fn map_pages(&mut self, addr: u64, len: u64, perms: PagePerms) -> Result<(), MemoryError> {
        let ps = self.shared.granule.page_size();
        if (addr & (ps - 1)) != 0 || (len & (ps - 1)) != 0 {
            return Err(MemoryError::Unaligned { addr });
        }
        let end = addr.checked_add(len).ok_or(MemoryError::OutOfBounds {
            addr,
            len: len as usize,
        })?;
        let is_low = addr >= USER_MIN_ADDR && end <= self.shared.low_ram_limit;
        let is_sparse = self.supports_sparse_va()
            && addr >= SPARSE_VA_MIN
            && end <= self.shared.granule.max_va();
        if !is_low && !is_sparse {
            return Err(MemoryError::OutOfBounds {
                addr,
                len: len as usize,
            });
        }
        let mut st = self.shared.pt_state.lock().unwrap();
        let ram_total = self.shared.ram_size;
        if is_low {
            #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
            {
                // SAFETY: `pt_state` mutex serializes all writes to supervisor RAM `[0, USER_MIN_ADDR)`.
                let sup = unsafe {
                    core::slice::from_raw_parts_mut(self.shared.ram.ptr, USER_MIN_ADDR as usize)
                };
                let mut cur = addr;
                while cur < end {
                    st.pt.map_page(sup, cur, cur, perms)?;
                    cur += ps;
                }
            }
            #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
            {
                let HvfPtState {
                    pt,
                    supervisor_ram,
                    ..
                } = &mut *st;
                let mut cur = addr;
                while cur < end {
                    pt.map_page(supervisor_ram, cur, cur, perms)?;
                    cur += ps;
                }
            }
            st.record_mapped(addr, end);
        } else {
            let mut cur = addr;
            let zeros = [0u8; 4096];
            while cur < end {
                let pa = if let Some(&existing) = st.sparse_va_to_pa.get(&cur) {
                    existing
                } else {
                    let frame = if let Some(recycled) = st.sparse_free_frames.pop() {
                        recycled
                    } else if st.sparse_next_pa.saturating_add(ps) <= ram_total {
                        let p = st.sparse_next_pa;
                        st.sparse_next_pa += ps;
                        p
                    } else {
                        return Err(MemoryError::OutOfBounds {
                            addr: cur,
                            len: ps as usize,
                        });
                    };
                    let mut zoff = 0u64;
                    while zoff < ps {
                        let _ = self.shared.ram.write_bytes(frame + zoff, &zeros);
                        zoff += zeros.len() as u64;
                    }
                    st.sparse_va_to_pa.insert(cur, frame);
                    frame
                };
                #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
                {
                    // SAFETY: `pt_state` mutex serializes supervisor RAM `[0, USER_MIN_ADDR)`.
                    let sup = unsafe {
                        core::slice::from_raw_parts_mut(
                            self.shared.ram.ptr,
                            USER_MIN_ADDR as usize,
                        )
                    };
                    st.pt.map_page(sup, cur, pa, perms)?;
                }
                #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
                {
                    let HvfPtState {
                        pt,
                        supervisor_ram,
                        ..
                    } = &mut *st;
                    pt.map_page(supervisor_ram, cur, pa, perms)?;
                }
                cur += ps;
            }
        }
        self.shared.pt_gen.fetch_add(1, Ordering::Release);
        Ok(())
    }

    fn unmap_pages(&mut self, addr: u64, len: u64) -> Result<(), MemoryError> {
        let ps = self.shared.granule.page_size();
        if (addr & (ps - 1)) != 0 || (len & (ps - 1)) != 0 {
            return Err(MemoryError::Unaligned { addr });
        }
        let end = addr.checked_add(len).ok_or(MemoryError::OutOfBounds {
            addr,
            len: len as usize,
        })?;
        let is_low = addr >= USER_MIN_ADDR && end <= self.shared.low_ram_limit;
        let is_sparse = self.supports_sparse_va()
            && addr >= SPARSE_VA_MIN
            && end <= self.shared.granule.max_va();
        if !is_low && !is_sparse {
            return Err(MemoryError::OutOfBounds {
                addr,
                len: len as usize,
            });
        }
        let mut st = self.shared.pt_state.lock().unwrap();
        if is_low {
            #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
            {
                // SAFETY: `pt_state` mutex serializes all writes to supervisor RAM `[0, USER_MIN_ADDR)`.
                let sup = unsafe {
                    core::slice::from_raw_parts_mut(self.shared.ram.ptr, USER_MIN_ADDR as usize)
                };
                let mut cur = addr;
                while cur < end {
                    st.pt.unmap_page(sup, cur)?;
                    cur += ps;
                }
                let cuts = st.take_overlapping_shared(addr, end);
                for (cs, ce) in cuts {
                    let _ = self.shared.ram.restore_anon_overlay(cs, ce - cs, ps);
                }
            }
            #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
            {
                let HvfPtState {
                    pt,
                    supervisor_ram,
                    ..
                } = &mut *st;
                let mut cur = addr;
                while cur < end {
                    pt.unmap_page(supervisor_ram, cur)?;
                    cur += ps;
                }
                let _ = st.take_overlapping_shared(addr, end);
            }
            self.shared.pt_gen.fetch_add(1, Ordering::Release);
        } else {
            // O(log N) for unbacked PROT_NONE sparse reservations: only touch actually backed pages.
            let backed: Vec<(u64, u64)> = st
                .sparse_va_to_pa
                .range(addr..end)
                .map(|(&va, &pa)| (va, pa))
                .collect();
            if !backed.is_empty() {
                for (va, pa) in backed {
                    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
                    {
                        // SAFETY: `pt_state` mutex serializes supervisor RAM `[0, USER_MIN_ADDR)`.
                        let sup = unsafe {
                            core::slice::from_raw_parts_mut(
                                self.shared.ram.ptr,
                                USER_MIN_ADDR as usize,
                            )
                        };
                        st.pt.unmap_page(sup, va)?;
                    }
                    #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
                    {
                        let HvfPtState {
                            pt,
                            supervisor_ram,
                            ..
                        } = &mut *st;
                        pt.unmap_page(supervisor_ram, va)?;
                    }
                    st.sparse_va_to_pa.remove(&va);
                    st.sparse_free_frames.push(pa);
                }
                self.shared.pt_gen.fetch_add(1, Ordering::Release);
            }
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
        let ps = self.shared.granule.page_size();
        if (addr & (ps - 1)) != 0 || (len & (ps - 1)) != 0 || (file_offset & (ps - 1)) != 0 {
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
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        {
            let ok = self
                .shared
                .ram
                .map_file_overlay(addr, len, raw_fd, file_offset, true, writable, ps)?;
            if ok {
                self.shared.pt_state.lock().unwrap().record_shared(addr, end);
            }
            Ok(ok)
        }
        #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
        {
            let _ = (raw_fd, writable);
            Ok(false)
        }
    }

    fn map_private_file(
        &mut self,
        addr: u64,
        len: u64,
        raw_fd: i32,
        file_offset: u64,
    ) -> Result<bool, MemoryError> {
        let ps = self.shared.granule.page_size();
        if (addr & (ps - 1)) != 0 || (len & (ps - 1)) != 0 || (file_offset & (ps - 1)) != 0 {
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
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        {
            let ok = self
                .shared
                .ram
                .map_file_overlay(addr, len, raw_fd, file_offset, false, false, ps)?;
            if ok {
                self.shared.pt_state.lock().unwrap().record_shared(addr, end);
            }
            Ok(ok)
        }
        #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
        {
            let _ = raw_fd;
            Ok(false)
        }
    }

    fn unmap_shared_file(&mut self, addr: u64, len: u64) -> Result<(), MemoryError> {
        let ps = self.shared.granule.page_size();
        if (addr & (ps - 1)) != 0 || (len & (ps - 1)) != 0 {
            return Err(MemoryError::Unaligned { addr });
        }
        let end = addr.checked_add(len).ok_or(MemoryError::OutOfBounds {
            addr,
            len: len as usize,
        })?;
        let cuts = self
            .shared
            .pt_state
            .lock()
            .unwrap()
            .take_overlapping_shared(addr, end);
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        for (cs, ce) in cuts {
            self.shared.ram.restore_anon_overlay(cs, ce - cs, ps)?;
        }
        #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
        let _ = cuts;
        Ok(())
    }

    fn set_fs_base(&mut self, base: u64) -> Result<(), MemoryError> {
        self.tpidr_el0 = base;
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        {
            // SAFETY: Sets `TPIDR_EL0` on our owned HVF vCPU.
            unsafe {
                let _ = hvf_sys::hv_vcpu_set_sys_reg(
                    self.raw_vcpu,
                    hvf_sys::HvSysReg::TpidrEl0,
                    base,
                );
            }
        }
        Ok(())
    }

    fn fs_base(&self) -> u64 {
        self.tpidr_el0
    }

    fn read_vvar_clock(&self, clk_id: i32) -> Option<(i64, i64)> {
        let guard = self.shared.vvar.lock().unwrap();
        let st = guard.as_ref()?;
        let (base_sec, base_nsec) = match clk_id {
            CLOCK_MONOTONIC | CLOCK_MONOTONIC_RAW | CLOCK_MONOTONIC_COARSE | CLOCK_BOOTTIME => {
                (st.vvar.mono_sec, st.vvar.mono_nsec)
            }
            CLOCK_REALTIME | CLOCK_REALTIME_COARSE => (st.vvar.real_sec, st.vvar.real_nsec),
            _ => return None,
        };
        let elapsed_ns: u64 = if (st.vvar.flags & VVAR_FLAG_TSC_VALID) != 0 {
            let (now_cnt, _) = Self::sample_arm_counter();
            let delta = now_cnt.saturating_sub(st.vvar.base_tsc);
            ((u128::from(delta) * u128::from(st.vvar.tsc_mult)) >> st.vvar.tsc_shift) as u64
        } else {
            st.anchor.elapsed().as_nanos() as u64
        };
        let total_ns = (base_nsec.max(0) as u64).saturating_add(elapsed_ns);
        let sec = base_sec.saturating_add((total_ns / 1_000_000_000) as i64);
        let nsec = (total_ns % 1_000_000_000) as i64;
        Some((sec, nsec))
    }
}

impl HypervisorVcpu for HvfVcpu {
    fn arch(&self) -> Arch {
        Arch::Aarch64
    }

    fn vcpu_id(&self) -> u32 {
        self.vcpu_id
    }

    fn enter_user(&mut self, entry_pc: u64, initial_sp: u64) -> Result<(), String> {
        let regs = Aarch64Regs {
            x: [0; 31],
            sp: initial_sp,
            pc: entry_pc,
            pstate: 0, // EL0t (M[3:0] = 0b0000), interrupts unmasked
            tpidr_el0: self.tpidr_el0,
        };
        self.enter_user_with_regs(&VcpuRegs::Aarch64(regs))
    }

    fn enter_user_with_regs(&mut self, regs: &VcpuRegs) -> Result<(), String> {
        let VcpuRegs::Aarch64(r) = regs else {
            return Err(HvfError::WrongArchitecture.to_string());
        };
        self.tpidr_el0 = r.tpidr_el0;

        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        {
            use crate::hvf_sys::{
                hv_vcpu_set_reg, hv_vcpu_set_sys_reg, HvReg, HvSysReg, HV_SUCCESS,
            };
            for (i, &val) in r.x.iter().enumerate() {
                let reg = HvReg::gpr(i).unwrap();
                // SAFETY: `self.raw_vcpu` is a live HVF vCPU.
                let rc = unsafe { hv_vcpu_set_reg(self.raw_vcpu, reg, val) };
                if rc != HV_SUCCESS {
                    return Err(HvfError::HvfCallFailed {
                        op: "hv_vcpu_set_reg",
                        code: rc,
                    }
                    .to_string());
                }
            }
            // SAFETY: Set PC, CPSR (EL0t), SP_EL0, and TPIDR_EL0; if Stage-1 page tables
            // changed since this vCPU last flushed its TLB, bounce through the EL1 flush
            // trampoline (`ic iallu; tlbi vmalle1; dsb ish; isb; eret`) first!
            let cur_gen = self.shared.pt_gen.load(Ordering::Acquire);
            unsafe {
                let _ = hv_vcpu_set_sys_reg(self.raw_vcpu, HvSysReg::SpEl0, r.sp);
                let _ = hv_vcpu_set_sys_reg(self.raw_vcpu, HvSysReg::TpidrEl0, r.tpidr_el0);
                if cur_gen != self.last_pt_gen {
                    self.last_pt_gen = cur_gen;
                    let _ = hv_vcpu_set_sys_reg(self.raw_vcpu, HvSysReg::ElrEl1, r.pc);
                    let _ = hv_vcpu_set_sys_reg(self.raw_vcpu, HvSysReg::SpsrEl1, r.pstate & !0x1F);
                    let _ = hv_vcpu_set_reg(
                        self.raw_vcpu,
                        HvReg::Pc,
                        VBAR_GPA + VBAR_TLB_FLUSH_OFFSET,
                    );
                    // EL1h (M[3:0] = 0b0101) with DAIF masked (0x3C0) -> executes flush + eret!
                    let _ = hv_vcpu_set_reg(self.raw_vcpu, HvReg::Cpsr, 0x3C5);
                } else {
                    let _ = hv_vcpu_set_reg(self.raw_vcpu, HvReg::Pc, r.pc);
                    let _ = hv_vcpu_set_reg(self.raw_vcpu, HvReg::Cpsr, r.pstate & !0x1F);
                }
            }
            Ok(())
        }

        #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
        {
            let _ = r;
            Err(HvfError::UnsupportedPlatform.to_string())
        }
    }

    fn run_until_exit(&mut self) -> Result<HypervisorExit, String> {
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        {
            use crate::hvf_sys::{
                hv_vcpu_get_reg, hv_vcpu_get_sys_reg, hv_vcpu_run, hv_vcpu_set_reg, HvExitReason,
                HvReg, HvSysReg, HV_SUCCESS,
            };
            const EC_SYS64: u8 = 0x18;
            loop {
                // SAFETY: `self.raw_vcpu` is a configured HVF vCPU.
                let rc = unsafe { hv_vcpu_run(self.raw_vcpu) };
                if rc != HV_SUCCESS {
                    return Err(HvfError::HvfCallFailed {
                        op: "hv_vcpu_run",
                        code: rc,
                    }
                    .to_string());
                }
                // SAFETY: `self.exit_ptr` is populated by `hv_vcpu_run`.
                let exit = unsafe { *self.exit_ptr };
                match exit.reason {
                    HvExitReason::VtimerActivated => continue,
                    HvExitReason::Canceled => {
                        if self.kicker.kick_requested.swap(false, Ordering::AcqRel) {
                            let mut cpsr = 0u64;
                            // SAFETY: Reading CPSR on paused HVF vCPU to verify EL0t before interrupting.
                            unsafe {
                                let _ = hv_vcpu_get_reg(self.raw_vcpu, HvReg::Cpsr, &mut cpsr);
                            }
                            if (cpsr & 0x1F) == 0 {
                                let mut pc = 0u64;
                                let mut sp_el0 = 0u64;
                                let mut tpidr = self.tpidr_el0;
                                // SAFETY: Reading paused EL0 architectural registers for signal delivery.
                                unsafe {
                                    let _ = hv_vcpu_get_reg(self.raw_vcpu, HvReg::Pc, &mut pc);
                                    let _ = hv_vcpu_get_sys_reg(
                                        self.raw_vcpu,
                                        HvSysReg::SpEl0,
                                        &mut sp_el0,
                                    );
                                    let _ = hv_vcpu_get_sys_reg(
                                        self.raw_vcpu,
                                        HvSysReg::TpidrEl0,
                                        &mut tpidr,
                                    );
                                }
                                let mut regs = Aarch64Regs {
                                    x: [0; 31],
                                    sp: sp_el0,
                                    pc,
                                    pstate: cpsr,
                                    tpidr_el0: tpidr,
                                };
                                for i in 0..31 {
                                    // SAFETY: Reading GPR X0..X30 on paused HVF vCPU.
                                    unsafe {
                                        let _ = hv_vcpu_get_reg(
                                            self.raw_vcpu,
                                            HvReg::gpr(i).unwrap(),
                                            &mut regs.x[i],
                                        );
                                    }
                                }
                                return Ok(HypervisorExit::Interrupted(VcpuRegs::Aarch64(regs)));
                            }
                            // Guest was mid-EL1-trampoline; re-arm kick for the next exit.
                            self.kicker.kick_requested.store(true, Ordering::Release);
                        }
                        continue;
                    }
                    HvExitReason::Exception => {
                        let esr_el2 = DecodedEsr::decode(exit.exception.syndrome);
                        if esr_el2.hvc_imm() == Some(HVC_IMM_SYSCALL) {
                            let mut esr_el1 = 0u64;
                            let mut elr_el1 = 0u64;
                            let mut far_el1 = 0u64;
                            let mut spsr_el1 = 0u64;
                            let mut sp_el0 = 0u64;
                            let mut tpidr = 0u64;
                            // SAFETY: Reading architectural EL1/EL0 state on paused vCPU.
                            unsafe {
                                let _ = hv_vcpu_get_sys_reg(self.raw_vcpu, HvSysReg::EsrEl1, &mut esr_el1);
                                let _ = hv_vcpu_get_sys_reg(self.raw_vcpu, HvSysReg::ElrEl1, &mut elr_el1);
                                let _ = hv_vcpu_get_sys_reg(self.raw_vcpu, HvSysReg::FarEl1, &mut far_el1);
                                let _ = hv_vcpu_get_sys_reg(self.raw_vcpu, HvSysReg::SpsrEl1, &mut spsr_el1);
                                let _ = hv_vcpu_get_sys_reg(self.raw_vcpu, HvSysReg::SpEl0, &mut sp_el0);
                                let _ = hv_vcpu_get_sys_reg(self.raw_vcpu, HvSysReg::TpidrEl0, &mut tpidr);
                            }
                            let decoded_el1 = DecodedEsr::decode(esr_el1);
                            if decoded_el1.is_linux_svc() {
                                let mut regs = Aarch64Regs {
                                    x: [0; 31],
                                    sp: sp_el0,
                                    pc: elr_el1,
                                    pstate: spsr_el1,
                                    tpidr_el0: tpidr,
                                };
                                for i in 0..31 {
                                    // SAFETY: Reading GPR X0..X30 on paused vCPU.
                                    unsafe {
                                        let _ = hv_vcpu_get_reg(
                                            self.raw_vcpu,
                                            HvReg::gpr(i).unwrap(),
                                            &mut regs.x[i],
                                        );
                                    }
                                }
                                return Ok(HypervisorExit::Syscall(VcpuRegs::Aarch64(regs)));
                            }
                            // Emulate Linux EL0 CPUID `MRS Rt, ID_AA64*_EL1` / `MIDR_EL1`
                            // (op0=3, op1=0, crn=0, dir=1) used by Go (`podman`), OpenSSL,
                            // BoringSSL, and Rust `is_aarch64_feature_detected!`.
                            if decoded_el1.ec == EC_SYS64 && (decoded_el1.iss & 1) == 1 {
                                let op0 = (decoded_el1.iss >> 20) & 3;
                                let op2 = (decoded_el1.iss >> 17) & 7;
                                let op1 = (decoded_el1.iss >> 14) & 7;
                                let crn = (decoded_el1.iss >> 10) & 0xF;
                                let rt = ((decoded_el1.iss >> 5) & 0x1F) as usize;
                                let crm = (decoded_el1.iss >> 1) & 0xF;
                                if op0 == 3 && op1 == 0 && crn == 0 {
                                    let val: u64 = match (crm, op2) {
                                        (0, 0) => 0x610F_0000,           // MIDR_EL1 (Apple)
                                        (4, 0) => 0x0000_0000_0001_0000, // ID_AA64PFR0_EL1 (FP+ASIMD)
                                        (6, 0) => 0x0001_1001_1111_2120, // ID_AA64ISAR0_EL1 (AES/SHA1/SHA2/CRC32/ATOMICS/RDM/SHA3/DP)
                                        (6, 1) => 0x0000_0000_0000_0011, // ID_AA64ISAR1_EL1 (DPB/JSCVT)
                                        _ => 0,
                                    };
                                    // SAFETY: Writes emulated CPUID result to `Rt` and advances `ELR_EL1` past `MRS` before `eret`.
                                    unsafe {
                                        if let Some(reg) = HvReg::gpr(rt) {
                                            let _ = hv_vcpu_set_reg(self.raw_vcpu, reg, val);
                                        }
                                        let _ = crate::hvf_sys::hv_vcpu_set_sys_reg(
                                            self.raw_vcpu,
                                            HvSysReg::ElrEl1,
                                            elr_el1.wrapping_add(4),
                                        );
                                    }
                                    continue;
                                }
                            }
                            return Ok(HypervisorExit::GuestFault {
                                vector: decoded_el1.ec,
                                name: decoded_el1.fault_name(),
                                pc: elr_el1,
                                fault_addr: far_el1,
                                error_code: u64::from(decoded_el1.iss),
                            });
                        }
                        // Trapped EL0 `DC ZVA` / system register instruction (`EC_SYS64`):
                        // emulate `DC ZVA` (zeroing 64-byte cache line in user RAM) and advance PC.
                        if esr_el2.ec == EC_SYS64 {
                            let op0 = (esr_el2.iss >> 20) & 3;
                            let op2 = (esr_el2.iss >> 17) & 7;
                            let op1 = (esr_el2.iss >> 14) & 7;
                            let crn = (esr_el2.iss >> 10) & 0xF;
                            let crm = (esr_el2.iss >> 1) & 0xF;
                            let rt = ((esr_el2.iss >> 5) & 0x1F) as usize;
                            // DC ZVA encoding: op0=1, op1=3, CRn=7, CRm=4, op2=1
                            if op0 == 1 && op1 == 3 && crn == 7 && crm == 4 && op2 == 1 {
                                let mut target = 0u64;
                                if let Some(reg) = HvReg::gpr(rt) {
                                    // SAFETY: Reading DC ZVA target address register on paused vCPU.
                                    unsafe {
                                        let _ = hv_vcpu_get_reg(self.raw_vcpu, reg, &mut target);
                                    }
                                }
                                let line_addr = target & !63u64;
                                if self.shared.ram.write_bytes(line_addr, &[0u8; 64]).is_ok() {
                                    let mut pc = 0u64;
                                    // SAFETY: Advance EL0 PC past emulated `DC ZVA`.
                                    unsafe {
                                        let _ = hv_vcpu_get_reg(self.raw_vcpu, HvReg::Pc, &mut pc);
                                        let _ = hv_vcpu_set_reg(self.raw_vcpu, HvReg::Pc, pc.wrapping_add(4));
                                    }
                                    continue;
                                }
                            }
                        }
                        if matches!(
                            esr_el2.ec,
                            EC_IABT_LOW | EC_IABT_CUR | EC_DABT_LOW | EC_DABT_CUR
                        ) {
                            let mut pc = 0u64;
                            // SAFETY: Reading faulting PC on paused vCPU.
                            unsafe {
                                let _ = hv_vcpu_get_reg(self.raw_vcpu, HvReg::Pc, &mut pc);
                            }
                            return Ok(HypervisorExit::GuestFault {
                                vector: esr_el2.ec,
                                name: esr_el2.fault_name(),
                                pc,
                                fault_addr: exit.exception.virtual_address,
                                error_code: u64::from(esr_el2.iss),
                            });
                        }
                        return Ok(HypervisorExit::Halted);
                    }
                    HvExitReason::Unknown => return Ok(HypervisorExit::Halted),
                }
            }
        }

        #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
        {
            let _ = (EC_DABT_CUR, EC_DABT_LOW, EC_IABT_CUR, EC_IABT_LOW);
            Err(HvfError::UnsupportedPlatform.to_string())
        }
    }

    fn complete_syscall(&mut self, ret: i64) -> Result<(), String> {
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        {
            // SAFETY: Writes Linux AArch64 return register `X0` before `eret` resumes EL0.
            // If Stage-1 PTEs changed during this syscall (e.g. `mmap`/`mprotect`/`munmap`),
            // redirect EL1 `PC` to `VBAR_GPA + 0x408` (`ic iallu; tlbi vmalle1; dsb ish; isb; eret`)
            // so stale A18 Pro hardware TLB/I-cache entries never cause spurious permission faults!
            let cur_gen = self.shared.pt_gen.load(Ordering::Acquire);
            let rc = unsafe {
                if cur_gen != self.last_pt_gen {
                    self.last_pt_gen = cur_gen;
                    let _ = hvf_sys::hv_vcpu_set_reg(
                        self.raw_vcpu,
                        hvf_sys::HvReg::Pc,
                        VBAR_GPA + VBAR_TLB_FLUSH_OFFSET,
                    );
                }
                hvf_sys::hv_vcpu_set_reg(self.raw_vcpu, hvf_sys::HvReg::X0, ret as u64)
            };
            if rc != hvf_sys::HV_SUCCESS {
                return Err(HvfError::HvfCallFailed {
                    op: "hv_vcpu_set_reg(X0)",
                    code: rc,
                }
                .to_string());
            }
            Ok(())
        }
        #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
        {
            let _ = ret;
            Err(HvfError::UnsupportedPlatform.to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exception::{load_aarch64_elf64, translate_aarch64_syscall, EC_DABT_LOW, EC_SVC64};
    use hypercage_abi::elf::build_minimal_elf64_aarch64;
    use hypercage_abi::syscall::{SYS_EXIT_GROUP, SYS_GETPID, SYS_WRITE};

    struct TestAarch64Mem {
        ram: Vec<u8>,
        pt: Aarch64PageTableManager,
        tpidr: u64,
    }

    impl TestAarch64Mem {
        fn new(ram_size: usize, granule: Granule) -> Self {
            let mut ram = vec![0u8; ram_size];
            let pt = Aarch64PageTableManager::init(&mut ram, granule).unwrap();
            Self { ram, pt, tpidr: 0 }
        }
    }

    impl GuestMemory for TestAarch64Mem {
        fn ram_size(&self) -> u64 {
            self.ram.len() as u64
        }

        fn read_bytes(&self, addr: u64, buf: &mut [u8]) -> Result<(), MemoryError> {
            let start = addr as usize;
            let end = start
                .checked_add(buf.len())
                .ok_or(MemoryError::OutOfBounds {
                    addr,
                    len: buf.len(),
                })?;
            if end > self.ram.len() {
                return Err(MemoryError::OutOfBounds {
                    addr,
                    len: buf.len(),
                });
            }
            buf.copy_from_slice(&self.ram[start..end]);
            Ok(())
        }

        fn write_bytes(&mut self, addr: u64, data: &[u8]) -> Result<(), MemoryError> {
            let start = addr as usize;
            let end = start
                .checked_add(data.len())
                .ok_or(MemoryError::OutOfBounds {
                    addr,
                    len: data.len(),
                })?;
            if end > self.ram.len() {
                return Err(MemoryError::OutOfBounds {
                    addr,
                    len: data.len(),
                });
            }
            self.ram[start..end].copy_from_slice(data);
            Ok(())
        }

        fn map_pages(&mut self, addr: u64, len: u64, perms: PagePerms) -> Result<(), MemoryError> {
            let ps = self.pt.page_size();
            let mut cur = addr;
            while cur < addr + len {
                self.pt.map_page(&mut self.ram, cur, cur, perms)?;
                cur += ps;
            }
            Ok(())
        }

        fn unmap_pages(&mut self, addr: u64, len: u64) -> Result<(), MemoryError> {
            let ps = self.pt.page_size();
            let mut cur = addr;
            while cur < addr + len {
                self.pt.unmap_page(&mut self.ram, cur)?;
                cur += ps;
            }
            Ok(())
        }

        fn set_fs_base(&mut self, base: u64) -> Result<(), MemoryError> {
            self.tpidr = base;
            Ok(())
        }

        fn fs_base(&self) -> u64 {
            self.tpidr
        }
    }

    #[test]
    fn aarch64_4k_and_16k_page_tables_enforce_wx_and_el0_isolation() {
        for granule in [Granule::Size4KiB, Granule::Size16KiB] {
            let ps = granule.page_size();
            let mut ram = vec![0u8; 8 * 1024 * 1024];
            let mut pt = Aarch64PageTableManager::init(&mut ram, granule).unwrap();

            // Null page is unmapped; VBAR_EL1 is supervisor RX (never user).
            assert_eq!(pt.lookup_page(&ram, 0), None);
            let vbar_perms = pt.lookup_page(&ram, VBAR_GPA & !(ps - 1)).unwrap();
            assert!(!vbar_perms.user && vbar_perms.exec && !vbar_perms.write);

            // Map EL0 RX and RW pages cleanly.
            let code_va = USER_MIN_ADDR;
            let data_va = USER_MIN_ADDR + ps;
            pt.map_page(&mut ram, code_va, code_va, PagePerms::USER_RX)
                .unwrap();
            pt.map_page(&mut ram, data_va, data_va, PagePerms::USER_RW)
                .unwrap();
            assert_eq!(pt.lookup_page(&ram, code_va), Some(PagePerms::USER_RX));
            assert_eq!(pt.lookup_page(&ram, data_va), Some(PagePerms::USER_RW));

            // W^X violation must be rejected.
            let wx = PagePerms {
                read: true,
                write: true,
                exec: true,
                user: true,
            };
            assert_eq!(
                pt.map_page(&mut ram, data_va + ps, data_va + ps, wx),
                Err(MemoryError::WxViolation)
            );

            // Unmapping clears the leaf descriptor.
            pt.unmap_page(&mut ram, data_va).unwrap();
            assert_eq!(pt.lookup_page(&ram, data_va), None);
        }
    }

    #[test]
    fn aarch64_esr_svc_decoder_and_syscall_abi_translation() {
        // EC=0x15 (SVC64), IL=1, imm16=0 -> ESR = (0x15 << 26) | (1 << 25)
        let svc_esr = (u64::from(EC_SVC64) << 26) | (1u64 << 25);
        let decoded = DecodedEsr::decode(svc_esr);
        assert!(decoded.is_linux_svc());
        assert_eq!(decoded.ec, EC_SVC64);

        // Data abort from EL0: EC=0x24, DFSC=0x07 (Translation fault level 3)
        let dabt_esr = (u64::from(EC_DABT_LOW) << 26) | (1u64 << 25) | 0x07;
        let dabt = DecodedEsr::decode(dabt_esr);
        assert!(!dabt.is_linux_svc());
        assert_eq!(dabt.fault_name(), "Data Abort");

        // EL1 vector table trampoline at offset 0x400: `hvc #0x10; eret`
        let vbar = build_el1_vector_table();
        let insn0 = u32::from_le_bytes(vbar[0x400..0x404].try_into().unwrap());
        let insn1 = u32::from_le_bytes(vbar[0x404..0x408].try_into().unwrap());
        assert_eq!(insn0, 0xD400_0202);
        assert_eq!(insn1, 0xD69F_03E0);

        // AArch64 `write(1, 0x200000, 5)` (X8 = 64) -> canonical x86_64 `SYS_WRITE` (1)
        let mut regs = Aarch64Regs::default();
        regs.x[8] = 64;
        regs.x[0] = 1;
        regs.x[1] = 0x20_0000;
        regs.x[2] = 5;
        let canon = translate_aarch64_syscall(&regs).unwrap();
        assert_eq!(canon.syscall_nr(), SYS_WRITE);
        assert_eq!(canon.syscall_args()[0..3], [1, 0x20_0000, 5]);

        // AArch64 `getpid` (172) and `exit_group` (94)
        regs.x[8] = 172;
        assert_eq!(translate_aarch64_syscall(&regs).unwrap().syscall_nr(), SYS_GETPID);
        regs.x[8] = 94;
        assert_eq!(
            translate_aarch64_syscall(&regs).unwrap().syscall_nr(),
            SYS_EXIT_GROUP
        );
    }

    #[test]
    fn aarch64_elf64_loader_maps_code_and_stack() {
        // Minimal AArch64 code: `mov x8, #94; mov x0, #42; svc #0`
        let code: [u8; 12] = [
            0xC8, 0x0B, 0x80, 0xD2, // mov x8, #94 (exit_group)
            0x40, 0x05, 0x80, 0xD2, // mov x0, #42
            0x01, 0x00, 0x00, 0xD4, // svc #0
        ];
        let elf = build_minimal_elf64_aarch64(&code, 0x0040_0000);
        let mut mem = TestAarch64Mem::new(8 * 1024 * 1024, Granule::Size16KiB);
        let loaded = load_aarch64_elf64(
            &mut mem,
            &elf,
            &["/bin/hello".to_string(), "arg1".to_string()],
            Granule::Size16KiB.page_size(),
        )
        .unwrap();

        assert_eq!(loaded.entry_pc, 0x0040_0000);
        assert_eq!(loaded.initial_sp % 16, 0);
        // Verify code bytes mapped RX and argc == 2 on initial EL0 stack.
        let mut readback = [0u8; 12];
        mem.read_bytes(0x0040_0000, &mut readback).unwrap();
        assert_eq!(readback, code);
        assert_eq!(mem.pt.lookup_page(&mem.ram, 0x0040_0000), Some(PagePerms::USER_RX));
        assert_eq!(mem.read_u64(loaded.initial_sp).unwrap(), 2);
    }

    #[test]
    fn aarch64_page_tables_reject_va_overflow_and_loader_merges_16k_boundary_segments() {
        // 1. Out-of-range VA must return OutOfBounds instead of silently wrapping.
        let mut ram = vec![0u8; 8 * 1024 * 1024];
        let mut pt16 = Aarch64PageTableManager::init(&mut ram, Granule::Size16KiB).unwrap();
        assert!(matches!(
            pt16.map_page(&mut ram, 1u64 << 47, USER_MIN_ADDR, PagePerms::USER_RW),
            Err(MemoryError::OutOfBounds { .. })
        ));
        assert_eq!(pt16.lookup_page(&ram, 1u64 << 47), None);

        // 2. Two adjacent 4 KiB-aligned RO+RO segments sharing a 16 KiB Apple Silicon page
        //    must preserve the first segment's bytes instead of zeroing the boundary page!
        let mut img = vec![0u8; 0x3000];
        img[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
        img[4] = 2; // ELFCLASS64
        img[5] = 1; // ELFDATA2LSB
        img[6] = 1; // EV_CURRENT
        img[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        img[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
        img[20..24].copy_from_slice(&1u32.to_le_bytes());
        img[24..32].copy_from_slice(&0x0040_0000u64.to_le_bytes()); // e_entry
        img[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        img[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
        img[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        img[56..58].copy_from_slice(&2u16.to_le_bytes()); // e_phnum = 2

        let write_phdr = |buf: &mut [u8], idx: usize, flags: u32, off: u64, vaddr: u64, sz: u64| {
            let p = 64 + idx * 56;
            buf[p..p + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
            buf[p + 4..p + 8].copy_from_slice(&flags.to_le_bytes());
            buf[p + 8..p + 16].copy_from_slice(&off.to_le_bytes());
            buf[p + 16..p + 24].copy_from_slice(&vaddr.to_le_bytes());
            buf[p + 24..p + 32].copy_from_slice(&vaddr.to_le_bytes());
            buf[p + 32..p + 40].copy_from_slice(&sz.to_le_bytes());
            buf[p + 40..p + 48].copy_from_slice(&sz.to_le_bytes());
            buf[p + 48..p + 56].copy_from_slice(&0x1000u64.to_le_bytes());
        };
        // Segment 0: RX at 0x0040_0000..0x0040_0010; Segment 1: RO at 0x0040_1000..0x0040_1010
        // Both fall inside the same 16 KiB page `0x0040_0000..0x0040_4000`!
        img[0x1000..0x1008].copy_from_slice(b"SEG0DATA");
        img[0x2000..0x2008].copy_from_slice(b"SEG1DATA");
        write_phdr(&mut img, 0, 5, 0x1000, 0x0040_0000, 8); // PF_R | PF_X
        write_phdr(&mut img, 1, 4, 0x2000, 0x0040_1000, 8); // PF_R

        let mut mem = TestAarch64Mem::new(8 * 1024 * 1024, Granule::Size16KiB);
        load_aarch64_elf64(&mut mem, &img, &["/bin/t".into()], Granule::Size16KiB.page_size())
            .expect("16 KiB boundary merge should succeed");
        let mut s0 = [0u8; 8];
        let mut s1 = [0u8; 8];
        mem.read_bytes(0x0040_0000, &mut s0).unwrap();
        mem.read_bytes(0x0040_1000, &mut s1).unwrap();
        assert_eq!(&s0, b"SEG0DATA", "first segment must not be zeroed by second segment!");
        assert_eq!(&s1, b"SEG1DATA");
    }

    #[test]
    fn aarch64_phase5_to_8_syscall_table_coverage() {
        use hypercage_abi::syscall::*;
        let expected: &[(u64, u64)] = &[
            (437, SYS_OPENAT2),
            (452, SYS_FCHMODAT2),
            (216, SYS_MREMAP),
            (227, SYS_MSYNC),
            (233, SYS_MADVISE),
            (288, SYS_PKEY_MPROTECT),
            (289, SYS_PKEY_ALLOC),
            (290, SYS_PKEY_FREE),
            (132, SYS_SIGALTSTACK),
            (120, SYS_SCHED_GETSCHEDULER),
            (121, SYS_SCHED_GETPARAM),
            (123, SYS_SCHED_GETAFFINITY),
            (125, SYS_SCHED_GET_PRIORITY_MAX),
            (126, SYS_SCHED_GET_PRIORITY_MIN),
            (285, SYS_COPY_FILE_RANGE),
            (286, SYS_PREADV2),
            (287, SYS_PWRITEV2),
            (32, SYS_FLOCK),
            (276, SYS_RENAMEAT2),
            (95, SYS_WAITID),
            (50, SYS_FCHDIR),
            (88, SYS_UTIMENSAT),
            (211, SYS_SENDMSG),
            (212, SYS_RECVMSG),
            (204, SYS_GETSOCKNAME),
            (205, SYS_GETPEERNAME),
            (208, SYS_SETSOCKOPT),
            (209, SYS_GETSOCKOPT),
            (45, SYS_TRUNCATE),
            (75, SYS_VMSPLICE),
            (76, SYS_SPLICE),
            (77, SYS_TEE),
            (163, SYS_GETRLIMIT),
            (164, SYS_SETRLIMIT),
            (281, SYS_EXECVEAT),
            (442, SYS_MOUNT_SETATTR),
            (117, SYS_PTRACE),
            (280, SYS_BPF),
            (282, SYS_USERFAULTFD),
        ];
        for &(arm_nr, x86_nr) in expected {
            assert_eq!(
                aarch64_to_x86_64(arm_nr),
                Some(x86_nr),
                "AArch64 syscall {arm_nr} must map to canonical x86_64 {x86_nr}"
            );
            let mut regs = Aarch64Regs::default();
            regs.x[8] = arm_nr;
            let canon = translate_aarch64_syscall(&regs).unwrap();
            assert_eq!(canon.syscall_nr(), x86_nr);
        }
    }

    #[test]
    fn aarch64_esr_abort_decoding_wx_flip_and_rt_sigframe_roundtrip() {
        use crate::exception::{
            classify_el0_fault, restore_aarch64_rt_sigframe, setup_aarch64_rt_sigframe,
            Aarch64FaultAction, BUS_ADRALN, EC_BRK64, EC_IABT_LOW, EC_UNKNOWN, ILL_ILLOPC,
            TRAP_BRKPT,
        };
        use hypercage_abi::syscall::{
            SEGV_ACCERR, SEGV_MAPERR, SIGBUS, SIGILL, SIGSEGV, SIGTRAP,
        };

        let ps = Granule::Size16KiB.page_size();
        let fault_va = USER_MIN_ADDR + ps + 0x123;
        let fault_page = fault_va & !(ps - 1);

        // 1. EL0 Data Abort translation fault (EC=0x24, DFSC=0x07, WnR=1) -> SIGSEGV SEGV_MAPERR.
        let esr_dabt_trans = DecodedEsr::decode((u64::from(EC_DABT_LOW) << 26) | (1 << 25) | (1 << 6) | 0x07);
        assert!(esr_dabt_trans.is_data_abort_el0());
        assert!(esr_dabt_trans.is_write_abort());
        assert!(esr_dabt_trans.is_translation_fault());
        assert_eq!(
            classify_el0_fault(esr_dabt_trans, fault_va, 0x40_0000, ps, false),
            Aarch64FaultAction::DeliverSignal {
                signum: SIGSEGV,
                si_code: SEGV_MAPERR,
                si_addr: fault_va,
            }
        );

        // 2. EL0 Instruction Abort permission fault (EC=0x20, IFSC=0x0F) on W^X JIT VMA -> flip to USER_RX.
        let esr_iabt_perm = DecodedEsr::decode((u64::from(EC_IABT_LOW) << 26) | (1 << 25) | 0x0F);
        assert!(esr_iabt_perm.is_inst_abort_el0());
        assert!(esr_iabt_perm.is_permission_fault());
        assert_eq!(
            classify_el0_fault(esr_iabt_perm, fault_va, fault_va, ps, true),
            Aarch64FaultAction::WxFlipPage {
                page_va: fault_page,
                target_perms: PagePerms::USER_RX,
            }
        );
        // Same fault outside a JIT VMA -> SIGSEGV SEGV_ACCERR.
        assert_eq!(
            classify_el0_fault(esr_iabt_perm, fault_va, fault_va, ps, false),
            Aarch64FaultAction::DeliverSignal {
                signum: SIGSEGV,
                si_code: SEGV_ACCERR,
                si_addr: fault_va,
            }
        );

        // 3. EL0 Data Abort write permission fault on W^X JIT VMA -> flip back to USER_RW,
        //    proving Apple Silicon 16 KiB PTEs never become W+X simultaneously!
        let esr_dabt_perm = DecodedEsr::decode((u64::from(EC_DABT_LOW) << 26) | (1 << 25) | (1 << 6) | 0x0F);
        assert_eq!(
            classify_el0_fault(esr_dabt_perm, fault_va, 0x40_0004, ps, true),
            Aarch64FaultAction::WxFlipPage {
                page_va: fault_page,
                target_perms: PagePerms::USER_RW,
            }
        );
        let mut mem = TestAarch64Mem::new(8 * 1024 * 1024, Granule::Size16KiB);
        mem.map_pages(fault_page, ps, PagePerms::USER_RW).unwrap();
        assert_eq!(mem.pt.lookup_page(&mem.ram, fault_page), Some(PagePerms::USER_RW));
        mem.map_pages(fault_page, ps, PagePerms::USER_RX).unwrap();
        assert_eq!(mem.pt.lookup_page(&mem.ram, fault_page), Some(PagePerms::USER_RX));
        mem.map_pages(fault_page, ps, PagePerms::USER_RW).unwrap();
        assert_eq!(mem.pt.lookup_page(&mem.ram, fault_page), Some(PagePerms::USER_RW));

        // 4. Alignment fault -> SIGBUS, BRK64 -> SIGTRAP, EC_UNKNOWN -> SIGILL.
        let esr_align = DecodedEsr::decode((u64::from(EC_DABT_LOW) << 26) | 0x21);
        assert_eq!(
            classify_el0_fault(esr_align, fault_va, 0x40_0008, ps, false),
            Aarch64FaultAction::DeliverSignal {
                signum: SIGBUS,
                si_code: BUS_ADRALN,
                si_addr: fault_va,
            }
        );
        let esr_brk = DecodedEsr::decode(u64::from(EC_BRK64) << 26);
        assert_eq!(
            classify_el0_fault(esr_brk, 0, 0x40_000C, ps, false),
            Aarch64FaultAction::DeliverSignal {
                signum: SIGTRAP,
                si_code: TRAP_BRKPT,
                si_addr: 0x40_000C,
            }
        );
        let esr_unk = DecodedEsr::decode(u64::from(EC_UNKNOWN) << 26);
        assert_eq!(
            classify_el0_fault(esr_unk, 0, 0x40_0010, ps, false),
            Aarch64FaultAction::DeliverSignal {
                signum: SIGILL,
                si_code: ILL_ILLOPC,
                si_addr: 0x40_0010,
            }
        );

        // 5. Full AArch64 `rt_sigframe` delivery on altstack + `rt_sigreturn` round-trip.
        let alt_base = USER_MIN_ADDR + 4 * ps;
        mem.map_pages(alt_base, ps, PagePerms::USER_RW).unwrap();
        let mut orig = Aarch64Regs::default();
        for i in 0..31 {
            orig.x[i] = 0x1000 + i as u64;
        }
        orig.sp = USER_MIN_ADDR + 3 * ps;
        orig.pc = 0x0040_0120;
        orig.pstate = 0x6000_0000; // NZCV flags, EL0t
        orig.tpidr_el0 = 0xDEAD_BEEF_0000;

        let (frame, handler_regs) = setup_aarch64_rt_sigframe(
            &mut mem,
            &orig,
            SIGSEGV,
            SEGV_ACCERR,
            Some(fault_va),
            0x0000_0000_0000_0200,
            0x0040_8000,
            0x0040_9000,
            Some((alt_base, ps, 0)),
        )
        .unwrap();

        assert_eq!(frame.frame_sp % 16, 0, "AArch64 SP must stay 16-byte aligned");
        assert!(frame.frame_sp >= alt_base && frame.frame_sp < alt_base + ps);
        assert_eq!(handler_regs.x[0], u64::from(SIGSEGV));
        assert_eq!(handler_regs.x[1], frame.siginfo_addr);
        assert_eq!(handler_regs.x[2], frame.ucontext_addr);
        assert_eq!(handler_regs.x[30], 0x0040_9000);
        assert_eq!(handler_regs.pc, 0x0040_8000);
        assert_eq!(handler_regs.sp, frame.frame_sp);

        // Verify `siginfo_t` si_signo, si_code, and si_addr (FAR_EL1) on guest stack.
        let mut si_raw = [0u8; 24];
        mem.read_bytes(frame.siginfo_addr, &mut si_raw).unwrap();
        assert_eq!(i32::from_le_bytes(si_raw[0..4].try_into().unwrap()), SIGSEGV as i32);
        assert_eq!(i32::from_le_bytes(si_raw[8..12].try_into().unwrap()), SEGV_ACCERR);
        assert_eq!(u64::from_le_bytes(si_raw[16..24].try_into().unwrap()), fault_va);

        // Restore via `rt_sigreturn` and verify exact register + sigmask roundtrip.
        let (restored, restored_mask) =
            restore_aarch64_rt_sigframe(&mem, frame.frame_sp, orig.tpidr_el0).unwrap();
        assert_eq!(restored, orig);
        assert_eq!(restored_mask, 0x0000_0000_0000_0200);
    }

    #[test]
    fn aarch64_phase13_hvf_parity_vdso_vvar_clock_multivcpu_pi_cas_and_file_overlays() {
        use hypercage_abi::vdso::{
            aarch64_vdso_image_16k, aarch64_vdso_image_4k, lookup_vdso_symbol, VVAR_OFF_FLAGS,
            VVAR_OFF_PID, VVAR_OFF_TID,
        };

        // 1. Verify AArch64 vDSO ELF64 symbols for both 4 KiB and 16 KiB Apple Silicon granules.
        for vdso in [aarch64_vdso_image_4k(), aarch64_vdso_image_16k()] {
            assert_eq!(
                lookup_vdso_symbol(&vdso.bytes, "__kernel_clock_gettime"),
                Some(vdso.clock_gettime_off)
            );
            assert_eq!(
                lookup_vdso_symbol(&vdso.bytes, "__kernel_gettimeofday"),
                Some(vdso.gettimeofday_off)
            );
            assert_eq!(
                lookup_vdso_symbol(&vdso.bytes, "__kernel_clock_getres"),
                Some(vdso.clock_getres_off)
            );
            assert_eq!(
                lookup_vdso_symbol(&vdso.bytes, "__kernel_getpid"),
                Some(vdso.getpid_off)
            );
            assert_eq!(
                lookup_vdso_symbol(&vdso.bytes, "__kernel_gettid"),
                Some(vdso.gettid_off)
            );
            assert_eq!(
                lookup_vdso_symbol(&vdso.bytes, "__kernel_rt_sigreturn"),
                Some(vdso.rt_sigreturn_off)
            );
            // Verify `__kernel_rt_sigreturn` encodes `mov x8, #139; svc #0`.
            let sr = vdso.rt_sigreturn_off as usize;
            let insn0 = u32::from_le_bytes(vdso.bytes[sr..sr + 4].try_into().unwrap());
            let insn1 = u32::from_le_bytes(vdso.bytes[sr + 4..sr + 8].try_into().unwrap());
            assert_eq!(insn0, 0xD280_1168); // movz x8, #139
            assert_eq!(insn1, 0xD400_0001); // svc #0
        }

        // 2. Verify multi-vCPU shared memory, vvar clock, MT flag, file-overlay bounds/alignment,
        //    and reset on non-Apple-Silicon CI hosts (Apple Silicon runs against live Apple HVF).
        #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
        {
            let vm = HvfVm::new_in_memory(HvfConfig {
                ram_size: 16 * 1024 * 1024,
                granule: Granule::Size16KiB,
            })
            .expect("in-memory HvfVm");
            let mut vcpu0 = vm.spawn_in_memory_vcpu();
            let vcpu1 = vm.spawn_in_memory_vcpu();
            assert_eq!(vcpu0.vcpu_id(), 0);
            assert_eq!(vcpu1.vcpu_id(), 1);

            let code: [u8; 12] = [
                0xC8, 0x0B, 0x80, 0xD2, // mov x8, #94
                0x00, 0x00, 0x80, 0xD2, // mov x0, #0
                0x01, 0x00, 0x00, 0xD4, // svc #0
            ];
            let elf = build_minimal_elf64_aarch64(&code, 0x0040_0000);
            let loaded = load_aarch64_elf64(
                &mut vcpu0,
                &elf,
                &["/bin/arm64".into()],
                Granule::Size16KiB.page_size(),
            )
            .unwrap();
            assert_eq!(loaded.vdso_addr - loaded.vvar_addr, 16384);
            assert!(loaded.vdso_rt_sigreturn_addr > loaded.vdso_addr);

            // Populate vvar and check synchronized read_vvar_clock monotonicity & MT flag.
            vcpu0.populate_vvar(loaded.vvar_addr, 4242, 4242).unwrap();
            assert_eq!(
                vcpu1.read_u32(loaded.vvar_addr + VVAR_OFF_PID as u64).unwrap(),
                4242
            );
            assert_eq!(
                vcpu1.read_u32(loaded.vvar_addr + VVAR_OFF_TID as u64).unwrap(),
                4242
            );
            let t0 = vcpu0.read_vvar_clock(CLOCK_MONOTONIC).unwrap();
            let t1 = vcpu1.read_vvar_clock(CLOCK_BOOTTIME).unwrap();
            assert!(t1 >= t0, "vvar clock must be monotonic across vCPUs");
            let r0 = vcpu0.read_vvar_clock(CLOCK_REALTIME).unwrap();
            assert!(r0.0 > 1_700_000_000);

            vcpu0.mark_vvar_multithreaded(loaded.vvar_addr);
            let flags = vcpu1
                .read_u32(loaded.vvar_addr + VVAR_OFF_FLAGS as u64)
                .unwrap();
            assert_ne!(flags & VVAR_FLAG_MULTITHREADED, 0);

            // 3. Multi-threaded `atomic_compare_exchange_u32` (PI futex mutex contention) on SharedHvfRam.
            let shared = vcpu0.shared_memory().expect("shared memory");
            let futex_va = USER_MIN_ADDR + 64 * 1024;
            vcpu0.map_pages(futex_va, 16384, PagePerms::USER_RW).unwrap();
            shared.atomic_store_u32(futex_va, 0, Ordering::SeqCst).unwrap();
            let counter_va = futex_va + 4;
            shared.atomic_store_u32(counter_va, 0, Ordering::SeqCst).unwrap();

            let mut threads = Vec::new();
            for tid in 1u32..=4 {
                let s = Arc::clone(&shared);
                threads.push(std::thread::spawn(move || {
                    for _ in 0..250 {
                        while s.atomic_compare_exchange_u32(futex_va, 0, tid).unwrap().is_err() {
                            std::thread::yield_now();
                        }
                        let c = s.atomic_load_u32(counter_va, Ordering::Relaxed).unwrap();
                        s.atomic_store_u32(counter_va, c + 1, Ordering::Relaxed).unwrap();
                        assert_eq!(
                            s.atomic_compare_exchange_u32(futex_va, tid, 0).unwrap(),
                            Ok(tid)
                        );
                    }
                }));
            }
            for th in threads {
                th.join().unwrap();
            }
            assert_eq!(shared.atomic_load_u32(counter_va, Ordering::SeqCst).unwrap(), 1000);

            // 4. File overlay alignment & bounds validation + clean reset.
            assert_eq!(
                vcpu0.map_shared_file(USER_MIN_ADDR + 4096, 16384, -1, 0, false),
                Err(MemoryError::Unaligned {
                    addr: USER_MIN_ADDR + 4096
                })
            );
            assert_eq!(
                vcpu0.map_private_file(USER_MIN_ADDR, 16384, -1, 0),
                Ok(false)
            );
            vcpu0.unmap_shared_file(USER_MIN_ADDR, 16384).unwrap();
            vcpu0.reset().unwrap();
            assert_eq!(vcpu0.read_vvar_clock(CLOCK_MONOTONIC), None);
        }

        // Cross-platform SharedHvfRam atomic CAS contention test (runs on macOS & Linux).
        let _ = (VVAR_OFF_FLAGS, VVAR_OFF_PID, VVAR_OFF_TID);
        let shared = Arc::new(SharedHvfRam::new(4 * 1024 * 1024));
        let futex_va = USER_MIN_ADDR + 64 * 1024;
        shared.atomic_store_u32(futex_va, 0, Ordering::SeqCst).unwrap();
        assert_eq!(
            shared.atomic_compare_exchange_u32(futex_va, 0, 7).unwrap(),
            Ok(0)
        );
        assert_eq!(
            shared.atomic_compare_exchange_u32(futex_va, 0, 8).unwrap(),
            Err(7)
        );
    }

    #[test]
    fn hvf_stage2_admission_policy_rejects_cow_and_unaligned_and_shares_x86_pt() {
        use hypercage_safety::{
            FileIdentity, PagePerms as CheckedPerms, ShareMode, Stage2AdmissionPolicy,
            Stage2MapRequest, Stage2Refusal, Stage2Verdict, VmRegionInfo, VM_PROT_READ,
            VM_PROT_WRITE,
        };

        let policy = Stage2AdmissionPolicy::strict_sptm();
        let good_region = VmRegionInfo {
            base: USER_MIN_ADDR,
            size: 16384,
            external_pager: true,
            share_mode: ShareMode::Shared,
            shadow_depth: 0,
            is_submap: false,
            protection: VM_PROT_READ | VM_PROT_WRITE,
            max_protection: VM_PROT_READ | VM_PROT_WRITE,
        };
        let shared_req = Stage2MapRequest {
            ipa: USER_MIN_ADDR,
            len: 16384,
            granule: 16384,
            perms: CheckedPerms::USER_RW,
            is_private_file_cow: false,
        };
        assert_eq!(policy.validate_mapping(&shared_req, &good_region), Stage2Verdict::Allow);

        // SPTM guard: MAP_PRIVATE COW file overlay must be denied before `hv_vm_map`.
        let cow_req = Stage2MapRequest {
            is_private_file_cow: true,
            ..shared_req
        };
        assert_eq!(
            policy.validate_mapping(&cow_req, &good_region),
            Stage2Verdict::Deny(Stage2Refusal::PrivateFileCow)
        );

        // Darwin POSIX SHM `(0, 0)` must never alias in RO Stage-2 cache.
        let shm_id = FileIdentity::from_stat(0, 0, 1, || 42);
        assert_eq!(
            policy.validate_file_backing(shm_id, true, false),
            Stage2Verdict::Deny(Stage2Refusal::AnonymousShmCacheAlias)
        );

        // Shared `#![forbid(unsafe_code)]` x86_64 page-table engine is ready for x86_64 HVF VMX.
        let mut ram = vec![0u8; 4 * 1024 * 1024];
        let pt = hypercage_x86_pt::PageTableManager::init(&mut ram).unwrap();
        assert_eq!(pt.pml4_gpa, hypercage_x86_pt::PT_POOL_START);

        // External 16 KiB Stage-2 IPA allocator: dedups Regular files, never aliases AnonymousShm,
        // and coalesces freed windows cleanly.
        let mut ipa_alloc = ExternalIpaAllocator::default_apple_silicon();
        let reg_id = FileIdentity::from_stat(7, 1001, 1, || 1);
        let (ipa1, reused1) = ipa_alloc.alloc_or_reuse_ro(reg_id, 4096).unwrap();
        assert!(!reused1);
        assert_eq!(ipa1 & 0x3FFF, 0, "Stage-2 IPA must be 16 KiB aligned");
        let (ipa2, reused2) = ipa_alloc.alloc_or_reuse_ro(reg_id, 4096).unwrap();
        assert!(reused2 && ipa1 == ipa2);

        let shm_a = FileIdentity::from_stat(0, 0, 1, || 10);
        let shm_b = FileIdentity::from_stat(0, 0, 1, || 11);
        let (ipa_a, ra) = ipa_alloc.alloc_or_reuse_ro(shm_a, 4096).unwrap();
        let (ipa_b, rb) = ipa_alloc.alloc_or_reuse_ro(shm_b, 4096).unwrap();
        assert!(!ra && !rb && ipa_a != ipa_b, "AnonymousShm must never alias Stage-2 IPA");

        ipa_alloc.free(ipa_a, 4096);
        ipa_alloc.free(ipa_b, 4096);
        let merged = ipa_alloc.alloc(32768).unwrap();
        assert_eq!(merged, ipa_a);
    }

    #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
    #[test]
    fn test_hvf_sparse_48bit_va_demand_commit_and_recycle() {
        let vm = HvfVm::new_in_memory(HvfConfig {
            ram_size: 64 * 1024 * 1024,
            ..HvfConfig::default()
        })
        .unwrap();
        let mut vcpu = vm.spawn_in_memory_vcpu();
        assert!(vcpu.supports_sparse_va());
        assert_eq!(vcpu.ram_size(), 32 * 1024 * 1024);

        // High 48-bit sparse address (Go runtime arena hint 0x00c0_0000_0000).
        let base = 0x0000_00c0_0000_0000u64;
        // Unmapping an unbacked 4 GiB PROT_NONE reservation is an instant O(log N) no-op.
        vcpu.unmap_pages(base, 4 * 1024 * 1024 * 1024).unwrap();

        // Commit two 4 KiB slices inside the sparse 48-bit range and verify R/W isolation.
        vcpu.map_pages(base, 4096, PagePerms::USER_RW).unwrap();
        vcpu.map_pages(base + 0x8000_0000, 4096, PagePerms::USER_RW)
            .unwrap();
        vcpu.write_u64(base + 16, 0x1122_3344_5566_7788).unwrap();
        vcpu.write_u64(base + 0x8000_0000 + 32, 0xDEAD_BEEF_CAFE_BABE)
            .unwrap();
        assert_eq!(vcpu.read_u64(base + 16).unwrap(), 0x1122_3344_5566_7788);
        assert_eq!(
            vcpu.read_u64(base + 0x8000_0000 + 32).unwrap(),
            0xDEAD_BEEF_CAFE_BABE
        );

        // Unmap the entire 4 GiB span -> returns the 2 physical frames to `sparse_free_frames`.
        vcpu.unmap_pages(base, 4 * 1024 * 1024 * 1024).unwrap();
        assert!(vcpu.read_u64(base + 16).is_err());

        // Re-commit must reuse a recycled, freshly zeroed frame (no stale data leak!).
        vcpu.map_pages(base + 0x1_0000, 4096, PagePerms::USER_RW)
            .unwrap();
        assert_eq!(vcpu.read_u64(base + 0x1_0000 + 16).unwrap(), 0);
    }
}
