#![deny(unsafe_op_in_unsafe_fn)]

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

pub mod exception;
pub mod hvf_sys;
pub mod page_tables;

use std::fmt;
use std::sync::atomic::{AtomicU32, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};

use hypercage_abi::hypervisor::{
    Aarch64Regs, Arch, HypervisorBackend, HypervisorExit, HypervisorVcpu, VcpuRegs,
};
use hypercage_abi::memory::{GuestMemory, MemoryError, PagePerms, SharedGuestMemory};

use crate::exception::{
    build_el1_vector_table, DecodedEsr, EC_DABT_CUR, EC_DABT_LOW, EC_IABT_CUR, EC_IABT_LOW,
    HVC_IMM_SYSCALL,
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
            granule: Granule::Size16KiB,
        }
    }
}

/// Errors returned by `Hypervisor.framework` VM/vCPU setup or execution.
#[derive(Debug)]
pub enum HvfError {
    UnsupportedPlatform,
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
}

struct HvfVmShared {
    granule: Granule,
    ram_size: u64,
    #[cfg(target_os = "macos")]
    ram_ptr: *mut u8,
    #[cfg(not(target_os = "macos"))]
    ram: Arc<SharedHvfRam>,
    pt_state: Mutex<HvfPtState>,
    next_vcpu_id: AtomicU32,
}

// SAFETY: `ram_ptr` on macOS is an `mmap`-allocated VM RAM buffer mapped into HVF and
// kept alive for the entire `Arc<HvfVmShared>` lifetime; supervisor page-table RAM
// `[0, USER_MIN_ADDR)` is serialized by `pt_state` mutex.
unsafe impl Send for HvfVmShared {}
unsafe impl Sync for HvfVmShared {}

struct HvfPtState {
    pt: Aarch64PageTableManager,
    #[cfg(not(target_os = "macos"))]
    supervisor_ram: Vec<u8>,
}

#[cfg(target_os = "macos")]
impl Drop for HvfVmShared {
    fn drop(&mut self) {
        use crate::hvf_sys::{hv_vm_destroy, hv_vm_unmap, munmap};
        // SAFETY: All `HvfVcpu`s drop before `Arc<HvfVmShared>` reaches zero, so unmapping
        // IPA 0 and destroying the HVF VM before `munmap` is strictly ordered.
        unsafe {
            let _ = hv_vm_unmap(0, self.ram_size as usize);
            let _ = hv_vm_destroy();
            if !self.ram_ptr.is_null() {
                munmap(self.ram_ptr, self.ram_size as usize);
            }
        }
    }
}

/// Multi-vCPU macOS Apple Silicon `Hypervisor.framework` micro-VM.
pub struct HvfVm {
    shared: Arc<HvfVmShared>,
}

/// Single hardware HVF vCPU thread executing unmodified AArch64 Linux binaries in EL0.
pub struct HvfVcpu {
    vcpu_id: u32,
    #[cfg(target_os = "macos")]
    raw_vcpu: hvf_sys::HvVcpuId,
    #[cfg(target_os = "macos")]
    exit_ptr: *mut hvf_sys::HvVcpuExit,
    tpidr_el0: u64,
    shared: Arc<HvfVmShared>,
}

// SAFETY: Each `HvfVcpu` owns its distinct HVF vCPU handle exclusively; Apple's
// `Hypervisor.framework` requires running a vCPU on the thread that created it (or
// transferring ownership before `hv_vcpu_run`), and `Arc<HvfVmShared>` is `Send + Sync`.
unsafe impl Send for HvfVcpu {}

#[cfg(target_os = "macos")]
impl Drop for HvfVcpu {
    fn drop(&mut self) {
        // SAFETY: `self.raw_vcpu` is uniquely owned by this `HvfVcpu` and destroyed before `HvfVmShared`.
        unsafe {
            let _ = hvf_sys::hv_vcpu_destroy(self.raw_vcpu);
        }
    }
}

impl HvfVm {
    /// Create a live Apple Silicon `Hypervisor.framework` VM (`#[cfg(target_os = "macos")]`),
    /// returning `Err(HvfError::UnsupportedPlatform)` on non-macOS hosts.
    pub fn new(config: HvfConfig) -> Result<Self, HvfError> {
        let ps = config.granule.page_size();
        if config.ram_size < 8 * 1024 * 1024 || (config.ram_size & (ps - 1)) != 0 {
            return Err(HvfError::InvalidConfig(
                "ram_size must be granule-aligned and >= 8 MiB",
            ));
        }

        #[cfg(target_os = "macos")]
        {
            use crate::hvf_sys::{
                hv_vm_create, hv_vm_destroy, hv_vm_map, mmap, munmap, HV_MEMORY_EXEC,
                HV_MEMORY_READ, HV_MEMORY_WRITE, HV_SUCCESS, MAP_ANON, MAP_FAILED, MAP_PRIVATE,
                PROT_READ, PROT_WRITE,
            };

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

            // SAFETY: Creates the process-wide Apple HVF VM instance.
            let rc = unsafe { hv_vm_create(core::ptr::null_mut()) };
            if rc != HV_SUCCESS {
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

            Ok(Self {
                shared: Arc::new(HvfVmShared {
                    granule: config.granule,
                    ram_size: config.ram_size,
                    ram_ptr,
                    pt_state: Mutex::new(HvfPtState { pt }),
                    next_vcpu_id: AtomicU32::new(0),
                }),
            })
        }

        #[cfg(not(target_os = "macos"))]
        {
            let _ = (build_el1_vector_table, VBAR_GPA, HVC_IMM_SYSCALL, DecodedEsr::decode);
            Err(HvfError::UnsupportedPlatform)
        }
    }

    /// Spawn a new AArch64 vCPU inside this HVF VM.
    pub fn spawn_vcpu(&self) -> Result<HvfVcpu, HvfError> {
        let vcpu_id = self.shared.next_vcpu_id.fetch_add(1, Ordering::SeqCst);

        #[cfg(target_os = "macos")]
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
                (HvSysReg::CpacrEl1, 3 << 20), // Enable FP/SIMD (NEON) in EL0 + EL1
                (HvSysReg::SctlrEl1, Granule::sctlr_el1()),
            ];
            for (reg, val) in sys_regs {
                // SAFETY: `raw_vcpu` is a live HVF vCPU handle.
                let rc = unsafe { hv_vcpu_set_sys_reg(raw_vcpu, reg, val) };
                if rc != HV_SUCCESS {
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
                shared: Arc::clone(&self.shared),
            })
        }

        #[cfg(not(target_os = "macos"))]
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

impl GuestMemory for HvfVcpu {
    fn ram_size(&self) -> u64 {
        self.shared.ram_size
    }

    fn shared_memory(&self) -> Option<Arc<dyn SharedGuestMemory>> {
        #[cfg(not(target_os = "macos"))]
        {
            Some(Arc::clone(&self.shared.ram) as Arc<dyn SharedGuestMemory>)
        }
        #[cfg(target_os = "macos")]
        {
            None
        }
    }

    fn read_bytes(&self, addr: u64, buf: &mut [u8]) -> Result<(), MemoryError> {
        if buf.is_empty() {
            return Ok(());
        }
        if addr < USER_MIN_ADDR {
            return Err(MemoryError::OutOfBounds {
                addr,
                len: buf.len(),
            });
        }
        let end = addr
            .checked_add(buf.len() as u64)
            .ok_or(MemoryError::OutOfBounds {
                addr,
                len: buf.len(),
            })?;
        if end > self.shared.ram_size {
            return Err(MemoryError::OutOfBounds {
                addr,
                len: buf.len(),
            });
        }
        #[cfg(target_os = "macos")]
        {
            // SAFETY: `[addr, end)` is within `[USER_MIN_ADDR, ram_size)` inside live `ram_ptr`.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    self.shared.ram_ptr.add(addr as usize),
                    buf.as_mut_ptr(),
                    buf.len(),
                );
            }
            Ok(())
        }
        #[cfg(not(target_os = "macos"))]
        {
            self.shared.ram.read_bytes(addr, buf)
        }
    }

    fn write_bytes(&mut self, addr: u64, data: &[u8]) -> Result<(), MemoryError> {
        if data.is_empty() {
            return Ok(());
        }
        if addr < USER_MIN_ADDR {
            return Err(MemoryError::OutOfBounds {
                addr,
                len: data.len(),
            });
        }
        let end = addr
            .checked_add(data.len() as u64)
            .ok_or(MemoryError::OutOfBounds {
                addr,
                len: data.len(),
            })?;
        if end > self.shared.ram_size {
            return Err(MemoryError::OutOfBounds {
                addr,
                len: data.len(),
            });
        }
        #[cfg(target_os = "macos")]
        {
            // SAFETY: `[addr, end)` is within `[USER_MIN_ADDR, ram_size)` inside live `ram_ptr`.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    data.as_ptr(),
                    self.shared.ram_ptr.add(addr as usize),
                    data.len(),
                );
            }
            Ok(())
        }
        #[cfg(not(target_os = "macos"))]
        {
            self.shared.ram.write_bytes(addr, data)
        }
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
        if addr < USER_MIN_ADDR || end > self.shared.ram_size {
            return Err(MemoryError::OutOfBounds {
                addr,
                len: len as usize,
            });
        }
        let mut st = self.shared.pt_state.lock().unwrap();
        #[cfg(target_os = "macos")]
        {
            // SAFETY: `pt_state` mutex serializes all writes to supervisor RAM `[0, USER_MIN_ADDR)`.
            let sup = unsafe {
                core::slice::from_raw_parts_mut(self.shared.ram_ptr, USER_MIN_ADDR as usize)
            };
            let mut cur = addr;
            while cur < end {
                st.pt.map_page(sup, cur, cur, perms)?;
                cur += ps;
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            let HvfPtState { pt, supervisor_ram } = &mut *st;
            let mut cur = addr;
            while cur < end {
                pt.map_page(supervisor_ram, cur, cur, perms)?;
                cur += ps;
            }
        }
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
        if addr < USER_MIN_ADDR || end > self.shared.ram_size {
            return Err(MemoryError::OutOfBounds {
                addr,
                len: len as usize,
            });
        }
        let mut st = self.shared.pt_state.lock().unwrap();
        #[cfg(target_os = "macos")]
        {
            // SAFETY: `pt_state` mutex serializes all writes to supervisor RAM `[0, USER_MIN_ADDR)`.
            let sup = unsafe {
                core::slice::from_raw_parts_mut(self.shared.ram_ptr, USER_MIN_ADDR as usize)
            };
            let mut cur = addr;
            while cur < end {
                st.pt.unmap_page(sup, cur)?;
                cur += ps;
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            let HvfPtState { pt, supervisor_ram } = &mut *st;
            let mut cur = addr;
            while cur < end {
                pt.unmap_page(supervisor_ram, cur)?;
                cur += ps;
            }
        }
        Ok(())
    }

    fn set_fs_base(&mut self, base: u64) -> Result<(), MemoryError> {
        self.tpidr_el0 = base;
        #[cfg(target_os = "macos")]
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

        #[cfg(target_os = "macos")]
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
            // SAFETY: Set PC, CPSR (EL0t), SP_EL0, and TPIDR_EL0.
            unsafe {
                let _ = hv_vcpu_set_reg(self.raw_vcpu, HvReg::Pc, r.pc);
                let _ = hv_vcpu_set_reg(self.raw_vcpu, HvReg::Cpsr, r.pstate & !0x1F);
                let _ = hv_vcpu_set_sys_reg(self.raw_vcpu, HvSysReg::SpEl0, r.sp);
                let _ = hv_vcpu_set_sys_reg(self.raw_vcpu, HvSysReg::TpidrEl0, r.tpidr_el0);
            }
            Ok(())
        }

        #[cfg(not(target_os = "macos"))]
        {
            let _ = r;
            Err(HvfError::UnsupportedPlatform.to_string())
        }
    }

    fn run_until_exit(&mut self) -> Result<HypervisorExit, String> {
        #[cfg(target_os = "macos")]
        {
            use crate::hvf_sys::{
                hv_vcpu_get_reg, hv_vcpu_get_sys_reg, hv_vcpu_run, HvExitReason, HvReg, HvSysReg,
                HV_SUCCESS,
            };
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
                    HvExitReason::Canceled | HvExitReason::VtimerActivated => continue,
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
                            return Ok(HypervisorExit::GuestFault {
                                vector: decoded_el1.ec,
                                name: decoded_el1.fault_name(),
                                pc: elr_el1,
                                fault_addr: far_el1,
                                error_code: u64::from(decoded_el1.iss),
                            });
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

        #[cfg(not(target_os = "macos"))]
        {
            let _ = (EC_DABT_CUR, EC_DABT_LOW, EC_IABT_CUR, EC_IABT_LOW);
            Err(HvfError::UnsupportedPlatform.to_string())
        }
    }

    fn complete_syscall(&mut self, ret: i64) -> Result<(), String> {
        #[cfg(target_os = "macos")]
        {
            // SAFETY: Writes Linux AArch64 return register `X0` before `eret` resumes EL0.
            let rc = unsafe {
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
        #[cfg(not(target_os = "macos"))]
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
}
