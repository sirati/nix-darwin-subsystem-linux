//! Cross-platform, pure-safe (`#![forbid(unsafe_code)]`) in-memory hypervisor
//! backend supporting BOTH `Arch::X86_64` (via `hypercage-x86-pt`) and
//! `Arch::Aarch64` (via `Aarch64PageTableManager`).
//!
//! Works identically on Linux, `aarch64-apple-darwin`, and `x86_64-apple-darwin`
//! (including inside AMD-hosted `macvm` where `kern.hv_support == 0`), allowing
//! full multi-arch ELF loading, vDSO/vvar clock verification, W^X page-table
//! enforcement, and `hypercage-kernel` syscall dispatch testing without hardware HV.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use hypercage_abi::hypervisor::{
    Aarch64Regs, Arch, HypervisorBackend, HypervisorExit, HypervisorVcpu, VcpuRegs,
};
use hypercage_abi::memory::{GuestMemory, MemoryError, PagePerms, SharedGuestMemory};
use hypercage_abi::structs::GuestRegs;
use hypercage_abi::syscall::{
    CLOCK_BOOTTIME, CLOCK_MONOTONIC, CLOCK_MONOTONIC_COARSE, CLOCK_MONOTONIC_RAW, CLOCK_REALTIME,
    CLOCK_REALTIME_COARSE,
};
use hypercage_abi::vdso::{VvarData, VVAR_FLAG_MULTITHREADED};

use crate::page_tables::{Aarch64PageTableManager, Granule, USER_MIN_ADDR};
use crate::SharedHvfRam;

enum ArchPageTables {
    X86_64 {
        pt: hypercage_x86_pt::PageTableManager,
        supervisor_ram: Vec<u8>,
    },
    Aarch64 {
        pt: Aarch64PageTableManager,
        supervisor_ram: Vec<u8>,
    },
}

struct InMemoryVvar {
    vvar: VvarData,
    anchor: Instant,
}

struct InMemoryVmShared {
    arch: Arch,
    ram_size: u64,
    ram: Arc<SharedHvfRam>,
    pt: Mutex<ArchPageTables>,
    vvar: Mutex<Option<InMemoryVvar>>,
    next_vcpu_id: AtomicU32,
}

/// Platform-neutral multi-vCPU in-memory VM implementing [`HypervisorBackend`].
pub struct InMemoryVm {
    shared: Arc<InMemoryVmShared>,
}

impl InMemoryVm {
    /// Create a new in-memory VM for `arch` (`Arch::X86_64` or `Arch::Aarch64`).
    pub fn new(arch: Arch, ram_size: u64) -> Result<Self, MemoryError> {
        let min_ram = 8 * 1024 * 1024u64;
        if ram_size < min_ram || (ram_size & 0xFFF) != 0 {
            return Err(MemoryError::Unaligned { addr: ram_size });
        }
        let mut supervisor_ram = vec![0u8; USER_MIN_ADDR as usize];
        let pt = match arch {
            Arch::X86_64 => {
                let mgr = hypercage_x86_pt::PageTableManager::init(&mut supervisor_ram)
                    .map_err(|_| MemoryError::OutOfBounds { addr: 0, len: 0 })?;
                ArchPageTables::X86_64 {
                    pt: mgr,
                    supervisor_ram,
                }
            }
            Arch::Aarch64 => {
                let mgr = Aarch64PageTableManager::init(&mut supervisor_ram, Granule::Size4KiB)?;
                ArchPageTables::Aarch64 {
                    pt: mgr,
                    supervisor_ram,
                }
            }
        };
        Ok(Self {
            shared: Arc::new(InMemoryVmShared {
                arch,
                ram_size,
                ram: Arc::new(SharedHvfRam::new(ram_size as usize)),
                pt: Mutex::new(pt),
                vvar: Mutex::new(None),
                next_vcpu_id: AtomicU32::new(0),
            }),
        })
    }

    pub fn spawn_vcpu(&self) -> InMemoryVcpu {
        let vcpu_id = self.shared.next_vcpu_id.fetch_add(1, Ordering::SeqCst);
        InMemoryVcpu {
            vcpu_id,
            regs: match self.shared.arch {
                Arch::X86_64 => VcpuRegs::X86_64(GuestRegs::default()),
                Arch::Aarch64 => VcpuRegs::Aarch64(Aarch64Regs::default()),
            },
            tls_base: 0,
            last_syscall_ret: 0,
            scripted_exits: VecDeque::new(),
            shared: Arc::clone(&self.shared),
        }
    }
}

impl HypervisorBackend for InMemoryVm {
    type Vcpu = InMemoryVcpu;

    fn arch(&self) -> Arch {
        self.shared.arch
    }

    fn create_vcpu(&self) -> Result<Self::Vcpu, String> {
        Ok(self.spawn_vcpu())
    }
}

/// Platform-neutral in-memory vCPU supporting scripted exits for deterministic
/// multi-arch kernel testing on Linux and inside Darwin `macvm`.
pub struct InMemoryVcpu {
    vcpu_id: u32,
    regs: VcpuRegs,
    tls_base: u64,
    last_syscall_ret: i64,
    scripted_exits: VecDeque<HypervisorExit>,
    shared: Arc<InMemoryVmShared>,
}

impl InMemoryVcpu {
    /// Queue a scripted [`HypervisorExit`] returned by the next [`Self::run_until_exit`] call.
    pub fn push_exit(&mut self, exit: HypervisorExit) {
        self.scripted_exits.push_back(exit);
    }

    /// Last return value committed via [`HypervisorVcpu::complete_syscall`].
    pub fn last_syscall_ret(&self) -> i64 {
        self.last_syscall_ret
    }

    /// Current vCPU register snapshot.
    pub fn regs(&self) -> VcpuRegs {
        self.regs
    }

    /// Inspect mapped W^X permissions for `va` in this VM's hardware page tables.
    pub fn lookup_page_perms(&self, va: u64) -> Option<PagePerms> {
        let st = self.shared.pt.lock().unwrap();
        match &*st {
            ArchPageTables::X86_64 { pt, supervisor_ram } => pt.lookup_page(supervisor_ram, va).map(PagePerms::from),
            ArchPageTables::Aarch64 { pt, supervisor_ram } => pt.lookup_page(supervisor_ram, va),
        }
    }

    /// Populate the `vvar` page for zero-exit clock & pid/tid testing.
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
        let vvar = VvarData {
            seq: 2,
            pid,
            tid,
            cpu_id: self.vcpu_id,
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
        self.write_bytes(vvar_addr, &vvar.to_page())?;
        *self.shared.vvar.lock().unwrap() = Some(InMemoryVvar { vvar, anchor });
        Ok(vvar)
    }

    pub fn mark_vvar_multithreaded(&self, vvar_addr: u64) {
        let mut guard = self.shared.vvar.lock().unwrap();
        if let Some(ref mut st) = *guard {
            if (st.vvar.flags & VVAR_FLAG_MULTITHREADED) == 0 {
                st.vvar.flags |= VVAR_FLAG_MULTITHREADED;
                let _ = self.shared.ram.write_bytes(vvar_addr, &st.vvar.to_page());
            }
        }
    }
}

impl GuestMemory for InMemoryVcpu {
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
        if (addr & 0xFFF) != 0 || (len & 0xFFF) != 0 {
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
        let mut st = self.shared.pt.lock().unwrap();
        let mut cur = addr;
        match &mut *st {
            ArchPageTables::X86_64 { pt, supervisor_ram } => {
                while cur < end {
                    pt.map_page(supervisor_ram, cur, cur, checked)
                        .map_err(|_| MemoryError::WxViolation)?;
                    cur += 4096;
                }
            }
            ArchPageTables::Aarch64 { pt, supervisor_ram } => {
                while cur < end {
                    pt.map_page(supervisor_ram, cur, cur, perms)?;
                    cur += 4096;
                }
            }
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
        if addr < USER_MIN_ADDR || end > self.shared.ram_size {
            return Err(MemoryError::OutOfBounds {
                addr,
                len: len as usize,
            });
        }
        let mut st = self.shared.pt.lock().unwrap();
        let mut cur = addr;
        match &mut *st {
            ArchPageTables::X86_64 { pt, supervisor_ram } => {
                while cur < end {
                    pt.unmap_page(supervisor_ram, cur)
                        .map_err(|_| MemoryError::OutOfBounds { addr: cur, len: 4096 })?;
                    cur += 4096;
                }
            }
            ArchPageTables::Aarch64 { pt, supervisor_ram } => {
                while cur < end {
                    pt.unmap_page(supervisor_ram, cur)?;
                    cur += 4096;
                }
            }
        }
        Ok(())
    }

    fn set_fs_base(&mut self, base: u64) -> Result<(), MemoryError> {
        self.tls_base = base;
        if let VcpuRegs::Aarch64(ref mut r) = self.regs {
            r.tpidr_el0 = base;
        }
        Ok(())
    }

    fn fs_base(&self) -> u64 {
        self.tls_base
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
        let elapsed_ns = st.anchor.elapsed().as_nanos() as u64;
        let total_ns = (base_nsec.max(0) as u64).saturating_add(elapsed_ns);
        let sec = base_sec.saturating_add((total_ns / 1_000_000_000) as i64);
        let nsec = (total_ns % 1_000_000_000) as i64;
        Some((sec, nsec))
    }
}

impl HypervisorVcpu for InMemoryVcpu {
    fn arch(&self) -> Arch {
        self.shared.arch
    }

    fn vcpu_id(&self) -> u32 {
        self.vcpu_id
    }

    fn enter_user(&mut self, entry_pc: u64, initial_sp: u64) -> Result<(), String> {
        match self.shared.arch {
            Arch::X86_64 => {
                self.regs = VcpuRegs::X86_64(GuestRegs {
                    rip: entry_pc,
                    rsp: initial_sp,
                    rflags: 0x202,
                    ..Default::default()
                });
            }
            Arch::Aarch64 => {
                self.regs = VcpuRegs::Aarch64(Aarch64Regs {
                    x: [0; 31],
                    sp: initial_sp,
                    pc: entry_pc,
                    pstate: 0,
                    tpidr_el0: self.tls_base,
                });
            }
        }
        Ok(())
    }

    fn enter_user_with_regs(&mut self, regs: &VcpuRegs) -> Result<(), String> {
        if regs.arch() != self.shared.arch {
            return Err("architecture mismatch for InMemoryVcpu".to_string());
        }
        self.regs = *regs;
        if let VcpuRegs::Aarch64(r) = regs {
            self.tls_base = r.tpidr_el0;
        }
        Ok(())
    }

    fn run_until_exit(&mut self) -> Result<HypervisorExit, String> {
        Ok(self
            .scripted_exits
            .pop_front()
            .unwrap_or(HypervisorExit::Halted))
    }

    fn complete_syscall(&mut self, ret: i64) -> Result<(), String> {
        self.last_syscall_ret = ret;
        match &mut self.regs {
            VcpuRegs::X86_64(r) => r.rax = ret as u64,
            VcpuRegs::Aarch64(r) => r.set_return(ret),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn in_memory_vm_enforces_wx_on_both_x86_64_and_aarch64() {
        for arch in [Arch::X86_64, Arch::Aarch64] {
            let vm = InMemoryVm::new(arch, 16 * 1024 * 1024).unwrap();
            let mut vcpu = vm.create_vcpu().unwrap();
            assert_eq!(vcpu.arch(), arch);
            let va = USER_MIN_ADDR + 4096;
            vcpu.map_pages(va, 4096, PagePerms::USER_RX).unwrap();
            assert_eq!(vcpu.lookup_page_perms(va), Some(PagePerms::USER_RX));
            let wx = PagePerms {
                read: true,
                write: true,
                exec: true,
                user: true,
            };
            assert_eq!(vcpu.map_pages(va, 4096, wx), Err(MemoryError::WxViolation));
            vcpu.unmap_pages(va, 4096).unwrap();
            assert_eq!(vcpu.lookup_page_perms(va), None);
        }
    }
}
