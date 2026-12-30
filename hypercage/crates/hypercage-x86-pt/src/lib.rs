#![forbid(unsafe_code)]
#![allow(unexpected_cfgs)]

//! Tier 2 `#![forbid(unsafe_code)]` x86_64 4-level W^X page-table builder,
//! GDT/TSS/IDT descriptor table writer, and pre-encoded Ring-0 trap trampoline.
//!
//! Shared cleanly between Linux `/dev/kvm` (`hypercage-kvm`) and macOS Intel
//! `Hypervisor.framework` (`hv_vmx_*` in `hypercage-hvf`).

pub mod trampoline;

use hypercage_safety::{PagePerms, SafetyError};

pub use trampoline::{
    trampoline_image, TrampolineLayout, PORT_FAULT_BP, PORT_FAULT_DE, PORT_FAULT_DF,
    PORT_FAULT_GP, PORT_FAULT_OTHER, PORT_FAULT_PF, PORT_FAULT_UD, PORT_SYSCALL,
};

pub const PAGE_SIZE: u64 = 4096;

pub const GDT_GPA: u64 = 0x0000_1000;
pub const TSS_GPA: u64 = 0x0000_1100;
pub const IDT_GPA: u64 = 0x0000_2000;
pub const TRAMPOLINE_GPA: u64 = 0x0000_3000;
pub const RING0_STACK_BOTTOM: u64 = 0x0000_4000;
pub const RING0_STACK_TOP: u64 = 0x0000_6000;
/// Per-vCPU 128-byte TSS64 array (64 slots in `[0x6000..0x8000)`).
pub const PER_VCPU_TSS_BASE: u64 = 0x0000_6000;
/// Per-vCPU 512-byte Ring-0 exception stacks (64 slots in `[0x8000..0x10000)`).
pub const PER_VCPU_RSP0_BASE: u64 = 0x0000_8000;
pub const PER_VCPU_TSS_SLOTS: u64 = 64;
pub const PT_POOL_START: u64 = 0x0001_0000;
pub const PT_POOL_END: u64 = 0x0010_0000;
pub const USER_MIN_ADDR: u64 = 0x0010_0000;
/// Read-only shared memory slot GPA (16 GiB, leaving up to 16 GiB sparse VA for JIT runtimes).
pub const RO_SHARED_GPA: u64 = 0x0000_0004_0000_0000;
/// Supervisor-only overflow page-table pool GPA (24 GiB, mapped in KVM slot 2 for 48-bit sparse VAs).
pub const PT_EXT_GPA: u64 = 0x0000_0006_0000_0000;
/// On-demand physical frame pool GPA backing sparse 48-bit high VAs (`[SPARSE_VA_MIN .. SPARSE_VA_TOP)`).
pub const SPARSE_POOL_GPA: u64 = 0x0000_0008_0000_0000;
/// Minimum virtual address for sparse 48-bit reservations (64 GiB).
pub const SPARSE_VA_MIN: u64 = 0x0000_0010_0000_0000;
/// Exclusive upper bound for sparse 48-bit reservations (full canonical 47-bit user VA minus 256 MiB guard).
pub const SPARSE_VA_TOP: u64 = 0x0000_7FFF_F000_0000;

pub const PTE_PRESENT: u64 = 1 << 0;
pub const PTE_WRITABLE: u64 = 1 << 1;
pub const PTE_USER: u64 = 1 << 2;
pub const PTE_NX: u64 = 1 << 63;
pub const PTE_ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

/// Error returned by x86_64 page-table construction and walk operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PageTableError {
    OutOfBounds { addr: u64, len: usize },
    Unaligned { addr: u64 },
    WxViolation,
    PageTableExhausted,
}

impl From<SafetyError> for PageTableError {
    fn from(e: SafetyError) -> Self {
        match e {
            SafetyError::OutOfBounds { addr, len } => Self::OutOfBounds { addr, len },
            SafetyError::Unaligned { addr } => Self::Unaligned { addr },
            SafetyError::WxViolation => Self::WxViolation,
            _ => Self::Unaligned { addr: 0 },
        }
    }
}

/// Encode a leaf x86_64 4 KiB PTE from a W^X-enforced [`PagePerms`].
/// Because [`PagePerms`] cannot represent `write && exec`, this function can
/// never emit `PTE_WRITABLE` without `PTE_NX`.
#[inline]
pub const fn encode_leaf_pte(pa: u64, perms: PagePerms) -> u64 {
    if perms.is_none() {
        return 0;
    }
    let mut flags = PTE_PRESENT;
    if perms.can_write() {
        flags |= PTE_WRITABLE;
    }
    if perms.is_user() {
        flags |= PTE_USER;
    }
    if !perms.can_exec() {
        flags |= PTE_NX;
    }
    (pa & PTE_ADDR_MASK) | flags
}

/// Returns `true` iff `va` is a canonical 48-bit x86_64 virtual address
/// (bits 63..48 are sign-extended copies of bit 47).
#[inline]
pub const fn is_canonical_va(va: u64) -> bool {
    let top = (va as i64) >> 47;
    top == 0 || top == -1
}

/// Returns `true` iff `va` is a canonical low-half user virtual address
/// (`[USER_MIN_ADDR .. 0x0000_8000_0000_0000)`).
#[inline]
pub const fn is_valid_user_va(va: u64) -> bool {
    va >= USER_MIN_ADDR && va < 0x0000_8000_0000_0000
}

/// Bump allocator for 4 KiB page-table frames inside supervisor-only RAM
/// (with optional supervisor overflow pool at `ext_pool_base` for multi-GiB sparse 48-bit VAs).
#[derive(Debug, Clone)]
pub struct PageTableManager {
    pub pml4_gpa: u64,
    next_pt_gpa: u64,
    ext_pool_base: u64,
    ext_pool_end: u64,
    next_ext_pt_gpa: u64,
}

impl PageTableManager {
    /// Initialize an empty PML4 and map all supervisor-only pages (`0x1000..0x100000`).
    /// Page `0x0000` is deliberately left unmapped as a null-pointer guard.
    pub fn init(ram: &mut [u8]) -> Result<Self, PageTableError> {
        Self::init_with_ext_pool(ram, 0, 0)
    }

    /// Initialize an empty PML4 with an additional supervisor-only overflow PT pool
    /// `[ext_pool_base .. ext_pool_base + ext_pool_size)` (used by KVM for large 48-bit
    /// sparse VA address spaces such as Chromium PartitionAlloc + V8 cages).
    pub fn init_with_ext_pool(
        ram: &mut [u8],
        ext_pool_base: u64,
        ext_pool_size: u64,
    ) -> Result<Self, PageTableError> {
        let mut mgr = Self {
            pml4_gpa: PT_POOL_START,
            next_pt_gpa: PT_POOL_START + PAGE_SIZE,
            ext_pool_base,
            ext_pool_end: ext_pool_base.saturating_add(ext_pool_size),
            next_ext_pt_gpa: ext_pool_base,
        };
        zero_page(ram, mgr.pml4_gpa)?;

        // Map GDT/TSS/IDT (RW+NX, supervisor-only).
        mgr.map_page(ram, GDT_GPA, GDT_GPA, PagePerms::SUPERVISOR_RW)?;
        mgr.map_page(ram, IDT_GPA, IDT_GPA, PagePerms::SUPERVISOR_RW)?;
        // Map Ring-0 trampoline (RX, supervisor-only).
        mgr.map_page(ram, TRAMPOLINE_GPA, TRAMPOLINE_GPA, PagePerms::SUPERVISOR_RX)?;
        // Map Ring-0 exception stacks + per-vCPU TSS/RSP0 tables (`0x4000..0x10000`, supervisor-only).
        let mut addr = RING0_STACK_BOTTOM;
        while addr < PT_POOL_START {
            mgr.map_page(ram, addr, addr, PagePerms::SUPERVISOR_RW)?;
            addr += PAGE_SIZE;
        }
        // Map page-table pool itself (RW+NX, supervisor-only).
        let mut pt_addr = PT_POOL_START;
        while pt_addr < PT_POOL_END {
            mgr.map_page(ram, pt_addr, pt_addr, PagePerms::SUPERVISOR_RW)?;
            pt_addr += PAGE_SIZE;
        }

        Ok(mgr)
    }

    /// Bytes currently allocated from the overflow PT pool (for `MADV_DONTNEED` on VM reset).
    pub fn ext_pool_used_bytes(&self) -> u64 {
        self.next_ext_pt_gpa.saturating_sub(self.ext_pool_base)
    }

    fn alloc_table_ext(
        &mut self,
        ram: &mut [u8],
        ext: &mut [u8],
    ) -> Result<u64, PageTableError> {
        if let Some(next) = self.next_pt_gpa.checked_add(PAGE_SIZE) {
            if next <= PT_POOL_END {
                let gpa = self.next_pt_gpa;
                zero_page(ram, gpa)?;
                self.next_pt_gpa = next;
                return Ok(gpa);
            }
        }
        if self.ext_pool_base != 0 {
            if let Some(next) = self.next_ext_pt_gpa.checked_add(PAGE_SIZE) {
                if next <= self.ext_pool_end {
                    let gpa = self.next_ext_pt_gpa;
                    let rel = usize::try_from(gpa - self.ext_pool_base)
                        .map_err(|_| PageTableError::PageTableExhausted)?;
                    let end = rel
                        .checked_add(PAGE_SIZE as usize)
                        .ok_or(PageTableError::PageTableExhausted)?;
                    if end > ext.len() {
                        return Err(PageTableError::PageTableExhausted);
                    }
                    ext[rel..end].fill(0);
                    self.next_ext_pt_gpa = next;
                    return Ok(gpa);
                }
            }
        }
        Err(PageTableError::PageTableExhausted)
    }

    /// Map a single 4 KiB page (`va` -> `pa`) with strict W^X enforcement.
    pub fn map_page(
        &mut self,
        ram: &mut [u8],
        va: u64,
        pa: u64,
        perms: PagePerms,
    ) -> Result<(), PageTableError> {
        self.map_page_ext(ram, &mut [], va, pa, perms)
    }

    /// Map a single 4 KiB page (`va` -> `pa`) with optional overflow PT pool `ext`.
    pub fn map_page_ext(
        &mut self,
        ram: &mut [u8],
        ext: &mut [u8],
        va: u64,
        pa: u64,
        perms: PagePerms,
    ) -> Result<(), PageTableError> {
        if (va & 0xFFF) != 0 || (pa & 0xFFF) != 0 {
            return Err(PageTableError::Unaligned { addr: va });
        }
        if !is_canonical_va(va) {
            return Err(PageTableError::OutOfBounds {
                addr: va,
                len: PAGE_SIZE as usize,
            });
        }
        if perms.can_write() && perms.can_exec() {
            return Err(PageTableError::WxViolation);
        }
        // `PROT_NONE` reservations clear any existing PTE without allocating new
        // page-table frames (so large virtual arenas like V8's `PROT_NONE` reserves
        // consume zero page tables until pages are actually committed via `mprotect`).
        if perms.is_none() {
            return self.unmap_page_ext(ram, ext, va);
        }
        if perms.is_user() && !is_valid_user_va(va) {
            return Err(PageTableError::OutOfBounds {
                addr: va,
                len: PAGE_SIZE as usize,
            });
        }
        if (pa & !PTE_ADDR_MASK) != 0 {
            return Err(PageTableError::OutOfBounds {
                addr: pa,
                len: PAGE_SIZE as usize,
            });
        }

        let pml4_idx = ((va >> 39) & 0x1FF) as usize;
        let pdpt_idx = ((va >> 30) & 0x1FF) as usize;
        let pd_idx = ((va >> 21) & 0x1FF) as usize;
        let pt_idx = ((va >> 12) & 0x1FF) as usize;

        // Intermediate entries carry USER whenever any user page could live under them.
        // Leaf PTEs for supervisor memory (`0x0000_1000..0x000F_FFFF`) omit `PTE_USER`,
        // so Ring 3 stays strictly isolated even while PDE[0] also serves user pages in
        // `[0x0010_0000..0x001F_FFFF]` (e.g. `ET_EXEC` segments at `0x1ff000`).
        let pml4_user = PTE_USER;
        let pdpt_user = PTE_USER;
        let pd_user = if perms.is_user() || (pml4_idx == 0 && pdpt_idx == 0 && pd_idx == 0) {
            PTE_USER
        } else {
            0
        };

        let (pdpt_gpa, _) =
            self.ensure_next_table_ext(ram, ext, self.pml4_gpa, pml4_idx, pml4_user)?;
        let (pd_gpa, _) = self.ensure_next_table_ext(ram, ext, pdpt_gpa, pdpt_idx, pdpt_user)?;
        let (pt_gpa, _) = self.ensure_next_table_ext(ram, ext, pd_gpa, pd_idx, pd_user)?;

        let pte = encode_leaf_pte(pa, perms);
        write_entry_ext(ram, self.ext_pool_base, ext, pt_gpa, pt_idx, pte)?;
        Ok(())
    }

    /// Map a single 4 KiB page and report whether a previously-present PTE changed
    /// (requiring a hardware TLB shootdown).
    pub fn map_page_check_tlb(
        &mut self,
        ram: &mut [u8],
        va: u64,
        pa: u64,
        perms: PagePerms,
    ) -> Result<bool, PageTableError> {
        self.map_page_check_tlb_ext(ram, &mut [], va, pa, perms)
    }

    /// Map a single 4 KiB page using optional overflow PT pool `ext` and report whether
    /// a previously-present PTE changed (requiring a hardware TLB shootdown).
    pub fn map_page_check_tlb_ext(
        &mut self,
        ram: &mut [u8],
        ext: &mut [u8],
        va: u64,
        pa: u64,
        perms: PagePerms,
    ) -> Result<bool, PageTableError> {
        if (va & 0xFFF) != 0 || (pa & 0xFFF) != 0 {
            return Err(PageTableError::Unaligned { addr: va });
        }
        if !is_canonical_va(va) {
            return Err(PageTableError::OutOfBounds {
                addr: va,
                len: PAGE_SIZE as usize,
            });
        }
        if perms.can_write() && perms.can_exec() {
            return Err(PageTableError::WxViolation);
        }
        if perms.is_none() {
            return self.unmap_page_check_tlb_ext(ram, ext, va);
        }
        if perms.is_user() && !is_valid_user_va(va) {
            return Err(PageTableError::OutOfBounds {
                addr: va,
                len: PAGE_SIZE as usize,
            });
        }
        if (pa & !PTE_ADDR_MASK) != 0 {
            return Err(PageTableError::OutOfBounds {
                addr: pa,
                len: PAGE_SIZE as usize,
            });
        }

        let pml4_idx = ((va >> 39) & 0x1FF) as usize;
        let pdpt_idx = ((va >> 30) & 0x1FF) as usize;
        let pd_idx = ((va >> 21) & 0x1FF) as usize;
        let pt_idx = ((va >> 12) & 0x1FF) as usize;

        let pml4_user = if perms.is_user() { PTE_USER } else { 0 };
        let pdpt_user = if perms.is_user() { PTE_USER } else { 0 };
        let pd_user = if perms.is_user() { PTE_USER } else { 0 };

        let (pdpt_gpa, u1) =
            self.ensure_next_table_ext(ram, ext, self.pml4_gpa, pml4_idx, pml4_user)?;
        let (pd_gpa, u2) = self.ensure_next_table_ext(ram, ext, pdpt_gpa, pdpt_idx, pdpt_user)?;
        let (pt_gpa, u3) = self.ensure_next_table_ext(ram, ext, pd_gpa, pd_idx, pd_user)?;

        let pte = encode_leaf_pte(pa, perms);
        let prev = read_entry_ext(ram, self.ext_pool_base, ext, pt_gpa, pt_idx)?;
        if prev != pte {
            write_entry_ext(ram, self.ext_pool_base, ext, pt_gpa, pt_idx, pte)?;
        }
        Ok(u1 || u2 || u3 || ((prev & PTE_PRESENT) != 0 && prev != pte))
    }

    /// Unmap a single 4 KiB virtual page.
    pub fn unmap_page(&mut self, ram: &mut [u8], va: u64) -> Result<(), PageTableError> {
        self.unmap_page_ext(ram, &mut [], va)
    }

    /// Unmap a single 4 KiB virtual page using optional overflow PT pool `ext`.
    pub fn unmap_page_ext(
        &mut self,
        ram: &mut [u8],
        ext: &mut [u8],
        va: u64,
    ) -> Result<(), PageTableError> {
        let _ = self.unmap_page_check_tlb_ext(ram, ext, va)?;
        Ok(())
    }

    /// Unmap a single 4 KiB virtual page and return `true` if a present PTE was cleared.
    pub fn unmap_page_check_tlb_ext(
        &mut self,
        ram: &mut [u8],
        ext: &mut [u8],
        va: u64,
    ) -> Result<bool, PageTableError> {
        if (va & 0xFFF) != 0 {
            return Err(PageTableError::Unaligned { addr: va });
        }
        if !is_canonical_va(va) {
            return Err(PageTableError::OutOfBounds {
                addr: va,
                len: PAGE_SIZE as usize,
            });
        }
        let pml4_idx = ((va >> 39) & 0x1FF) as usize;
        let pdpt_idx = ((va >> 30) & 0x1FF) as usize;
        let pd_idx = ((va >> 21) & 0x1FF) as usize;
        let pt_idx = ((va >> 12) & 0x1FF) as usize;

        let pml4e = read_entry_ext(ram, self.ext_pool_base, ext, self.pml4_gpa, pml4_idx)?;
        if (pml4e & PTE_PRESENT) == 0 {
            return Ok(false);
        }
        let pdpte = read_entry_ext(ram, self.ext_pool_base, ext, pml4e & PTE_ADDR_MASK, pdpt_idx)?;
        if (pdpte & PTE_PRESENT) == 0 {
            return Ok(false);
        }
        let pde = read_entry_ext(ram, self.ext_pool_base, ext, pdpte & PTE_ADDR_MASK, pd_idx)?;
        if (pde & PTE_PRESENT) == 0 {
            return Ok(false);
        }
        let pt_gpa = pde & PTE_ADDR_MASK;
        let prev = read_entry_ext(ram, self.ext_pool_base, ext, pt_gpa, pt_idx)?;
        if prev != 0 {
            write_entry_ext(ram, self.ext_pool_base, ext, pt_gpa, pt_idx, 0)?;
        }
        Ok((prev & PTE_PRESENT) != 0)
    }

    /// Inspect current mapped permissions of a 4 KiB virtual page, or `None` if unmapped.
    pub fn lookup_page(&self, ram: &[u8], va: u64) -> Option<PagePerms> {
        self.lookup_page_ext(ram, &[], va)
    }

    /// Inspect current mapped permissions of a 4 KiB virtual page with overflow PT pool `ext`.
    pub fn lookup_page_ext(&self, ram: &[u8], ext: &[u8], va: u64) -> Option<PagePerms> {
        self.lookup_page_pa_ext(ram, ext, va).map(|(_, perms)| perms)
    }

    /// Inspect current mapped `(pa, perms)` of a 4 KiB virtual page with overflow PT pool `ext`.
    pub fn lookup_page_pa_ext(&self, ram: &[u8], ext: &[u8], va: u64) -> Option<(u64, PagePerms)> {
        if (va & 0xFFF) != 0 || !is_canonical_va(va) {
            return None;
        }
        let pml4_idx = ((va >> 39) & 0x1FF) as usize;
        let pdpt_idx = ((va >> 30) & 0x1FF) as usize;
        let pd_idx = ((va >> 21) & 0x1FF) as usize;
        let pt_idx = ((va >> 12) & 0x1FF) as usize;

        let pml4e = read_entry_ext(ram, self.ext_pool_base, ext, self.pml4_gpa, pml4_idx).ok()?;
        if (pml4e & PTE_PRESENT) == 0 {
            return None;
        }
        let pdpte =
            read_entry_ext(ram, self.ext_pool_base, ext, pml4e & PTE_ADDR_MASK, pdpt_idx).ok()?;
        if (pdpte & PTE_PRESENT) == 0 {
            return None;
        }
        let pde =
            read_entry_ext(ram, self.ext_pool_base, ext, pdpte & PTE_ADDR_MASK, pd_idx).ok()?;
        if (pde & PTE_PRESENT) == 0 {
            return None;
        }
        let pte = read_entry_ext(ram, self.ext_pool_base, ext, pde & PTE_ADDR_MASK, pt_idx).ok()?;
        if (pte & PTE_PRESENT) == 0 {
            return None;
        }
        let perms = PagePerms::new(
            true,
            (pte & PTE_WRITABLE) != 0,
            (pte & PTE_NX) == 0,
            (pte & PTE_USER) != 0,
        )
        .ok()?;
        Some((pte & PTE_ADDR_MASK, perms))
    }

    fn ensure_next_table_ext(
        &mut self,
        ram: &mut [u8],
        ext: &mut [u8],
        table_gpa: u64,
        idx: usize,
        extra_flags: u64,
    ) -> Result<(u64, bool), PageTableError> {
        let existing = read_entry_ext(ram, self.ext_pool_base, ext, table_gpa, idx)?;
        if (existing & PTE_PRESENT) != 0 {
            let mut upgraded = false;
            if (existing & extra_flags) != extra_flags {
                write_entry_ext(
                    ram,
                    self.ext_pool_base,
                    ext,
                    table_gpa,
                    idx,
                    existing | extra_flags,
                )?;
                upgraded = true;
            }
            return Ok((existing & PTE_ADDR_MASK, upgraded));
        }
        let child = self.alloc_table_ext(ram, ext)?;
        write_entry_ext(
            ram,
            self.ext_pool_base,
            ext,
            table_gpa,
            idx,
            (child & PTE_ADDR_MASK) | PTE_PRESENT | PTE_WRITABLE | extra_flags,
        )?;
        Ok((child, false))
    }
}

fn zero_page(ram: &mut [u8], gpa: u64) -> Result<(), PageTableError> {
    let start = usize::try_from(gpa).map_err(|_| PageTableError::OutOfBounds {
        addr: gpa,
        len: PAGE_SIZE as usize,
    })?;
    let end = start
        .checked_add(PAGE_SIZE as usize)
        .ok_or(PageTableError::OutOfBounds {
            addr: gpa,
            len: PAGE_SIZE as usize,
        })?;
    if end > ram.len() {
        return Err(PageTableError::OutOfBounds {
            addr: gpa,
            len: PAGE_SIZE as usize,
        });
    }
    ram[start..end].fill(0);
    Ok(())
}

fn read_entry_ext(
    ram: &[u8],
    ext_base: u64,
    ext: &[u8],
    table_gpa: u64,
    idx: usize,
) -> Result<u64, PageTableError> {
    if idx >= 512 {
        return Err(PageTableError::OutOfBounds {
            addr: table_gpa,
            len: 8,
        });
    }
    let byte_off = idx * 8;
    if ext_base != 0 && table_gpa >= ext_base {
        let rel = usize::try_from(table_gpa - ext_base).map_err(|_| PageTableError::OutOfBounds {
            addr: table_gpa,
            len: 8,
        })?;
        let off = rel.checked_add(byte_off).ok_or(PageTableError::OutOfBounds {
            addr: table_gpa,
            len: 8,
        })?;
        let end = off.checked_add(8).ok_or(PageTableError::OutOfBounds {
            addr: table_gpa,
            len: 8,
        })?;
        if end > ext.len() {
            return Err(PageTableError::OutOfBounds {
                addr: table_gpa.saturating_add(byte_off as u64),
                len: 8,
            });
        }
        return Ok(u64::from_le_bytes(ext[off..end].try_into().unwrap()));
    }
    let base = usize::try_from(table_gpa).map_err(|_| PageTableError::OutOfBounds {
        addr: table_gpa,
        len: 8,
    })?;
    let off = base.checked_add(byte_off).ok_or(PageTableError::OutOfBounds {
        addr: table_gpa,
        len: 8,
    })?;
    let end = off.checked_add(8).ok_or(PageTableError::OutOfBounds {
        addr: table_gpa,
        len: 8,
    })?;
    if end > ram.len() {
        return Err(PageTableError::OutOfBounds {
            addr: off as u64,
            len: 8,
        });
    }
    Ok(u64::from_le_bytes(ram[off..end].try_into().unwrap()))
}

fn write_entry_ext(
    ram: &mut [u8],
    ext_base: u64,
    ext: &mut [u8],
    table_gpa: u64,
    idx: usize,
    val: u64,
) -> Result<(), PageTableError> {
    if idx >= 512 {
        return Err(PageTableError::OutOfBounds {
            addr: table_gpa,
            len: 8,
        });
    }
    let byte_off = idx * 8;
    if ext_base != 0 && table_gpa >= ext_base {
        let rel = usize::try_from(table_gpa - ext_base).map_err(|_| PageTableError::OutOfBounds {
            addr: table_gpa,
            len: 8,
        })?;
        let off = rel.checked_add(byte_off).ok_or(PageTableError::OutOfBounds {
            addr: table_gpa,
            len: 8,
        })?;
        let end = off.checked_add(8).ok_or(PageTableError::OutOfBounds {
            addr: table_gpa,
            len: 8,
        })?;
        if end > ext.len() {
            return Err(PageTableError::OutOfBounds {
                addr: table_gpa.saturating_add(byte_off as u64),
                len: 8,
            });
        }
        ext[off..end].copy_from_slice(&val.to_le_bytes());
        return Ok(());
    }
    let base = usize::try_from(table_gpa).map_err(|_| PageTableError::OutOfBounds {
        addr: table_gpa,
        len: 8,
    })?;
    let off = base.checked_add(byte_off).ok_or(PageTableError::OutOfBounds {
        addr: table_gpa,
        len: 8,
    })?;
    let end = off.checked_add(8).ok_or(PageTableError::OutOfBounds {
        addr: table_gpa,
        len: 8,
    })?;
    if end > ram.len() {
        return Err(PageTableError::OutOfBounds {
            addr: off as u64,
            len: 8,
        });
    }
    ram[off..end].copy_from_slice(&val.to_le_bytes());
    Ok(())
}

/// Write the 64-bit GDT, TSS64 (`RSP0 = RING0_STACK_TOP`, `iomap_base = 104`),
/// per-vCPU TSS64 slots, and 256-entry IDT into supervisor-only guest RAM.
pub fn write_descriptor_tables(
    ram: &mut [u8],
    tramp: &TrampolineLayout,
) -> Result<(), PageTableError> {
    let min_end = (PER_VCPU_TSS_BASE + PER_VCPU_TSS_SLOTS * 128) as usize;
    if ram.len() < min_end {
        return Err(PageTableError::OutOfBounds {
            addr: PER_VCPU_TSS_BASE,
            len: (PER_VCPU_TSS_SLOTS * 128) as usize,
        });
    }
    let tss_limit: u64 = 103;
    let tss_base: u64 = TSS_GPA;
    let tss_lo: u64 = (tss_limit & 0xFFFF)
        | ((tss_base & 0xFF_FFFF) << 16)
        | (0x8Bu64 << 40)
        | (((tss_limit >> 16) & 0xF) << 48)
        | (((tss_base >> 24) & 0xFF) << 56);
    let tss_hi: u64 = tss_base >> 32;

    let gdt: [u64; 8] = [
        0x0000_0000_0000_0000,
        0x00AF_9A00_0000_FFFF,
        0x00CF_9200_0000_FFFF,
        0x00CF_FA00_0000_FFFF,
        0x00CF_F200_0000_FFFF,
        0x00AF_FA00_0000_FFFF,
        tss_lo,
        tss_hi,
    ];
    let gdt_off = GDT_GPA as usize;
    for (i, entry) in gdt.iter().enumerate() {
        ram[gdt_off + i * 8..gdt_off + (i + 1) * 8].copy_from_slice(&entry.to_le_bytes());
    }

    let tss_off = TSS_GPA as usize;
    ram[tss_off..tss_off + 104].fill(0);
    ram[tss_off + 4..tss_off + 12].copy_from_slice(&RING0_STACK_TOP.to_le_bytes());
    ram[tss_off + 102..tss_off + 104].copy_from_slice(&104u16.to_le_bytes());

    for slot in 0..PER_VCPU_TSS_SLOTS {
        let off = (PER_VCPU_TSS_BASE + slot * 128) as usize;
        let rsp0 = PER_VCPU_RSP0_BASE + (slot + 1) * 512;
        ram[off..off + 128].fill(0);
        ram[off + 4..off + 12].copy_from_slice(&rsp0.to_le_bytes());
        ram[off + 102..off + 104].copy_from_slice(&104u16.to_le_bytes());
    }

    let idt_off = IDT_GPA as usize;
    ram[idt_off..idt_off + 4096].fill(0);
    for vector in 0..256usize {
        let handler_off = match vector {
            0 => tramp.fault_de_off,
            3 => tramp.fault_bp_off,
            6 => tramp.fault_ud_off,
            8 => tramp.fault_df_off,
            13 => tramp.fault_gp_off,
            14 => tramp.fault_pf_off,
            _ => tramp.fault_other_off,
        };
        let handler_addr = TRAMPOLINE_GPA + handler_off;
        let gate_off = idt_off + vector * 16;
        let mut gate = [0u8; 16];
        gate[0..2].copy_from_slice(&(handler_addr as u16).to_le_bytes());
        gate[2..4].copy_from_slice(&0x0008u16.to_le_bytes());
        gate[4] = 0;
        gate[5] = if vector == 3 { 0xEE } else { 0x8E };
        gate[6..8].copy_from_slice(&((handler_addr >> 16) as u16).to_le_bytes());
        gate[8..12].copy_from_slice(&((handler_addr >> 32) as u32).to_le_bytes());
        ram[gate_off..gate_off + 16].copy_from_slice(&gate);
    }

    Ok(())
}

#[cfg(kani)]
mod proofs {
    use super::*;

    #[kani::proof]
    fn verify_encode_leaf_pte_never_emits_wx() {
        let pa: u64 = kani::any();
        let r: bool = kani::any();
        let w: bool = kani::any();
        let x: bool = kani::any();
        let u: bool = kani::any();
        if let Ok(perms) = PagePerms::new(r, w, x, u) {
            let pte = encode_leaf_pte(pa, perms);
            if (pte & PTE_PRESENT) != 0 {
                let writable = (pte & PTE_WRITABLE) != 0;
                let executable = (pte & PTE_NX) == 0;
                assert!(!(writable && executable));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_table_init_and_wx_walk() {
        let mut ram = vec![0u8; 4 * 1024 * 1024];
        let mut mgr = PageTableManager::init(&mut ram).unwrap();

        // Null page 0x0 must remain unmapped
        assert_eq!(mgr.lookup_page(&ram, 0), None);
        // Supervisor trampoline must be supervisor-only RX
        assert_eq!(
            mgr.lookup_page(&ram, TRAMPOLINE_GPA),
            Some(PagePerms::SUPERVISOR_RX)
        );
        // Supervisor stacks must be supervisor-only RW
        assert_eq!(
            mgr.lookup_page(&ram, RING0_STACK_BOTTOM),
            Some(PagePerms::SUPERVISOR_RW)
        );

        // User mapping round-trip + TLB check + unmap
        let va = USER_MIN_ADDR + 0x1000;
        assert!(!mgr
            .map_page_check_tlb(&mut ram, va, va, PagePerms::USER_RW)
            .unwrap());
        assert_eq!(mgr.lookup_page(&ram, va), Some(PagePerms::USER_RW));
        // Updating existing present PTE requires TLB shootdown
        assert!(mgr
            .map_page_check_tlb(&mut ram, va, va, PagePerms::USER_RX)
            .unwrap());
        assert_eq!(mgr.lookup_page(&ram, va), Some(PagePerms::USER_RX));
        mgr.unmap_page(&mut ram, va).unwrap();
        assert_eq!(mgr.lookup_page(&ram, va), None);

        // Descriptor tables & trampoline image sanity
        let (bytes, layout) = trampoline_image();
        assert_eq!(bytes.len(), layout.size);
        write_descriptor_tables(&mut ram, &layout).unwrap();
    }

    #[test]
    fn low_user_address_0x1ff000_and_supervisor_isolation() {
        assert_eq!(PT_POOL_END, 0x0010_0000);
        assert_eq!(USER_MIN_ADDR, 0x0010_0000);

        let mut ram = vec![0u8; 4 * 1024 * 1024];
        let mut mgr = PageTableManager::init(&mut ram).unwrap();

        // Map an ET_EXEC low user page at 0x1ff000 (inside PDE[0], right below 2 MiB)
        // and the adjacent page at 0x200000 (inside PDE[1]).
        assert!(!mgr
            .map_page_check_tlb(&mut ram, 0x001f_f000, 0x001f_f000, PagePerms::USER_RW)
            .unwrap());
        assert!(!mgr
            .map_page_check_tlb(&mut ram, 0x0020_0000, 0x0020_0000, PagePerms::USER_RO)
            .unwrap());

        assert_eq!(mgr.lookup_page(&ram, 0x001f_f000), Some(PagePerms::USER_RW));
        assert_eq!(mgr.lookup_page(&ram, 0x0020_0000), Some(PagePerms::USER_RO));

        // Supervisor pages below 0x100000 must stay strictly supervisor-only (leaf PTE_USER == 0).
        assert_eq!(mgr.lookup_page(&ram, 0), None);
        assert_eq!(
            mgr.lookup_page(&ram, GDT_GPA),
            Some(PagePerms::SUPERVISOR_RW)
        );
        assert_eq!(
            mgr.lookup_page(&ram, TRAMPOLINE_GPA),
            Some(PagePerms::SUPERVISOR_RX)
        );
        assert_eq!(
            mgr.lookup_page(&ram, PT_POOL_END - PAGE_SIZE),
            Some(PagePerms::SUPERVISOR_RW)
        );
        // Unmapped user page at USER_MIN_ADDR remains unmapped until explicitly mapped.
        assert_eq!(mgr.lookup_page(&ram, USER_MIN_ADDR), None);
    }

    #[test]
    fn low_pt_pool_spills_cleanly_to_ext_pool() {
        let mut ram = vec![0u8; 2 * 1024 * 1024];
        let ext_size = 4 * 1024 * 1024u64;
        let mut ext = vec![0u8; ext_size as usize];
        let mut mgr = PageTableManager::init_with_ext_pool(&mut ram, PT_EXT_GPA, ext_size).unwrap();

        // Low PT pool holds 240 pages (0x10000..0x100000). Map 300 distinct 2 MiB-aligned
        // user regions (each requiring a fresh PT page) so allocation spills cleanly into PT_EXT_GPA.
        assert_eq!(mgr.ext_pool_used_bytes(), 0);
        for i in 1u64..=300 {
            let va = i * 0x0020_0000;
            mgr.map_page_ext(&mut ram, &mut ext, va, va, PagePerms::USER_RW)
                .unwrap();
        }
        // Also map 0x1ff000 after spill to verify PDE[0] remains valid alongside ext-pool PTs.
        mgr.map_page_ext(&mut ram, &mut ext, 0x001f_f000, 0x001f_f000, PagePerms::USER_RW)
            .unwrap();

        assert!(
            mgr.ext_pool_used_bytes() > 0,
            "expected PT allocation to spill into PT_EXT_GPA after 240 low PT pages"
        );
        assert_eq!(
            mgr.lookup_page_ext(&ram, &ext, 0x001f_f000),
            Some(PagePerms::USER_RW)
        );
        assert_eq!(
            mgr.lookup_page_ext(&ram, &ext, 300 * 0x0020_0000),
            Some(PagePerms::USER_RW)
        );
        assert!(mgr
            .unmap_page_check_tlb_ext(&mut ram, &mut ext, 300 * 0x0020_0000)
            .unwrap());
        assert_eq!(mgr.lookup_page_ext(&ram, &ext, 300 * 0x0020_0000), None);
    }

    #[test]
    fn rejects_non_canonical_va_below_user_min_and_oob_pa() {
        let mut ram = vec![0u8; 2 * 1024 * 1024];
        let mut mgr = PageTableManager::init(&mut ram).unwrap();

        // Non-canonical VA (hole between 0x0000_8000_0000_0000 and 0xFFFF_7FFF_FFFF_FFFF).
        let non_canon = 0x0000_8000_0000_0000u64;
        assert!(!is_canonical_va(non_canon));
        assert!(matches!(
            mgr.map_page(&mut ram, non_canon, 0x0010_0000, PagePerms::USER_RW),
            Err(PageTableError::OutOfBounds { .. })
        ));
        assert!(matches!(
            mgr.unmap_page(&mut ram, non_canon),
            Err(PageTableError::OutOfBounds { .. })
        ));
        assert_eq!(mgr.lookup_page(&ram, non_canon), None);

        // User mapping below USER_MIN_ADDR (0x100000) or in upper canonical half must be rejected.
        assert!(matches!(
            mgr.map_page(&mut ram, 0x000f_f000, 0x0010_0000, PagePerms::USER_RW),
            Err(PageTableError::OutOfBounds { .. })
        ));
        assert!(matches!(
            mgr.map_page(
                &mut ram,
                0xFFFF_8000_0010_0000,
                0x0010_0000,
                PagePerms::USER_RW
            ),
            Err(PageTableError::OutOfBounds { .. })
        ));

        // Physical address exceeding 52-bit PTE_ADDR_MASK must be rejected.
        let oob_pa = 1u64 << 52;
        assert!(matches!(
            mgr.map_page(&mut ram, 0x0020_0000, oob_pa, PagePerms::USER_RW),
            Err(PageTableError::OutOfBounds { .. })
        ));
    }
}
