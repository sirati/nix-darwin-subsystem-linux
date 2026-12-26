//! Safe 4-level x86_64 page-table builder enforcing supervisor/user isolation and W^X.

use hypercage_abi::memory::{MemoryError, PagePerms};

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
pub const PT_POOL_END: u64 = 0x0020_0000;
pub const USER_MIN_ADDR: u64 = 0x0020_0000;
/// Read-only shared KVM memory slot GPA (16 GiB, leaving up to 16 GiB sparse VA for JIT runtimes).
pub const RO_SHARED_GPA: u64 = 0x0000_0004_0000_0000;

const PTE_PRESENT: u64 = 1 << 0;
const PTE_WRITABLE: u64 = 1 << 1;
const PTE_USER: u64 = 1 << 2;
const PTE_NX: u64 = 1 << 63;
const PTE_ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

/// Bump allocator for 4 KiB page-table frames inside supervisor-only RAM.
#[derive(Debug)]
pub struct PageTableManager {
    pub pml4_gpa: u64,
    next_pt_gpa: u64,
}

impl PageTableManager {
    /// Initialize an empty PML4 and map all supervisor-only pages (`0x1000..0x100000`).
    /// Page `0x0000` is deliberately left unmapped as a null-pointer guard.
    pub fn init(ram: &mut [u8]) -> Result<Self, MemoryError> {
        let mut mgr = Self {
            pml4_gpa: PT_POOL_START,
            next_pt_gpa: PT_POOL_START + PAGE_SIZE,
        };
        zero_page(ram, mgr.pml4_gpa)?;

        // Map GDT/TSS/IDT (RW+NX, supervisor-only).
        mgr.map_page(
            ram,
            GDT_GPA,
            GDT_GPA,
            PagePerms {
                read: true,
                write: true,
                exec: false,
                user: false,
            },
        )?;
        mgr.map_page(
            ram,
            IDT_GPA,
            IDT_GPA,
            PagePerms {
                read: true,
                write: true,
                exec: false,
                user: false,
            },
        )?;
        // Map Ring-0 trampoline (RX, supervisor-only!).
        mgr.map_page(
            ram,
            TRAMPOLINE_GPA,
            TRAMPOLINE_GPA,
            PagePerms {
                read: true,
                write: false,
                exec: true,
                user: false,
            },
        )?;
        // Map Ring-0 exception stacks + per-vCPU TSS/RSP0 tables (`0x4000..0x10000`, supervisor-only).
        let mut addr = RING0_STACK_BOTTOM;
        while addr < PT_POOL_START {
            mgr.map_page(
                ram,
                addr,
                addr,
                PagePerms {
                    read: true,
                    write: true,
                    exec: false,
                    user: false,
                },
            )?;
            addr += PAGE_SIZE;
        }
        // Map page-table pool itself (RW+NX, supervisor-only).
        let mut pt_addr = PT_POOL_START;
        while pt_addr < PT_POOL_END {
            mgr.map_page(
                ram,
                pt_addr,
                pt_addr,
                PagePerms {
                    read: true,
                    write: true,
                    exec: false,
                    user: false,
                },
            )?;
            pt_addr += PAGE_SIZE;
        }

        Ok(mgr)
    }

    fn alloc_table(&mut self, ram: &mut [u8]) -> Result<u64, MemoryError> {
        if self.next_pt_gpa + PAGE_SIZE > PT_POOL_END {
            return Err(MemoryError::PageTableExhausted);
        }
        let gpa = self.next_pt_gpa;
        self.next_pt_gpa += PAGE_SIZE;
        zero_page(ram, gpa)?;
        Ok(gpa)
    }

    /// Map a single 4 KiB page (`va` -> `pa`) with W^X enforcement.
    pub fn map_page(
        &mut self,
        ram: &mut [u8],
        va: u64,
        pa: u64,
        perms: PagePerms,
    ) -> Result<(), MemoryError> {
        if (va & 0xFFF) != 0 || (pa & 0xFFF) != 0 {
            return Err(MemoryError::Unaligned { addr: va });
        }
        if perms.write && perms.exec {
            return Err(MemoryError::WxViolation);
        }
        // `PROT_NONE` reservations clear any existing PTE without allocating new
        // page-table frames (so large virtual arenas like V8's `PROT_NONE` reserves
        // consume zero page tables until pages are actually committed via `mprotect`).
        if !perms.read && !perms.write && !perms.exec {
            return self.unmap_page(ram, va);
        }

        let pml4_idx = ((va >> 39) & 0x1FF) as usize;
        let pdpt_idx = ((va >> 30) & 0x1FF) as usize;
        let pd_idx = ((va >> 21) & 0x1FF) as usize;
        let pt_idx = ((va >> 12) & 0x1FF) as usize;

        // Intermediate entries carry USER whenever any user page could live under them;
        // PDE[0] (0x0000_0000..0x001F_FFFF) stays strictly supervisor-only!
        let pml4_user = PTE_USER;
        let pdpt_user = PTE_USER;
        let pd_user = if perms.user { PTE_USER } else { 0 };

        let pdpt_gpa = self.ensure_next_table(ram, self.pml4_gpa, pml4_idx, pml4_user)?;
        let pd_gpa = self.ensure_next_table(ram, pdpt_gpa, pdpt_idx, pdpt_user)?;
        let pt_gpa = self.ensure_next_table(ram, pd_gpa, pd_idx, pd_user)?;

        let pte = if !perms.read && !perms.write && !perms.exec {
            0u64
        } else {
            let mut flags = PTE_PRESENT;
            if perms.write {
                flags |= PTE_WRITABLE;
            }
            if perms.user {
                flags |= PTE_USER;
            }
            if !perms.exec {
                flags |= PTE_NX;
            }
            (pa & PTE_ADDR_MASK) | flags
        };

        let prev = read_entry(ram, pt_gpa, pt_idx)?;
        write_entry(ram, pt_gpa, pt_idx, pte)?;
        let _ = prev;
        Ok(())
    }

    /// Map a single 4 KiB page and report whether a previously-present PTE changed
    /// (requiring a hardware TLB shootdown). Newly mapped pages from non-present PTEs
    /// never require TLB invalidation on x86_64.
    pub fn map_page_check_tlb(
        &mut self,
        ram: &mut [u8],
        va: u64,
        pa: u64,
        perms: PagePerms,
    ) -> Result<bool, MemoryError> {
        if (va & 0xFFF) != 0 || (pa & 0xFFF) != 0 {
            return Err(MemoryError::Unaligned { addr: va });
        }
        if perms.write && perms.exec {
            return Err(MemoryError::WxViolation);
        }

        let pml4_idx = ((va >> 39) & 0x1FF) as usize;
        let pdpt_idx = ((va >> 30) & 0x1FF) as usize;
        let pd_idx = ((va >> 21) & 0x1FF) as usize;
        let pt_idx = ((va >> 12) & 0x1FF) as usize;

        let pml4_user = if perms.user { PTE_USER } else { 0 };
        let pdpt_user = if perms.user { PTE_USER } else { 0 };
        let pd_user = if perms.user { PTE_USER } else { 0 };

        let pdpt_gpa = self.ensure_next_table(ram, self.pml4_gpa, pml4_idx, pml4_user)?;
        let pd_gpa = self.ensure_next_table(ram, pdpt_gpa, pdpt_idx, pdpt_user)?;
        let pt_gpa = self.ensure_next_table(ram, pd_gpa, pd_idx, pd_user)?;

        let pte = if !perms.read && !perms.write && !perms.exec {
            0u64
        } else {
            let mut flags = PTE_PRESENT;
            if perms.write {
                flags |= PTE_WRITABLE;
            }
            if perms.user {
                flags |= PTE_USER;
            }
            if !perms.exec {
                flags |= PTE_NX;
            }
            (pa & PTE_ADDR_MASK) | flags
        };

        let prev = read_entry(ram, pt_gpa, pt_idx)?;
        if prev != pte {
            write_entry(ram, pt_gpa, pt_idx, pte)?;
        }
        Ok((prev & PTE_PRESENT) != 0 && prev != pte)
    }

    /// Unmap a single 4 KiB virtual page.
    pub fn unmap_page(&mut self, ram: &mut [u8], va: u64) -> Result<(), MemoryError> {
        if (va & 0xFFF) != 0 {
            return Err(MemoryError::Unaligned { addr: va });
        }
        let pml4_idx = ((va >> 39) & 0x1FF) as usize;
        let pdpt_idx = ((va >> 30) & 0x1FF) as usize;
        let pd_idx = ((va >> 21) & 0x1FF) as usize;
        let pt_idx = ((va >> 12) & 0x1FF) as usize;

        let pml4e = read_entry(ram, self.pml4_gpa, pml4_idx)?;
        if (pml4e & PTE_PRESENT) == 0 {
            return Ok(());
        }
        let pdpte = read_entry(ram, pml4e & PTE_ADDR_MASK, pdpt_idx)?;
        if (pdpte & PTE_PRESENT) == 0 {
            return Ok(());
        }
        let pde = read_entry(ram, pdpte & PTE_ADDR_MASK, pd_idx)?;
        if (pde & PTE_PRESENT) == 0 {
            return Ok(());
        }
        write_entry(ram, pde & PTE_ADDR_MASK, pt_idx, 0)
    }

    /// Inspect current mapped permissions of a 4 KiB virtual page, or `None` if unmapped.
    pub fn lookup_page(&self, ram: &[u8], va: u64) -> Option<PagePerms> {
        if (va & 0xFFF) != 0 {
            return None;
        }
        let pml4_idx = ((va >> 39) & 0x1FF) as usize;
        let pdpt_idx = ((va >> 30) & 0x1FF) as usize;
        let pd_idx = ((va >> 21) & 0x1FF) as usize;
        let pt_idx = ((va >> 12) & 0x1FF) as usize;

        let pml4e = read_entry(ram, self.pml4_gpa, pml4_idx).ok()?;
        if (pml4e & PTE_PRESENT) == 0 {
            return None;
        }
        let pdpte = read_entry(ram, pml4e & PTE_ADDR_MASK, pdpt_idx).ok()?;
        if (pdpte & PTE_PRESENT) == 0 {
            return None;
        }
        let pde = read_entry(ram, pdpte & PTE_ADDR_MASK, pd_idx).ok()?;
        if (pde & PTE_PRESENT) == 0 {
            return None;
        }
        let pte = read_entry(ram, pde & PTE_ADDR_MASK, pt_idx).ok()?;
        if (pte & PTE_PRESENT) == 0 {
            return None;
        }
        Some(PagePerms {
            read: true,
            write: (pte & PTE_WRITABLE) != 0,
            exec: (pte & PTE_NX) == 0,
            user: (pte & PTE_USER) != 0,
        })
    }

    fn ensure_next_table(
        &mut self,
        ram: &mut [u8],
        table_gpa: u64,
        idx: usize,
        extra_flags: u64,
    ) -> Result<u64, MemoryError> {
        let existing = read_entry(ram, table_gpa, idx)?;
        if (existing & PTE_PRESENT) != 0 {
            if (existing & extra_flags) != extra_flags {
                write_entry(ram, table_gpa, idx, existing | extra_flags)?;
            }
            return Ok(existing & PTE_ADDR_MASK);
        }
        let child = self.alloc_table(ram)?;
        write_entry(
            ram,
            table_gpa,
            idx,
            (child & PTE_ADDR_MASK) | PTE_PRESENT | PTE_WRITABLE | extra_flags,
        )?;
        Ok(child)
    }
}

fn zero_page(ram: &mut [u8], gpa: u64) -> Result<(), MemoryError> {
    let start = gpa as usize;
    let end = start + PAGE_SIZE as usize;
    if end > ram.len() {
        return Err(MemoryError::OutOfBounds {
            addr: gpa,
            len: PAGE_SIZE as usize,
        });
    }
    ram[start..end].fill(0);
    Ok(())
}

fn read_entry(ram: &[u8], table_gpa: u64, idx: usize) -> Result<u64, MemoryError> {
    let off = table_gpa as usize + idx * 8;
    if off + 8 > ram.len() {
        return Err(MemoryError::OutOfBounds {
            addr: off as u64,
            len: 8,
        });
    }
    Ok(u64::from_le_bytes(ram[off..off + 8].try_into().unwrap()))
}

fn write_entry(ram: &mut [u8], table_gpa: u64, idx: usize, val: u64) -> Result<(), MemoryError> {
    let off = table_gpa as usize + idx * 8;
    if off + 8 > ram.len() {
        return Err(MemoryError::OutOfBounds {
            addr: off as u64,
            len: 8,
        });
    }
    ram[off..off + 8].copy_from_slice(&val.to_le_bytes());
    Ok(())
}

/// Write the 64-bit GDT, TSS64 (`RSP0 = RING0_STACK_TOP`, `iomap_base = 104`),
/// and 256-entry IDT into supervisor-only guest RAM.
pub fn write_descriptor_tables(
    ram: &mut [u8],
    tramp: &crate::trampoline::TrampolineLayout,
) -> Result<(), MemoryError> {
    // GDT (8 x 8-byte slots at GDT_GPA):
    // 0x00: Null
    // 0x08: Kernel 64-bit CS (DPL 0)
    // 0x10: Kernel DS/SS (DPL 0)
    // 0x18: User 32-bit compat CS placeholder (for STAR[63:48] = 0x1B)
    // 0x20: User DS/SS (DPL 3, selector 0x23)
    // 0x28: User 64-bit CS (DPL 3, selector 0x2B)
    // 0x30..0x3F: 64-bit TSS descriptor (busy, base = TSS_GPA, limit = 103)
    let tss_limit: u64 = 103;
    let tss_base: u64 = TSS_GPA;
    let tss_lo: u64 = (tss_limit & 0xFFFF)
        | ((tss_base & 0xFF_FFFF) << 16)
        | (0x8Bu64 << 40) // Present=1, DPL=0, S=0, Type=0xB (64-bit Busy TSS)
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

    // Legacy primary TSS64 (104 bytes at TSS_GPA) + 64 isolated per-vCPU TSS64 entries
    // in `[PER_VCPU_TSS_BASE .. PER_VCPU_RSP0_BASE)` so concurrent multi-vCPU `#PF`s never
    // share a Ring-0 exception stack.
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

    // IDT (256 x 16-byte 64-bit interrupt gates at IDT_GPA):
    let idt_off = IDT_GPA as usize;
    ram[idt_off..idt_off + 4096].fill(0);
    for vector in 0..256usize {
        let handler_off = match vector {
            0 => tramp.fault_de_off,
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
        gate[2..4].copy_from_slice(&0x0008u16.to_le_bytes()); // Kernel CS
        gate[4] = 0; // IST = 0 (uses RSP0 on Ring-3 -> Ring-0 switch)
        // Allow Ring-3 `int3` (#BP, vector 3) to enter the breakpoint gate cleanly
        // instead of escalating to `#GP(0x1a)`.
        gate[5] = if vector == 3 { 0xEE } else { 0x8E }; // Present=1, Interrupt Gate (0xE)
        gate[6..8].copy_from_slice(&((handler_addr >> 16) as u16).to_le_bytes());
        gate[8..12].copy_from_slice(&((handler_addr >> 32) as u32).to_le_bytes());
        ram[gate_off..gate_off + 16].copy_from_slice(&gate);
    }

    Ok(())
}
