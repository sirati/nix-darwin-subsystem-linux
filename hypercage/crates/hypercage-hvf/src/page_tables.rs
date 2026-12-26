//! Pure-safe AArch64 W^X page-table builder supporting both 4 KiB (4-level, 48-bit VA)
//! and Apple Silicon native 16 KiB (3-level, 47-bit VA) translation granules.

use hypercage_abi::memory::{MemoryError, PagePerms};

/// Supervisor vector table base (`VBAR_EL1`, 2 KiB aligned inside supervisor RAM).
pub const VBAR_GPA: u64 = 0x0000_4000;
/// Supervisor EL1 scratch stack (unused on hot SVC path, used for fatal aborts).
pub const EL1_STACK_BOTTOM: u64 = 0x0000_8000;
pub const EL1_STACK_TOP: u64 = 0x0001_0000;
/// Supervisor page-table bump pool `[0x0001_0000 .. 0x0020_0000)`.
pub const PT_POOL_START: u64 = 0x0001_0000;
pub const PT_POOL_END: u64 = 0x0020_0000;
/// Lowest EL0 user virtual address (`2 MiB`, keeping supervisor pages strictly below).
pub const USER_MIN_ADDR: u64 = 0x0020_0000;

// ARMv8-A Stage-1 descriptor bits (VMSAv8-64).
const DESC_VALID: u64 = 1 << 0;
const DESC_TABLE_OR_PAGE: u64 = 1 << 1; // 1 = Table (L0/L1/L2) or Page (L3)
const ATTR_IDX_NORMAL: u64 = 0 << 2; // MAIR_EL1 Attr0 = Normal WBWA
const AP_EL1_RW_EL0_NONE: u64 = 0b00 << 6;
const AP_EL1_RW_EL0_RW: u64 = 0b01 << 6;
const AP_EL1_RO_EL0_NONE: u64 = 0b10 << 6;
const AP_EL1_RO_EL0_RO: u64 = 0b11 << 6;
const AP_MASK: u64 = 0b11 << 6;
const SH_INNER_SHAREABLE: u64 = 0b11 << 8;
const AF_ACCESSED: u64 = 1 << 10;
const PXN_PRIV_EXEC_NEVER: u64 = 1 << 53;
const UXN_USER_EXEC_NEVER: u64 = 1 << 54;

/// AArch64 Stage-1 translation granule supported by HyperCage HVF.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Granule {
    /// 4 KiB pages, 4-level translation (L0 -> L1 -> L2 -> L3, 512 entries/table, 48-bit VA).
    Size4KiB,
    /// 16 KiB pages, 3-level translation (L1 -> L2 -> L3, 2048 entries/table, 47-bit VA — Apple Silicon native).
    Size16KiB,
}

impl Granule {
    pub const fn page_size(self) -> u64 {
        match self {
            Self::Size4KiB => 4096,
            Self::Size16KiB => 16384,
        }
    }

    pub const fn page_shift(self) -> u32 {
        match self {
            Self::Size4KiB => 12,
            Self::Size16KiB => 14,
        }
    }

    pub const fn index_bits(self) -> u32 {
        match self {
            Self::Size4KiB => 9,  // 512 entries * 8B = 4 KiB
            Self::Size16KiB => 11, // 2048 entries * 8B = 16 KiB
        }
    }

    pub const fn addr_mask(self) -> u64 {
        match self {
            Self::Size4KiB => 0x0000_FFFF_FFFF_F000,
            Self::Size16KiB => 0x0000_FFFF_FFFF_C000,
        }
    }

    pub const fn max_va(self) -> u64 {
        match self {
            Self::Size4KiB => 1u64 << 48,
            Self::Size16KiB => 1u64 << 47,
        }
    }

    /// Architectural `TCR_EL1` value for `TTBR0_EL1` with this granule (`TTBR1` disabled via `EPD1`).
    pub const fn tcr_el1(self) -> u64 {
        let epd1: u64 = 1 << 23; // Disable TTBR1_EL1 walks
        let irgn0: u64 = 0b01 << 8; // Normal WBWA
        let orgn0: u64 = 0b01 << 10; // Normal WBWA
        let sh0: u64 = 0b11 << 12; // Inner Shareable
        let ips_40bit: u64 = 0b010 << 32; // 40-bit IPA (1 TiB)
        match self {
            Self::Size4KiB => {
                let t0sz: u64 = 16; // 64 - 16 = 48-bit VA (4 levels)
                let tg0_4k: u64 = 0b00 << 14;
                t0sz | irgn0 | orgn0 | sh0 | tg0_4k | epd1 | ips_40bit
            }
            Self::Size16KiB => {
                let t0sz: u64 = 17; // 64 - 17 = 47-bit VA (3 levels: L1/L2/L3)
                let tg0_16k: u64 = 0b10 << 14;
                t0sz | irgn0 | orgn0 | sh0 | tg0_16k | epd1 | ips_40bit
            }
        }
    }

    /// Architectural `MAIR_EL1`: Attr0 = 0xFF (Normal Memory, Inner/Outer Write-Back Non-Transient RW-Allocate).
    pub const fn mair_el1() -> u64 {
        0x0000_0000_0000_00FF
    }

    /// Architectural `SCTLR_EL1` enabling MMU (`M`), caches (`C`, `I`), EL0 cache ops (`DZE`, `UCT`, `UCI`), and `SPAN`.
    pub const fn sctlr_el1() -> u64 {
        (1 << 0) // M: MMU enable
            | (1 << 2) // C: Data cache enable
            | (1 << 12) // I: Instruction cache enable
            | (1 << 14) // DZE: Allow EL0 `DC ZVA` (glibc memset) without VM exit
            | (1 << 15) // UCT: Allow EL0 `MRS CTR_EL0` without VM exit
            | (1 << 23) // SPAN: Do not change PSTATE.PAN on exception
            | (1 << 26) // UCI: Allow EL0 `DC CVAU`/`IC IVAU`/`DC CIVAC` without VM exit
            | (1 << 28) // nTLSMD
            | (1 << 29) // LSMAOE
    }
}

/// Bump-allocated AArch64 Stage-1 page-table manager enforcing strict W^X
/// and supervisor/EL0 separation.
#[derive(Debug)]
pub struct Aarch64PageTableManager {
    pub granule: Granule,
    pub root_gpa: u64,
    next_pt_gpa: u64,
}

impl Aarch64PageTableManager {
    /// Initialize an empty root translation table and map supervisor-only `VBAR_EL1`,
    /// EL1 stack, and page-table pool (`[0x4000 .. PT_POOL_END)`).
    /// Address `0x0000` is left unmapped as a null-pointer guard.
    pub fn init(ram: &mut [u8], granule: Granule) -> Result<Self, MemoryError> {
        let ps = granule.page_size();
        // Align root table to granule boundary inside PT_POOL.
        let root_gpa = (PT_POOL_START + ps - 1) & !(ps - 1);
        let mut mgr = Self {
            granule,
            root_gpa,
            next_pt_gpa: root_gpa + ps,
        };
        zero_table(ram, root_gpa, ps)?;

        // Map supervisor VBAR_EL1 page(s) (EL1 RX, EL0 no-access).
        let vbar_start = VBAR_GPA & !(ps - 1);
        mgr.map_page(
            ram,
            vbar_start,
            vbar_start,
            PagePerms {
                read: true,
                write: false,
                exec: true,
                user: false,
            },
        )?;

        // Map EL1 stack (EL1 RW+PXN+UXN) if distinct from VBAR page.
        let mut addr = EL1_STACK_BOTTOM & !(ps - 1);
        while addr < EL1_STACK_TOP {
            if addr != vbar_start {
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
            }
            addr += ps;
        }

        // Map page-table pool as EL1 RW+NX.
        let mut pt_addr = root_gpa;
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
            pt_addr += ps;
        }

        Ok(mgr)
    }

    pub fn page_size(&self) -> u64 {
        self.granule.page_size()
    }

    fn alloc_table(&mut self, ram: &mut [u8]) -> Result<u64, MemoryError> {
        let ps = self.granule.page_size();
        if self.next_pt_gpa + ps > PT_POOL_END {
            return Err(MemoryError::PageTableExhausted);
        }
        let gpa = self.next_pt_gpa;
        self.next_pt_gpa += ps;
        zero_table(ram, gpa, ps)?;
        Ok(gpa)
    }

    /// Map a single page (`va` -> `pa`) with W^X enforcement (`write && exec` rejected).
    pub fn map_page(
        &mut self,
        ram: &mut [u8],
        va: u64,
        pa: u64,
        perms: PagePerms,
    ) -> Result<(), MemoryError> {
        let ps = self.granule.page_size();
        if (va & (ps - 1)) != 0 || (pa & (ps - 1)) != 0 {
            return Err(MemoryError::Unaligned { addr: va });
        }
        if va >= self.granule.max_va() {
            return Err(MemoryError::OutOfBounds {
                addr: va,
                len: ps as usize,
            });
        }
        if perms.write && perms.exec {
            return Err(MemoryError::WxViolation);
        }

        let (leaf_table_gpa, leaf_idx) = self.walk_or_alloc_leaf(ram, va)?;
        let desc = encode_leaf_descriptor(pa, perms, self.granule);
        write_entry(ram, leaf_table_gpa, leaf_idx, desc)
    }

    /// Unmap a single page at `va`.
    pub fn unmap_page(&mut self, ram: &mut [u8], va: u64) -> Result<(), MemoryError> {
        let ps = self.granule.page_size();
        if (va & (ps - 1)) != 0 {
            return Err(MemoryError::Unaligned { addr: va });
        }
        if va >= self.granule.max_va() {
            return Err(MemoryError::OutOfBounds {
                addr: va,
                len: ps as usize,
            });
        }
        let Some((leaf_table_gpa, leaf_idx)) = self.walk_existing_leaf(ram, va)? else {
            return Ok(());
        };
        write_entry(ram, leaf_table_gpa, leaf_idx, 0)
    }

    /// Inspect mapped permissions of `va`, or `None` if unmapped.
    pub fn lookup_page(&self, ram: &[u8], va: u64) -> Option<PagePerms> {
        let ps = self.granule.page_size();
        if (va & (ps - 1)) != 0 || va >= self.granule.max_va() {
            return None;
        }
        let (leaf_table_gpa, leaf_idx) = self.walk_existing_leaf(ram, va).ok()??;
        let desc = read_entry(ram, leaf_table_gpa, leaf_idx).ok()?;
        decode_leaf_descriptor(desc)
    }

    fn level_indices(&self, va: u64) -> ([usize; 4], usize) {
        let shift = self.granule.page_shift();
        let bits = self.granule.index_bits();
        let mask = (1u64 << bits) - 1;
        match self.granule {
            Granule::Size4KiB => {
                let l0 = ((va >> (shift + 3 * bits)) & mask) as usize;
                let l1 = ((va >> (shift + 2 * bits)) & mask) as usize;
                let l2 = ((va >> (shift + bits)) & mask) as usize;
                let l3 = ((va >> shift) & mask) as usize;
                ([l0, l1, l2, l3], 4)
            }
            Granule::Size16KiB => {
                // 3-level walk: L1 (bits 36..46), L2 (bits 25..35), L3 (bits 14..24)
                let l1 = ((va >> (shift + 2 * bits)) & mask) as usize;
                let l2 = ((va >> (shift + bits)) & mask) as usize;
                let l3 = ((va >> shift) & mask) as usize;
                ([l1, l2, l3, 0], 3)
            }
        }
    }

    fn walk_or_alloc_leaf(&mut self, ram: &mut [u8], va: u64) -> Result<(u64, usize), MemoryError> {
        let (indices, levels) = self.level_indices(va);
        let addr_mask = self.granule.addr_mask();
        let mut table = self.root_gpa;
        for &idx in &indices[..levels - 1] {
            let entry = read_entry(ram, table, idx)?;
            if (entry & DESC_VALID) != 0 {
                table = entry & addr_mask;
            } else {
                let child = self.alloc_table(ram)?;
                write_entry(ram, table, idx, (child & addr_mask) | DESC_VALID | DESC_TABLE_OR_PAGE)?;
                table = child;
            }
        }
        Ok((table, indices[levels - 1]))
    }

    fn walk_existing_leaf(&self, ram: &[u8], va: u64) -> Result<Option<(u64, usize)>, MemoryError> {
        let (indices, levels) = self.level_indices(va);
        let addr_mask = self.granule.addr_mask();
        let mut table = self.root_gpa;
        for &idx in &indices[..levels - 1] {
            let entry = read_entry(ram, table, idx)?;
            if (entry & DESC_VALID) == 0 {
                return Ok(None);
            }
            table = entry & addr_mask;
        }
        Ok(Some((table, indices[levels - 1])))
    }
}

fn encode_leaf_descriptor(pa: u64, perms: PagePerms, granule: Granule) -> u64 {
    if !perms.read && !perms.write && !perms.exec {
        return 0;
    }
    let ap = match (perms.user, perms.write) {
        (true, true) => AP_EL1_RW_EL0_RW,
        (true, false) => AP_EL1_RO_EL0_RO,
        (false, true) => AP_EL1_RW_EL0_NONE,
        (false, false) => AP_EL1_RO_EL0_NONE,
    };
    let mut xn = 0u64;
    if perms.user {
        // Never allow EL1 to execute EL0 user pages (hardware SMEP/PXN!).
        xn |= PXN_PRIV_EXEC_NEVER;
        if !perms.exec {
            xn |= UXN_USER_EXEC_NEVER;
        }
    } else {
        // Supervisor page: never executable from EL0.
        xn |= UXN_USER_EXEC_NEVER;
        if !perms.exec {
            xn |= PXN_PRIV_EXEC_NEVER;
        }
    }
    (pa & granule.addr_mask())
        | DESC_VALID
        | DESC_TABLE_OR_PAGE
        | ATTR_IDX_NORMAL
        | ap
        | SH_INNER_SHAREABLE
        | AF_ACCESSED
        | xn
}

fn decode_leaf_descriptor(desc: u64) -> Option<PagePerms> {
    if (desc & (DESC_VALID | DESC_TABLE_OR_PAGE)) != (DESC_VALID | DESC_TABLE_OR_PAGE) {
        return None;
    }
    let ap = desc & AP_MASK;
    let user = ap == AP_EL1_RW_EL0_RW || ap == AP_EL1_RO_EL0_RO;
    let write = ap == AP_EL1_RW_EL0_RW || ap == AP_EL1_RW_EL0_NONE;
    let exec = if user {
        (desc & UXN_USER_EXEC_NEVER) == 0
    } else {
        (desc & PXN_PRIV_EXEC_NEVER) == 0
    };
    Some(PagePerms {
        read: true,
        write,
        exec,
        user,
    })
}

fn zero_table(ram: &mut [u8], gpa: u64, size: u64) -> Result<(), MemoryError> {
    let start = gpa as usize;
    let end = start + size as usize;
    if end > ram.len() {
        return Err(MemoryError::OutOfBounds {
            addr: gpa,
            len: size as usize,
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
