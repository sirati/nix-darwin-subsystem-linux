#![forbid(unsafe_code)]

//! Pure-safe compatibility adapter delegating x86_64 4-level W^X page tables
//! and GDT/TSS/IDT setup to Tier 2 [`hypercage_x86_pt`].

use hypercage_abi::memory::{MemoryError, PagePerms};

pub use hypercage_x86_pt::{
    GDT_GPA, IDT_GPA, PAGE_SIZE, PER_VCPU_RSP0_BASE, PER_VCPU_TSS_BASE, PER_VCPU_TSS_SLOTS,
    PT_POOL_END, PT_POOL_START, RING0_STACK_BOTTOM, RING0_STACK_TOP, RO_SHARED_GPA,
    TRAMPOLINE_GPA, TSS_GPA, USER_MIN_ADDR,
};

fn map_err(e: hypercage_x86_pt::PageTableError) -> MemoryError {
    match e {
        hypercage_x86_pt::PageTableError::OutOfBounds { addr, len } => {
            MemoryError::OutOfBounds { addr, len }
        }
        hypercage_x86_pt::PageTableError::Unaligned { addr } => MemoryError::Unaligned { addr },
        hypercage_x86_pt::PageTableError::WxViolation => MemoryError::WxViolation,
        hypercage_x86_pt::PageTableError::PageTableExhausted => MemoryError::PageTableExhausted,
    }
}

/// Thin wrapper over [`hypercage_x86_pt::PageTableManager`] accepting
/// `hypercage_abi::memory::PagePerms` and enforcing W^X via `hypercage-safety`.
#[derive(Debug)]
pub struct PageTableManager {
    pub pml4_gpa: u64,
    inner: hypercage_x86_pt::PageTableManager,
}

impl PageTableManager {
    pub fn init(ram: &mut [u8]) -> Result<Self, MemoryError> {
        let inner = hypercage_x86_pt::PageTableManager::init(ram).map_err(map_err)?;
        Ok(Self {
            pml4_gpa: inner.pml4_gpa,
            inner,
        })
    }

    pub fn map_page(
        &mut self,
        ram: &mut [u8],
        va: u64,
        pa: u64,
        perms: PagePerms,
    ) -> Result<(), MemoryError> {
        let checked = perms.to_checked()?;
        self.inner.map_page(ram, va, pa, checked).map_err(map_err)
    }

    pub fn map_page_check_tlb(
        &mut self,
        ram: &mut [u8],
        va: u64,
        pa: u64,
        perms: PagePerms,
    ) -> Result<bool, MemoryError> {
        let checked = perms.to_checked()?;
        self.inner
            .map_page_check_tlb(ram, va, pa, checked)
            .map_err(map_err)
    }

    pub fn unmap_page(&mut self, ram: &mut [u8], va: u64) -> Result<(), MemoryError> {
        self.inner.unmap_page(ram, va).map_err(map_err)
    }

    pub fn lookup_page(&self, ram: &[u8], va: u64) -> Option<PagePerms> {
        self.inner.lookup_page(ram, va).map(PagePerms::from)
    }
}

pub fn write_descriptor_tables(
    ram: &mut [u8],
    tramp: &crate::trampoline::TrampolineLayout,
) -> Result<(), MemoryError> {
    hypercage_x86_pt::write_descriptor_tables(ram, tramp).map_err(map_err)
}
