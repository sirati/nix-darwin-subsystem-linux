#![forbid(unsafe_code)]

//! Pure-safe bridge delegating OS readiness polling (`epoll` / `kqueue`) and
//! anonymous `mmap` atomic ring memory to Tier 1 `hypercage-sys`.

#[cfg(unix)]
use std::sync::atomic::Ordering;

#[cfg(unix)]
use crate::memory::RingMemory;

pub use hypercage_sys::{OsReactor, ReactorEvent};

/// Page-aligned anonymous `mmap` region implementing [`RingMemory`] via
/// Tier 1 `hypercage_sys::MmapRegion`.
#[cfg(unix)]
pub struct MmapRingMemory {
    inner: hypercage_sys::MmapRegion,
}

#[cfg(unix)]
impl MmapRingMemory {
    /// Allocate a page-aligned anonymous `mmap` region of at least `size` bytes.
    pub fn new(size: usize) -> Result<Self, i32> {
        Ok(Self {
            inner: hypercage_sys::MmapRegion::new(size)?,
        })
    }

    pub fn len(&self) -> usize {
        self.inner.len()
    }

    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
}

#[cfg(unix)]
impl RingMemory for MmapRingMemory {
    fn read_bytes(&self, addr: u64, buf: &mut [u8]) -> Result<(), i32> {
        self.inner.read_bytes(addr, buf)
    }

    fn write_bytes(&self, addr: u64, data: &[u8]) -> Result<(), i32> {
        self.inner.write_bytes(addr, data)
    }

    fn atomic_load_u32(&self, addr: u64, order: Ordering) -> Result<u32, i32> {
        self.inner.atomic_load_u32(addr, order)
    }

    fn atomic_store_u32(&self, addr: u64, val: u32, order: Ordering) -> Result<(), i32> {
        self.inner.atomic_store_u32(addr, val, order)
    }

    fn atomic_fetch_or_u32(&self, addr: u64, val: u32, order: Ordering) -> Result<u32, i32> {
        self.inner.atomic_fetch_or_u32(addr, val, order)
    }

    fn atomic_fetch_and_u32(&self, addr: u64, val: u32, order: Ordering) -> Result<u32, i32> {
        self.inner.atomic_fetch_and_u32(addr, val, order)
    }
}
