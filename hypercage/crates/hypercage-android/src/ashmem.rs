//! Pure-safe (`#![forbid(unsafe_code)]`) Android `/dev/ashmem` shared-memory
//! device backed by `hypercage-sys` anonymous memfd/shm descriptors.
//!
//! Enforces name/size immutability once mapped, monotonic protection masks,
//! page-granularity pin/unpin ranges, and purge reporting (`ASHMEM_WAS_PURGED`).

use std::fs::File;

use hypercage_abi::errno::{EBADF, EINVAL, ENOMEM};

pub const ASHMEM_NAME_LEN: usize = 256;

// Linux/Android `/dev/ashmem` ioctl numbers (`_IO*('w', ...)` = 0x77).
pub const ASHMEM_SET_NAME: u64 = 0x4100_7701;
pub const ASHMEM_GET_NAME: u64 = 0x8100_7702;
pub const ASHMEM_SET_SIZE: u64 = 0x4008_7703;
pub const ASHMEM_GET_SIZE: u64 = 0x0000_7704;
pub const ASHMEM_SET_PROT_MASK: u64 = 0x4008_7705;
pub const ASHMEM_GET_PROT_MASK: u64 = 0x0000_7706;
pub const ASHMEM_PIN: u64 = 0x4008_7707;
pub const ASHMEM_UNPIN: u64 = 0x4008_7708;
pub const ASHMEM_GET_PIN_STATUS: u64 = 0x0000_7709;
pub const ASHMEM_PURGE_ALL_CACHES: u64 = 0x0000_770a;

pub const ASHMEM_NOT_PURGED: i64 = 0;
pub const ASHMEM_WAS_PURGED: i64 = 1;
pub const ASHMEM_IS_UNPINNED: i64 = 0;
pub const ASHMEM_IS_PINNED: i64 = 1;

const PROT_MASK_ALL: u32 = 0x7; // PROT_READ | PROT_WRITE | PROT_EXEC
const PAGE_SIZE: u32 = 4096;

/// `struct ashmem_pin` (8 bytes).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AshmemPin {
    pub offset: u32,
    pub len: u32,
}

impl AshmemPin {
    pub const SIZE: usize = 8;

    pub fn from_bytes(b: &[u8]) -> Result<Self, i32> {
        if b.len() < Self::SIZE {
            return Err(EINVAL);
        }
        Ok(Self {
            offset: u32::from_le_bytes(b[0..4].try_into().unwrap()),
            len: u32::from_le_bytes(b[4..8].try_into().unwrap()),
        })
    }

    pub fn to_bytes(self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..4].copy_from_slice(&self.offset.to_le_bytes());
        out[4..8].copy_from_slice(&self.len.to_le_bytes());
        out
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct UnpinnedRange {
    start: usize,
    end: usize,
    purged: bool,
}

/// An open `/dev/ashmem` region backed by a host anonymous memfd/shm file.
#[derive(Debug)]
pub struct AshmemRegion {
    name: String,
    size: usize,
    prot_mask: u32,
    mapped: bool,
    unpinned: Vec<UnpinnedRange>,
    backing: File,
}

impl AshmemRegion {
    /// Allocate a fresh `/dev/ashmem` instance backed by `hypercage_sys::create_memfd`.
    pub fn new() -> Result<Self, i32> {
        let backing = hypercage_sys::create_memfd("hypercage-ashmem").ok_or(ENOMEM)?;
        Ok(Self {
            name: String::new(),
            size: 0,
            prot_mask: PROT_MASK_ALL,
            mapped: false,
            unpinned: Vec::new(),
            backing,
        })
    }

    pub fn backing_file(&self) -> &File {
        &self.backing
    }

    /// `ASHMEM_SET_NAME`: allowed only before the region has been mapped.
    pub fn set_name(&mut self, raw: &str) -> Result<(), i32> {
        if self.mapped {
            return Err(EINVAL);
        }
        let clean = raw.split('\0').next().unwrap_or("");
        if clean.len() >= ASHMEM_NAME_LEN {
            return Err(EINVAL);
        }
        self.name = clean.to_string();
        Ok(())
    }

    /// `ASHMEM_GET_NAME`.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// `ASHMEM_SET_SIZE`: allowed only before mapping; resizes the underlying memfd/shm file.
    pub fn set_size(&mut self, size: usize) -> Result<(), i32> {
        if self.mapped || size == 0 || size > 512 * 1024 * 1024 {
            return Err(EINVAL);
        }
        self.backing
            .set_len(size as u64)
            .map_err(|e| hypercage_abi::errno::from_io_error(&e))?;
        self.size = size;
        self.unpinned.clear();
        Ok(())
    }

    /// `ASHMEM_GET_SIZE`.
    pub fn size(&self) -> usize {
        self.size
    }

    /// `ASHMEM_SET_PROT_MASK`: protection mask can only be narrowed (monotonic).
    pub fn set_prot_mask(&mut self, mask: u32) -> Result<(), i32> {
        if (mask & !PROT_MASK_ALL) != 0 {
            return Err(EINVAL);
        }
        if (mask & !self.prot_mask) != 0 {
            return Err(EINVAL);
        }
        self.prot_mask = mask;
        Ok(())
    }

    /// `ASHMEM_GET_PROT_MASK`.
    pub fn prot_mask(&self) -> u32 {
        self.prot_mask
    }

    /// Mark the region as mapped (locking name and size permanently, matching Linux ashmem).
    pub fn mark_mapped(&mut self) -> Result<(), i32> {
        if self.size == 0 {
            return Err(EINVAL);
        }
        self.mapped = true;
        Ok(())
    }

    pub fn is_mapped(&self) -> bool {
        self.mapped
    }

    fn normalize_pin(&self, pin: AshmemPin) -> Result<(usize, usize), i32> {
        if self.size == 0 {
            return Err(EBADF);
        }
        if (pin.offset & (PAGE_SIZE - 1)) != 0 || (pin.len & (PAGE_SIZE - 1)) != 0 {
            return Err(EINVAL);
        }
        let start = pin.offset as usize;
        let end = if pin.len == 0 {
            self.size
        } else {
            start.checked_add(pin.len as usize).ok_or(EINVAL)?
        };
        if start >= self.size || end > self.size || start >= end {
            return Err(EINVAL);
        }
        Ok((start, end))
    }

    /// `ASHMEM_UNPIN`: marks `[offset, offset+len)` as purgeable under memory pressure,
    /// coalescing overlapping/adjacent ranges with a strict cap so repeated unpins cannot OOM.
    pub fn unpin(&mut self, pin: AshmemPin) -> Result<i64, i32> {
        const MAX_UNPINNED_RANGES: usize = 4096;
        let (mut new_start, mut new_end) = self.normalize_pin(pin)?;
        let mut merged_purged = false;
        let mut next = Vec::with_capacity(self.unpinned.len().min(MAX_UNPINNED_RANGES) + 1);
        for r in self.unpinned.drain(..) {
            if r.end < new_start || r.start > new_end {
                next.push(r);
            } else {
                new_start = new_start.min(r.start);
                new_end = new_end.max(r.end);
                merged_purged |= r.purged;
            }
        }
        if next.len() >= MAX_UNPINNED_RANGES {
            self.unpinned = next;
            return Err(ENOMEM);
        }
        next.push(UnpinnedRange {
            start: new_start,
            end: new_end,
            purged: merged_purged,
        });
        next.sort_unstable_by_key(|r| r.start);
        self.unpinned = next;
        Ok(0)
    }

    /// `ASHMEM_PIN`: re-pins `[offset, offset+len)`, returning `ASHMEM_WAS_PURGED`
    /// if any overlapping unpinned slice was purged.
    pub fn pin(&mut self, pin: AshmemPin) -> Result<i64, i32> {
        let (start, end) = self.normalize_pin(pin)?;
        let mut was_purged = false;
        let mut next = Vec::with_capacity(self.unpinned.len());
        for r in self.unpinned.drain(..) {
            if r.end <= start || r.start >= end {
                next.push(r);
                continue;
            }
            if r.purged {
                was_purged = true;
            }
            if r.start < start {
                next.push(UnpinnedRange {
                    start: r.start,
                    end: start,
                    purged: r.purged,
                });
            }
            if r.end > end {
                next.push(UnpinnedRange {
                    start: end,
                    end: r.end,
                    purged: r.purged,
                });
            }
        }
        self.unpinned = next;
        Ok(if was_purged {
            ASHMEM_WAS_PURGED
        } else {
            ASHMEM_NOT_PURGED
        })
    }

    /// `ASHMEM_GET_PIN_STATUS`: returns `ASHMEM_IS_UNPINNED` if any part of the
    /// range is unpinned, else `ASHMEM_IS_PINNED`.
    pub fn get_pin_status(&self, pin: AshmemPin) -> Result<i64, i32> {
        let (start, end) = self.normalize_pin(pin)?;
        let any_unpinned = self
            .unpinned
            .iter()
            .any(|r| r.end > start && r.start < end);
        Ok(if any_unpinned {
            ASHMEM_IS_UNPINNED
        } else {
            ASHMEM_IS_PINNED
        })
    }

    /// `ASHMEM_PURGE_ALL_CACHES`: marks all unpinned ranges as purged, returning
    /// the number of purged ranges.
    pub fn purge_unpinned(&mut self) -> usize {
        let mut count = 0;
        for r in &mut self.unpinned {
            if !r.purged {
                r.purged = true;
                count += 1;
            }
        }
        count
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ashmem_lifecycle_prot_mask_and_pin_unpin_purge() {
        let mut reg = AshmemRegion::new().expect("ashmem memfd");
        reg.set_name("gralloc-buf").unwrap();
        assert_eq!(reg.name(), "gralloc-buf");
        reg.set_size(16384).unwrap();
        assert_eq!(reg.size(), 16384);

        // Monotonic prot mask: RW allowed, then R allowed, then re-adding W denied.
        reg.set_prot_mask(0x3).unwrap();
        reg.set_prot_mask(0x1).unwrap();
        assert_eq!(reg.set_prot_mask(0x3), Err(EINVAL));

        // Mapping locks name and size.
        reg.mark_mapped().unwrap();
        assert_eq!(reg.set_name("late"), Err(EINVAL));
        assert_eq!(reg.set_size(8192), Err(EINVAL));

        // Pin / unpin / purge status.
        let p = AshmemPin {
            offset: 4096,
            len: 4096,
        };
        assert_eq!(reg.get_pin_status(p).unwrap(), ASHMEM_IS_PINNED);
        reg.unpin(p).unwrap();
        assert_eq!(reg.get_pin_status(p).unwrap(), ASHMEM_IS_UNPINNED);
        assert_eq!(reg.purge_unpinned(), 1);
        assert_eq!(reg.pin(p).unwrap(), ASHMEM_WAS_PURGED);
        assert_eq!(reg.get_pin_status(p).unwrap(), ASHMEM_IS_PINNED);
        assert_eq!(reg.pin(p).unwrap(), ASHMEM_NOT_PURGED);
    }
}
