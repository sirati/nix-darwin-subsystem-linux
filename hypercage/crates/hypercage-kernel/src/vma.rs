//! Safe virtual memory manager (`brk`, `mmap`, `munmap`, `mprotect`) with W^X enforcement
//! and `/proc/self/maps` synthesis.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::{Arc, Mutex};

use hypercage_abi::errno::{self, EACCES, EEXIST, EINVAL, ENOMEM};
use hypercage_abi::memory::{GuestMemory, PagePerms};
use hypercage_abi::syscall::{MAP_FIXED, MAP_FIXED_NOREPLACE};

use crate::loader::InitialMapping;

const PAGE_SIZE: u64 = 4096;
const STACK_GUARD_GAP: u64 = 64 * 1024;

fn page_up(v: u64) -> Option<u64> {
    v.checked_add(PAGE_SIZE - 1).map(|x| x & !(PAGE_SIZE - 1))
}

#[derive(Debug, Clone)]
struct VmaRegion {
    len: u64,
    perms: PagePerms,
    label: String,
}

#[derive(Debug, Clone)]
pub struct MemoryManager {
    brk_start: u64,
    brk_current: u64,
    brk_mapped_end: u64,
    /// Top-down anonymous/file `mmap` cursor below the interpreter/stack.
    mmap_cursor: u64,
    /// Active mapped VMAs (`start -> VmaRegion`) including initial ELF/stack/vvar/vdso.
    vmas: BTreeMap<u64, VmaRegion>,
}

impl MemoryManager {
    pub fn new(brk_start: u64, mmap_top: u64) -> Self {
        Self::with_initial_mappings(brk_start, mmap_top, &[])
    }

    pub fn with_initial_mappings(
        brk_start: u64,
        mmap_top: u64,
        initial: &[InitialMapping],
    ) -> Self {
        let mmap_cursor = mmap_top.saturating_sub(STACK_GUARD_GAP) & !(PAGE_SIZE - 1);
        let mut vmas = BTreeMap::new();
        for m in initial {
            if m.len > 0 {
                vmas.insert(
                    m.start,
                    VmaRegion {
                        len: m.len,
                        perms: m.perms,
                        label: m.label.clone(),
                    },
                );
            }
        }
        Self {
            brk_start,
            brk_current: brk_start,
            brk_mapped_end: brk_start,
            mmap_cursor,
            vmas,
        }
    }

    pub fn brk<M: GuestMemory>(&mut self, mem: &mut M, requested: u64) -> u64 {
        if requested == 0 || requested < self.brk_start {
            return self.brk_current;
        }
        let Some(new_mapped_end) = page_up(requested) else {
            return self.brk_current;
        };
        if new_mapped_end >= self.mmap_cursor {
            return self.brk_current;
        }
        if new_mapped_end > self.brk_mapped_end {
            let delta = new_mapped_end - self.brk_mapped_end;
            if mem
                .map_pages(self.brk_mapped_end, delta, PagePerms::USER_RW)
                .is_err()
            {
                return self.brk_current;
            }
            if mem.zero_bytes(self.brk_mapped_end, delta as usize).is_err() {
                return self.brk_current;
            }
            self.brk_mapped_end = new_mapped_end;
            self.vmas.insert(
                self.brk_start,
                VmaRegion {
                    len: self.brk_mapped_end - self.brk_start,
                    perms: PagePerms::USER_RW,
                    label: "[heap]".to_string(),
                },
            );
        } else if new_mapped_end < self.brk_mapped_end {
            let delta = self.brk_mapped_end - new_mapped_end;
            let _ = mem.unmap_pages(new_mapped_end, delta);
            self.brk_mapped_end = new_mapped_end;
            if self.brk_mapped_end > self.brk_start {
                self.vmas.insert(
                    self.brk_start,
                    VmaRegion {
                        len: self.brk_mapped_end - self.brk_start,
                        perms: PagePerms::USER_RW,
                        label: "[heap]".to_string(),
                    },
                );
            } else {
                self.vmas.remove(&self.brk_start);
            }
        }
        self.brk_current = requested;
        self.brk_current
    }

    #[allow(clippy::too_many_arguments)]
    pub fn mmap<M: GuestMemory>(
        &mut self,
        mem: &mut M,
        addr_hint: u64,
        len: u64,
        prot: u32,
        flags: u32,
        initial_data: Option<&[u8]>,
        label: Option<&str>,
    ) -> i64 {
        if len == 0 {
            return errno::neg(EINVAL);
        }
        let Some(aligned_len) = page_up(len) else {
            return errno::neg(ENOMEM);
        };
        let perms = match PagePerms::from_linux_prot(prot) {
            Ok(p) => p,
            Err(_) => return errno::neg(EACCES),
        };

        let is_fixed = (flags & MAP_FIXED) != 0;
        let is_fixed_noreplace = (flags & MAP_FIXED_NOREPLACE) != 0;

        let target = if is_fixed || is_fixed_noreplace {
            if (addr_hint & 0xFFF) != 0 {
                return errno::neg(EINVAL);
            }
            if is_fixed_noreplace && self.overlaps_any(addr_hint, aligned_len) {
                return errno::neg(EEXIST);
            }
            addr_hint
        } else if addr_hint != 0
            && (addr_hint & 0xFFF) == 0
            && addr_hint >= self.brk_mapped_end.saturating_add(PAGE_SIZE)
            && addr_hint.saturating_add(aligned_len) <= self.mmap_cursor
            && !self.overlaps_any(addr_hint, aligned_len)
        {
            addr_hint
        } else {
            // Allocate downward from `mmap_cursor`.
            let Some(candidate) = self.mmap_cursor.checked_sub(aligned_len) else {
                return errno::neg(ENOMEM);
            };
            if candidate < self.brk_mapped_end.saturating_add(PAGE_SIZE) {
                return errno::neg(ENOMEM);
            }
            self.mmap_cursor = candidate;
            candidate
        };

        if mem.map_pages(target, aligned_len, perms).is_err() {
            return errno::neg(ENOMEM);
        }
        if mem.zero_bytes(target, aligned_len as usize).is_err() {
            return errno::neg(ENOMEM);
        }
        if let Some(bytes) = initial_data {
            let copy_len = bytes.len().min(aligned_len as usize);
            if mem.write_bytes(target, &bytes[..copy_len]).is_err() {
                return errno::neg(ENOMEM);
            }
        }
        self.clear_vma_range(target, aligned_len);
        self.vmas.insert(
            target,
            VmaRegion {
                len: aligned_len,
                perms,
                label: label.unwrap_or("").to_string(),
            },
        );
        target as i64
    }

    pub fn munmap<M: GuestMemory>(&mut self, mem: &mut M, addr: u64, len: u64) -> i64 {
        if (addr & 0xFFF) != 0 || len == 0 {
            return errno::neg(EINVAL);
        }
        let Some(aligned_len) = page_up(len) else {
            return errno::neg(EINVAL);
        };
        if mem.unmap_pages(addr, aligned_len).is_err() {
            return errno::neg(EINVAL);
        }
        self.clear_vma_range(addr, aligned_len);
        0
    }

    pub fn mprotect<M: GuestMemory>(&mut self, mem: &mut M, addr: u64, len: u64, prot: u32) -> i64 {
        if (addr & 0xFFF) != 0 {
            return errno::neg(EINVAL);
        }
        if len == 0 {
            return 0;
        }
        let Some(aligned_len) = page_up(len) else {
            return errno::neg(ENOMEM);
        };
        let perms = match PagePerms::from_linux_prot(prot) {
            Ok(p) => p,
            Err(_) => return errno::neg(EACCES),
        };
        if mem.map_pages(addr, aligned_len, perms).is_err() {
            return errno::neg(ENOMEM);
        }
        self.update_vma_perms(addr, aligned_len, perms);
        0
    }

    /// Render Linux `/proc/self/maps` format from active VMAs.
    pub fn render_proc_maps(&self) -> String {
        let mut out = String::new();
        for (&start, r) in &self.vmas {
            let end = start.saturating_add(r.len);
            let pr = if r.perms.read { 'r' } else { '-' };
            let pw = if r.perms.write { 'w' } else { '-' };
            let px = if r.perms.exec { 'x' } else { '-' };
            if r.label.is_empty() {
                let _ = writeln!(out, "{start:08x}-{end:08x} {pr}{pw}{px}p 00000000 00:00 0");
            } else {
                let _ = writeln!(
                    out,
                    "{start:08x}-{end:08x} {pr}{pw}{px}p 00000000 00:00 0          {}",
                    r.label
                );
            }
        }
        out
    }

    /// Total mapped virtual memory in KiB (for `/proc/self/status` `VmSize`).
    pub fn total_mapped_kb(&self) -> u64 {
        let bytes: u64 = self.vmas.values().map(|r| r.len).sum();
        bytes / 1024
    }

    fn overlaps_any(&self, start: u64, len: u64) -> bool {
        let end = start.saturating_add(len);
        for (&s, r) in &self.vmas {
            let e = s.saturating_add(r.len);
            if start < e && s < end {
                return true;
            }
        }
        false
    }

    fn clear_vma_range(&mut self, start: u64, len: u64) {
        let end = start.saturating_add(len);
        let keys: Vec<u64> = self.vmas.keys().copied().collect();
        for s in keys {
            let Some(r) = self.vmas.get(&s).cloned() else {
                continue;
            };
            let e = s.saturating_add(r.len);
            if e <= start || s >= end {
                continue;
            }
            self.vmas.remove(&s);
            if s < start {
                self.vmas.insert(
                    s,
                    VmaRegion {
                        len: start - s,
                        perms: r.perms,
                        label: r.label.clone(),
                    },
                );
            }
            if e > end {
                self.vmas.insert(
                    end,
                    VmaRegion {
                        len: e - end,
                        perms: r.perms,
                        label: r.label,
                    },
                );
            }
        }
    }

    fn update_vma_perms(&mut self, start: u64, len: u64, perms: PagePerms) {
        let end = start.saturating_add(len);
        let keys: Vec<u64> = self.vmas.keys().copied().collect();
        let mut matched_any = false;
        for s in keys {
            let Some(r) = self.vmas.get(&s).cloned() else {
                continue;
            };
            let e = s.saturating_add(r.len);
            if e <= start || s >= end {
                continue;
            }
            matched_any = true;
            self.vmas.remove(&s);
            if s < start {
                self.vmas.insert(
                    s,
                    VmaRegion {
                        len: start - s,
                        perms: r.perms,
                        label: r.label.clone(),
                    },
                );
            }
            let mid_start = s.max(start);
            let mid_end = e.min(end);
            self.vmas.insert(
                mid_start,
                VmaRegion {
                    len: mid_end - mid_start,
                    perms,
                    label: r.label.clone(),
                },
            );
            if e > end {
                self.vmas.insert(
                    end,
                    VmaRegion {
                        len: e - end,
                        perms: r.perms,
                        label: r.label,
                    },
                );
            }
        }
        if !matched_any {
            self.vmas.insert(
                start,
                VmaRegion {
                    len,
                    perms,
                    label: String::new(),
                },
            );
        }
    }
}

/// Thread-safe shared wrapper around `MemoryManager` so `clone(CLONE_VM | CLONE_THREAD)`
/// guest threads share a single synchronized VMA table and `brk`/`mmap` allocator.
#[derive(Debug, Clone)]
pub struct SharedMemoryManager {
    inner: Arc<Mutex<MemoryManager>>,
}

impl SharedMemoryManager {
    pub fn new(brk_start: u64, mmap_top: u64) -> Self {
        Self {
            inner: Arc::new(Mutex::new(MemoryManager::new(brk_start, mmap_top))),
        }
    }

    pub fn with_initial_mappings(
        brk_start: u64,
        mmap_top: u64,
        initial: &[InitialMapping],
    ) -> Self {
        Self {
            inner: Arc::new(Mutex::new(MemoryManager::with_initial_mappings(
                brk_start, mmap_top, initial,
            ))),
        }
    }

    pub fn brk<M: GuestMemory>(&self, mem: &mut M, requested: u64) -> u64 {
        self.inner.lock().unwrap().brk(mem, requested)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn mmap<M: GuestMemory>(
        &self,
        mem: &mut M,
        addr_hint: u64,
        len: u64,
        prot: u32,
        flags: u32,
        initial_data: Option<&[u8]>,
        label: Option<&str>,
    ) -> i64 {
        self.inner
            .lock()
            .unwrap()
            .mmap(mem, addr_hint, len, prot, flags, initial_data, label)
    }

    pub fn munmap<M: GuestMemory>(&self, mem: &mut M, addr: u64, len: u64) -> i64 {
        self.inner.lock().unwrap().munmap(mem, addr, len)
    }

    pub fn mprotect<M: GuestMemory>(&self, mem: &mut M, addr: u64, len: u64, prot: u32) -> i64 {
        self.inner.lock().unwrap().mprotect(mem, addr, len, prot)
    }

    pub fn render_proc_maps(&self) -> String {
        self.inner.lock().unwrap().render_proc_maps()
    }

    pub fn total_mapped_kb(&self) -> u64 {
        self.inner.lock().unwrap().total_mapped_kb()
    }
}
