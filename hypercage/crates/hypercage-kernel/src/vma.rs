//! Safe virtual memory manager (`brk`, `mmap`, `munmap`, `mprotect`) with W^X enforcement
//! and `/proc/self/maps` synthesis.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::File;
use std::os::unix::fs::FileExt;
use std::sync::{Arc, Mutex};

use hypercage_abi::errno::{self, EACCES, EEXIST, EFAULT, EINVAL, ENOMEM};
use hypercage_abi::memory::{GuestMemory, PagePerms};
use hypercage_abi::syscall::{
    MAP_FIXED, MAP_FIXED_NOREPLACE, MREMAP_DONTUNMAP, MREMAP_FIXED, MREMAP_MAYMOVE,
};

use crate::loader::InitialMapping;

const PAGE_SIZE: u64 = 4096;
const STACK_GUARD_GAP: u64 = 64 * 1024;

fn page_up(v: u64) -> Option<u64> {
    v.checked_add(PAGE_SIZE - 1).map(|x| x & !(PAGE_SIZE - 1))
}

#[derive(Clone)]
pub struct SharedFileBacking {
    pub file: Arc<File>,
    pub file_offset: u64,
    pub mapped_len: u64,
}

impl std::fmt::Debug for SharedFileBacking {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SharedFileBacking")
            .field("file_offset", &self.file_offset)
            .field("mapped_len", &self.mapped_len)
            .finish()
    }
}

#[derive(Debug, Clone)]
struct VmaRegion {
    len: u64,
    perms: PagePerms,
    label: String,
    shared_backing: Option<SharedFileBacking>,
}

#[derive(Debug, Clone)]
pub struct MemoryManager {
    brk_start: u64,
    brk_current: u64,
    brk_mapped_end: u64,
    /// Upper bound for top-down anonymous/file `mmap` allocations below the interpreter/stack.
    mmap_top_limit: u64,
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
        let mmap_top_limit = mmap_top.saturating_sub(STACK_GUARD_GAP) & !(PAGE_SIZE - 1);
        let mut vmas = BTreeMap::new();
        for m in initial {
            if m.len > 0 {
                vmas.insert(
                    m.start,
                    VmaRegion {
                        len: m.len,
                        perms: m.perms,
                        label: m.label.clone(),
                        shared_backing: None,
                    },
                );
            }
        }
        Self {
            brk_start,
            brk_current: brk_start,
            brk_mapped_end: brk_start,
            mmap_top_limit,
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
        if new_mapped_end >= self.mmap_top_limit {
            return self.brk_current;
        }
        if new_mapped_end > self.brk_mapped_end {
            let delta = new_mapped_end - self.brk_mapped_end;
            if self.overlaps_any_except(self.brk_mapped_end, delta, self.brk_start) {
                return self.brk_current;
            }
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
                    shared_backing: None,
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
                        shared_backing: None,
                    },
                );
            } else {
                self.vmas.remove(&self.brk_start);
            }
        }
        self.brk_current = requested;
        self.brk_current
    }

    fn find_free_gap_top_down(&self, aligned_len: u64) -> Option<u64> {
        let min_addr = self.brk_mapped_end.saturating_add(PAGE_SIZE);
        let mut ceiling = self.mmap_top_limit;
        for (&start, r) in self.vmas.iter().rev() {
            let end = start.saturating_add(r.len);
            if end <= ceiling && ceiling.saturating_sub(end) >= aligned_len {
                let cand = ceiling - aligned_len;
                if cand >= min_addr {
                    return Some(cand);
                }
            }
            if start < ceiling {
                ceiling = start;
            }
            if ceiling < min_addr.saturating_add(aligned_len) {
                return None;
            }
        }
        if ceiling >= min_addr.saturating_add(aligned_len) {
            Some(ceiling - aligned_len)
        } else {
            None
        }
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
        self.mmap_with_backing(mem, addr_hint, len, prot, flags, initial_data, label, None)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn mmap_with_backing<M: GuestMemory>(
        &mut self,
        mem: &mut M,
        addr_hint: u64,
        len: u64,
        prot: u32,
        flags: u32,
        initial_data: Option<&[u8]>,
        label: Option<&str>,
        shared_backing: Option<SharedFileBacking>,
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
            && addr_hint.saturating_add(aligned_len) <= self.mmap_top_limit
            && !self.overlaps_any(addr_hint, aligned_len)
        {
            addr_hint
        } else {
            let Some(candidate) = self.find_free_gap_top_down(aligned_len) else {
                return errno::neg(ENOMEM);
            };
            candidate
        };

        if is_fixed {
            self.flush_shared_range(mem, target, aligned_len);
        }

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
                shared_backing,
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
        self.flush_shared_range(mem, addr, aligned_len);
        if mem.unmap_pages(addr, aligned_len).is_err() {
            return errno::neg(EINVAL);
        }
        self.clear_vma_range(addr, aligned_len);
        0
    }

    pub fn msync<M: GuestMemory>(&self, mem: &M, addr: u64, len: u64) -> i64 {
        if (addr & 0xFFF) != 0 {
            return errno::neg(EINVAL);
        }
        if len == 0 {
            return 0;
        }
        let Some(aligned_len) = page_up(len) else {
            return errno::neg(ENOMEM);
        };
        self.flush_shared_range(mem, addr, aligned_len);
        0
    }

    pub fn flush_all_shared<M: GuestMemory>(&self, mem: &M) {
        for (&start, r) in &self.vmas {
            if r.shared_backing.is_some() {
                self.flush_vma_region(mem, start, r, start, start.saturating_add(r.len));
            }
        }
    }

    fn flush_shared_range<M: GuestMemory>(&self, mem: &M, start: u64, len: u64) {
        let end = start.saturating_add(len);
        for (&s, r) in &self.vmas {
            if r.shared_backing.is_none() {
                continue;
            }
            let e = s.saturating_add(r.len);
            if e <= start || s >= end {
                continue;
            }
            self.flush_vma_region(mem, s, r, start.max(s), end.min(e));
        }
    }

    fn flush_vma_region<M: GuestMemory>(
        &self,
        mem: &M,
        vma_start: u64,
        r: &VmaRegion,
        ov_start: u64,
        ov_end: u64,
    ) {
        let Some(ref sb) = r.shared_backing else {
            return;
        };
        if !r.perms.write || ov_end <= ov_start {
            return;
        }
        let rel_start = ov_start - vma_start;
        if rel_start >= sb.mapped_len {
            return;
        }
        let max_bytes = (ov_end - ov_start).min(sb.mapped_len - rel_start) as usize;
        if max_bytes == 0 {
            return;
        }
        let mut buf = vec![0u8; max_bytes];
        if mem.read_bytes(ov_start, &mut buf).is_ok() {
            let _ = sb.file.write_all_at(&buf, sb.file_offset + rel_start);
        }
    }

    pub fn mremap<M: GuestMemory>(
        &mut self,
        mem: &mut M,
        old_addr: u64,
        old_size: u64,
        new_size: u64,
        flags: u32,
        new_addr_arg: u64,
    ) -> i64 {
        if (old_addr & 0xFFF) != 0 || new_size == 0 {
            return errno::neg(EINVAL);
        }
        let unknown = flags & !(MREMAP_MAYMOVE | MREMAP_FIXED | MREMAP_DONTUNMAP);
        if unknown != 0 {
            return errno::neg(EINVAL);
        }
        if (flags & MREMAP_FIXED) != 0 && (flags & MREMAP_MAYMOVE) == 0 {
            return errno::neg(EINVAL);
        }
        let Some(old_aligned) = page_up(old_size) else {
            return errno::neg(EINVAL);
        };
        let Some(new_aligned) = page_up(new_size) else {
            return errno::neg(ENOMEM);
        };
        let Some(orig) = self.vmas.get(&old_addr).cloned() else {
            return errno::neg(EFAULT);
        };
        let old_len = if old_aligned == 0 { orig.len } else { old_aligned };
        let copy_bytes = old_len.min(new_aligned) as usize;

        // Case 1: Shrink in place (unless MREMAP_FIXED forces relocation).
        if (flags & MREMAP_FIXED) == 0 && new_aligned <= old_len {
            let shrink = old_len - new_aligned;
            if shrink > 0 {
                let tail_addr = old_addr + new_aligned;
                self.flush_shared_range(mem, tail_addr, shrink);
                let _ = mem.unmap_pages(tail_addr, shrink);
                self.clear_vma_range(tail_addr, shrink);
            }
            return old_addr as i64;
        }

        // Case 2: Grow in place if space immediately after `old_addr + old_len` is free.
        if (flags & MREMAP_FIXED) == 0 {
            let grow_start = old_addr.saturating_add(old_len);
            let grow_len = new_aligned - old_len;
            if grow_start.saturating_add(grow_len) <= self.mmap_top_limit
                && !self.overlaps_any(grow_start, grow_len)
                && mem.map_pages(grow_start, grow_len, orig.perms).is_ok()
                && mem.zero_bytes(grow_start, grow_len as usize).is_ok()
            {
                if let Some(v) = self.vmas.get_mut(&old_addr) {
                    v.len = new_aligned;
                }
                return old_addr as i64;
            }
        }

        // Case 3: Relocate (requires MREMAP_MAYMOVE).
        if (flags & MREMAP_MAYMOVE) == 0 {
            return errno::neg(ENOMEM);
        }
        let target = if (flags & MREMAP_FIXED) != 0 {
            if (new_addr_arg & 0xFFF) != 0 {
                return errno::neg(EINVAL);
            }
            // Reject overlapping source and destination.
            let old_end = old_addr.saturating_add(old_len);
            let new_end = new_addr_arg.saturating_add(new_aligned);
            if old_addr < new_end && new_addr_arg < old_end {
                return errno::neg(EINVAL);
            }
            self.flush_shared_range(mem, new_addr_arg, new_aligned);
            new_addr_arg
        } else {
            let Some(cand) = self.find_free_gap_top_down(new_aligned) else {
                return errno::neg(ENOMEM);
            };
            cand
        };

        let mut saved = vec![0u8; copy_bytes];
        if copy_bytes > 0 && mem.read_bytes(old_addr, &mut saved).is_err() {
            return errno::neg(EFAULT);
        }
        if mem.map_pages(target, new_aligned, orig.perms).is_err() {
            return errno::neg(ENOMEM);
        }
        if mem.zero_bytes(target, new_aligned as usize).is_err() {
            let _ = mem.unmap_pages(target, new_aligned);
            return errno::neg(ENOMEM);
        }
        if copy_bytes > 0 && mem.write_bytes(target, &saved).is_err() {
            let _ = mem.unmap_pages(target, new_aligned);
            return errno::neg(ENOMEM);
        }
        if (flags & MREMAP_DONTUNMAP) == 0 {
            let _ = mem.unmap_pages(old_addr, old_len);
            self.clear_vma_range(old_addr, old_len);
        }
        self.clear_vma_range(target, new_aligned);
        self.vmas.insert(
            target,
            VmaRegion {
                len: new_aligned,
                perms: orig.perms,
                label: orig.label,
                shared_backing: orig.shared_backing,
            },
        );
        target as i64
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

    fn overlaps_any_except(&self, start: u64, len: u64, skip_key: u64) -> bool {
        let end = start.saturating_add(len);
        for (&s, r) in &self.vmas {
            if s == skip_key {
                continue;
            }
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
                let prefix_len = start - s;
                let prefix_backing = r.shared_backing.as_ref().map(|sb| SharedFileBacking {
                    file: Arc::clone(&sb.file),
                    file_offset: sb.file_offset,
                    mapped_len: sb.mapped_len.min(prefix_len),
                });
                self.vmas.insert(
                    s,
                    VmaRegion {
                        len: prefix_len,
                        perms: r.perms,
                        label: r.label.clone(),
                        shared_backing: prefix_backing,
                    },
                );
            }
            if e > end {
                let delta = end - s;
                let suffix_backing = r.shared_backing.as_ref().and_then(|sb| {
                    if delta < sb.mapped_len {
                        Some(SharedFileBacking {
                            file: Arc::clone(&sb.file),
                            file_offset: sb.file_offset.saturating_add(delta),
                            mapped_len: sb.mapped_len - delta,
                        })
                    } else {
                        None
                    }
                });
                self.vmas.insert(
                    end,
                    VmaRegion {
                        len: e - end,
                        perms: r.perms,
                        label: r.label,
                        shared_backing: suffix_backing,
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
                let prefix_len = start - s;
                let prefix_backing = r.shared_backing.as_ref().map(|sb| SharedFileBacking {
                    file: Arc::clone(&sb.file),
                    file_offset: sb.file_offset,
                    mapped_len: sb.mapped_len.min(prefix_len),
                });
                self.vmas.insert(
                    s,
                    VmaRegion {
                        len: prefix_len,
                        perms: r.perms,
                        label: r.label.clone(),
                        shared_backing: prefix_backing,
                    },
                );
            }
            let mid_start = s.max(start);
            let mid_end = e.min(end);
            let mid_delta = mid_start - s;
            let mid_len = mid_end - mid_start;
            let mid_backing = r.shared_backing.as_ref().and_then(|sb| {
                if mid_delta < sb.mapped_len {
                    Some(SharedFileBacking {
                        file: Arc::clone(&sb.file),
                        file_offset: sb.file_offset.saturating_add(mid_delta),
                        mapped_len: (sb.mapped_len - mid_delta).min(mid_len),
                    })
                } else {
                    None
                }
            });
            self.vmas.insert(
                mid_start,
                VmaRegion {
                    len: mid_len,
                    perms,
                    label: r.label.clone(),
                    shared_backing: mid_backing,
                },
            );
            if e > end {
                let delta = end - s;
                let suffix_backing = r.shared_backing.as_ref().and_then(|sb| {
                    if delta < sb.mapped_len {
                        Some(SharedFileBacking {
                            file: Arc::clone(&sb.file),
                            file_offset: sb.file_offset.saturating_add(delta),
                            mapped_len: sb.mapped_len - delta,
                        })
                    } else {
                        None
                    }
                });
                self.vmas.insert(
                    end,
                    VmaRegion {
                        len: e - end,
                        perms: r.perms,
                        label: r.label,
                        shared_backing: suffix_backing,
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
                    shared_backing: None,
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

    #[allow(clippy::too_many_arguments)]
    pub fn mmap_with_backing<M: GuestMemory>(
        &self,
        mem: &mut M,
        addr_hint: u64,
        len: u64,
        prot: u32,
        flags: u32,
        initial_data: Option<&[u8]>,
        label: Option<&str>,
        shared_backing: Option<SharedFileBacking>,
    ) -> i64 {
        self.inner.lock().unwrap().mmap_with_backing(
            mem,
            addr_hint,
            len,
            prot,
            flags,
            initial_data,
            label,
            shared_backing,
        )
    }

    pub fn munmap<M: GuestMemory>(&self, mem: &mut M, addr: u64, len: u64) -> i64 {
        self.inner.lock().unwrap().munmap(mem, addr, len)
    }

    pub fn msync<M: GuestMemory>(&self, mem: &M, addr: u64, len: u64) -> i64 {
        self.inner.lock().unwrap().msync(mem, addr, len)
    }

    pub fn flush_all_shared<M: GuestMemory>(&self, mem: &M) {
        self.inner.lock().unwrap().flush_all_shared(mem);
    }

    pub fn mremap<M: GuestMemory>(
        &self,
        mem: &mut M,
        old_addr: u64,
        old_size: u64,
        new_size: u64,
        flags: u32,
        new_addr: u64,
    ) -> i64 {
        self.inner
            .lock()
            .unwrap()
            .mremap(mem, old_addr, old_size, new_size, flags, new_addr)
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
