//! Safe virtual memory manager (`brk`, `mmap`, `munmap`, `mprotect`) with W^X enforcement
//! and `/proc/self/maps` synthesis.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs::File;
use std::os::unix::fs::FileExt;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use hypercage_abi::errno::{self, EACCES, EBUSY, EEXIST, EFAULT, EINVAL, ENOENT, ENOMEM, EPERM};
use hypercage_abi::memory::{GuestMemory, PagePerms};
use hypercage_abi::syscall::{
    F_SEAL_FUTURE_WRITE, F_SEAL_WRITE, MADV_DONTNEED, MADV_GUARD_INSTALL, MADV_GUARD_REMOVE,
    MADV_KEEPONFORK, MADV_WIPEONFORK, MAP_FIXED, MAP_FIXED_NOREPLACE, MREMAP_DONTUNMAP,
    MREMAP_FIXED, MREMAP_MAYMOVE, PROT_EXEC, PROT_READ, PROT_WRITE, UFFDIO_CONTINUE_MODE_DONTWAKE,
    UFFDIO_CONTINUE_MODE_WP, UFFDIO_COPY_MODE_DONTWAKE, UFFDIO_COPY_MODE_WP,
    UFFDIO_MOVE_MODE_ALLOW_SRC_HOLES, UFFDIO_MOVE_MODE_DONTWAKE, UFFDIO_POISON_MODE_DONTWAKE,
    UFFDIO_REGISTER_MODE_MINOR, UFFDIO_REGISTER_MODE_MISSING, UFFDIO_REGISTER_MODE_WP,
    UFFDIO_WRITEPROTECT_MODE_DONTWAKE, UFFDIO_WRITEPROTECT_MODE_WP, UFFDIO_ZEROPAGE_MODE_DONTWAKE,
    UFFD_API_RANGE_IOCTLS, UFFD_PAGEFAULT_FLAG_MINOR, UFFD_PAGEFAULT_FLAG_WP,
    UFFD_PAGEFAULT_FLAG_WRITE,
};

use crate::loader::InitialMapping;
use crate::uffd::UserfaultFd;

const PAGE_SIZE: u64 = 4096;
const USER_MIN_ADDR: u64 = 0x0010_0000;
const STACK_GUARD_GAP: u64 = 64 * 1024;
const SPARSE_VA_MIN: u64 = 0x0000_0010_0000_0000;
const SPARSE_VA_TOP: u64 = 0x0000_7FFF_F000_0000;

fn page_up(v: u64) -> Option<u64> {
    hypercage_safety::GuestAddr::new(v, 0, u64::MAX)
        .ok()?
        .align_up(PAGE_SIZE, u64::MAX)
        .ok()
        .map(hypercage_safety::GuestAddr::raw)
}

fn flush_vma_region<M: GuestMemory>(
    mem: &M,
    vma_start: u64,
    r: &mut VmaRegion,
    ov_start: u64,
    ov_end: u64,
) {
    let Some(ref mut sb) = r.shared_backing else {
        return;
    };
    if sb.host_direct_mmap || !sb.writable || !r.perms.write || ov_end <= ov_start {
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
    if mem.read_bytes(ov_start, &mut buf).is_err() {
        return;
    }
    let total_len = sb.mapped_len as usize;
    if sb.last_synced.len() != total_len {
        sb.last_synced.resize(total_len, 0);
    }
    let rel = rel_start as usize;
    let mut i = 0usize;
    while i < max_bytes {
        if buf[i] != sb.last_synced[rel + i] {
            let run_start = i;
            while i < max_bytes && buf[i] != sb.last_synced[rel + i] {
                i += 1;
            }
            if sb
                .file
                .write_all_at(&buf[run_start..i], sb.file_offset + rel_start + run_start as u64)
                .is_ok()
            {
                sb.last_synced[rel + run_start..rel + i].copy_from_slice(&buf[run_start..i]);
            }
        } else {
            i += 1;
        }
    }
}

#[derive(Clone)]
pub struct SharedFileBacking {
    pub file: Arc<File>,
    pub host_path: PathBuf,
    pub file_offset: u64,
    pub mapped_len: u64,
    pub writable: bool,
    /// True when guest RAM pages are directly overlaid with host `MAP_SHARED | MAP_FIXED`
    /// so cross-VM reads/writes and atomics are hardware-coherent without software diff-sync.
    pub host_direct_mmap: bool,
    /// Optional live `memfd` seal bitmask so post-`mmap` `F_SEAL_WRITE` still blocks `mprotect(PROT_WRITE)`.
    pub memfd_seals: Option<Arc<Mutex<u32>>>,
    /// Optional SysV SHM `IPC_RMID` flag so `remap_file_pages(2)` returns `-EIDRM` once removed.
    pub shm_removed: Option<Arc<AtomicBool>>,
    /// Last bytes synced with the host file, allowing byte-exact diff-flush and
    /// diff-refresh on non-KVM backends where `host_direct_mmap` is false.
    pub last_synced: Vec<u8>,
}

impl SharedFileBacking {
    pub fn is_write_allowed(&self) -> bool {
        if !self.writable {
            return false;
        }
        if let Some(ref seals) = self.memfd_seals {
            if (*seals.lock().unwrap() & (F_SEAL_WRITE | F_SEAL_FUTURE_WRITE)) != 0 {
                return false;
            }
        }
        true
    }

    fn subslice(&self, delta: u64, max_len: u64) -> Option<Self> {
        if delta >= self.mapped_len {
            return None;
        }
        let new_len = (self.mapped_len - delta).min(max_len);
        let synced = if self.host_direct_mmap {
            Vec::new()
        } else {
            let d = delta as usize;
            let end = d.saturating_add(new_len as usize);
            if d < self.last_synced.len() {
                let mut v = self.last_synced[d..end.min(self.last_synced.len())].to_vec();
                v.resize(new_len as usize, 0);
                v
            } else {
                vec![0u8; new_len as usize]
            }
        };
        Some(Self {
            file: Arc::clone(&self.file),
            host_path: self.host_path.clone(),
            file_offset: self.file_offset.saturating_add(delta),
            mapped_len: new_len,
            writable: self.writable,
            host_direct_mmap: self.host_direct_mmap,
            memfd_seals: self.memfd_seals.as_ref().map(Arc::clone),
            shm_removed: self.shm_removed.as_ref().map(Arc::clone),
            last_synced: synced,
        })
    }
}

impl std::fmt::Debug for SharedFileBacking {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SharedFileBacking")
            .field("host_path", &self.host_path)
            .field("file_offset", &self.file_offset)
            .field("mapped_len", &self.mapped_len)
            .field("writable", &self.writable)
            .finish()
    }
}

#[derive(Debug, Clone)]
struct VmaRegion {
    len: u64,
    perms: PagePerms,
    label: String,
    shared_backing: Option<SharedFileBacking>,
    /// True for lazily reserved `PROT_NONE` pages that have not yet been zeroed/committed.
    needs_zero: bool,
    /// True for opt-in Hardware W^X Page-Flipping JIT VMAs (never mapped W+X simultaneously
    /// in hardware PTEs; flips lazily per 4 KiB page between `USER_RW` and `USER_RX` on `#PF`).
    wx_jit_dual: bool,
    /// Original Linux `PROT_*` bitmask when `wx_jit_dual` is true (used by `/proc/self/maps`).
    wx_jit_prot: u32,
    /// True when `MADV_WIPEONFORK` is set on this private VMA (zeroed in child on `fork()`).
    wipe_on_fork: bool,
    /// True when mapped with `MAP_GROWSDOWN` (auto-expands downward on page fault up to guard gap).
    growsdown: bool,
}

#[derive(Debug, Clone)]
struct UffdRegistration {
    start: u64,
    end: u64,
    mode: u64,
    uffd: Arc<UserfaultFd>,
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
    /// Pages inside `wx_jit_dual` VMAs that have already been zeroed/initialized on first touch.
    committed_wx_pages: BTreeSet<u64>,
    /// Page-aligned addresses locked via `mlock`/`mlockall`/`MAP_LOCKED` (for `msync(MS_INVALIDATE) -> EBUSY`).
    locked_pages: BTreeSet<u64>,
    /// Page-aligned addresses marked non-resident via `madvise(MADV_DONTNEED)` (for `mincore`).
    dontneed_pages: BTreeSet<u64>,
    /// Page-aligned addresses poisoned via `madvise(MADV_HWPOISON)` or `UFFDIO_POISON` (raises `SIGBUS`).
    poisoned_pages: BTreeSet<u64>,
    /// Active `userfaultfd` registrations `[start, end)` -> `(mode, uffd)`.
    uffd_regs: Vec<UffdRegistration>,
    /// Page-aligned addresses currently unmapped awaiting `UFFDIO_REGISTER_MODE_MISSING` resolution.
    uffd_missing_pages: BTreeSet<u64>,
    /// Page-aligned addresses currently unmapped awaiting `UFFDIO_REGISTER_MODE_MINOR` (`UFFDIO_CONTINUE`).
    uffd_minor_pages: BTreeSet<u64>,
    /// Page-aligned addresses currently write-protected via `UFFDIO_WRITEPROTECT` / `MODE_WP`.
    uffd_wp_pages: BTreeSet<u64>,
    /// Sealed virtual address ranges `[start, end)` created via `mseal(2)`.
    sealed_ranges: BTreeMap<u64, u64>,
    /// Virtual address ranges `[start, end)` excluded from core dumps (`MADV_DONTDUMP`).
    dontdump_ranges: BTreeMap<u64, u64>,
    /// True when `mlockall(MCL_FUTURE)` is active.
    mlockall_future: bool,
    /// Opt-in Hardware W^X Page-Flipping for JIT runtimes (default `false`: strict `-EACCES`).
    allow_jit_wx: bool,
    /// Soft `RLIMIT_AS` cap in bytes (`u64::MAX` = unlimited).
    rlimit_as: u64,
    /// Soft `RLIMIT_DATA` cap in bytes (`u64::MAX` = unlimited).
    rlimit_data: u64,
    /// Virtual `/proc/sys/vm/max_map_count` ceiling enforced on mmap/munmap/mprotect splits.
    max_map_count: Arc<AtomicU32>,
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
                        needs_zero: false,
                        wx_jit_dual: false,
                        wx_jit_prot: 0,
                        wipe_on_fork: false,
                        growsdown: false,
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
            committed_wx_pages: BTreeSet::new(),
            locked_pages: BTreeSet::new(),
            dontneed_pages: BTreeSet::new(),
            poisoned_pages: BTreeSet::new(),
            uffd_regs: Vec::new(),
            uffd_missing_pages: BTreeSet::new(),
            uffd_minor_pages: BTreeSet::new(),
            uffd_wp_pages: BTreeSet::new(),
            sealed_ranges: BTreeMap::new(),
            dontdump_ranges: BTreeMap::new(),
            mlockall_future: false,
            allow_jit_wx: false,
            rlimit_as: u64::MAX,
            rlimit_data: u64::MAX,
            max_map_count: Arc::new(AtomicU32::new(65530)),
        }
    }

    pub fn set_max_map_count_shared(&mut self, shared: Arc<AtomicU32>) {
        self.max_map_count = shared;
    }

    fn max_map_count_limit(&self) -> usize {
        let raw = self.max_map_count.load(Ordering::Acquire);
        if raw == 0 {
            65530
        } else {
            raw as usize
        }
    }

    /// Net change in VMA count if `[addr, addr + aligned_len)` is cleared/unmapped (O(log N)).
    fn munmap_vma_delta(&self, addr: u64, aligned_len: u64) -> isize {
        let end = addr.saturating_add(aligned_len);
        if addr >= end {
            return 0;
        }
        let mut delta: isize = 0;
        let check = |s: u64, r: &VmaRegion, delta: &mut isize| {
            let e = s.saturating_add(r.len);
            if e <= addr || s >= end {
                return;
            }
            if addr > s && end < e {
                *delta += 1;
            } else if addr <= s && end >= e {
                *delta -= 1;
            }
        };
        if let Some((&prev_s, prev_r)) = self.vmas.range(..addr).next_back() {
            check(prev_s, prev_r, &mut delta);
        }
        for (&s, r) in self.vmas.range(addr..end) {
            check(s, r, &mut delta);
        }
        delta
    }

    /// Extra VMAs created if `[addr, addr + aligned_len)` splits existing VMAs in `mprotect` (O(log N)).
    fn mprotect_extra_vmas(&self, addr: u64, aligned_len: u64) -> usize {
        let end = addr.saturating_add(aligned_len);
        if addr >= end {
            return 0;
        }
        let mut extra: usize = 0;
        let check = |s: u64, r: &VmaRegion, extra: &mut usize| {
            let e = s.saturating_add(r.len);
            if e <= addr || s >= end {
                return;
            }
            if addr > s && end < e {
                *extra += 2;
            } else if addr > s || end < e {
                *extra += 1;
            }
        };
        if let Some((&prev_s, prev_r)) = self.vmas.range(..addr).next_back() {
            check(prev_s, prev_r, &mut extra);
        }
        for (&s, r) in self.vmas.range(addr..end) {
            check(s, r, &mut extra);
        }
        extra
    }

    pub fn set_allow_jit_wx(&mut self, allow: bool) {
        self.allow_jit_wx = allow;
    }

    pub fn set_rlimit_as(&mut self, limit: u64) {
        self.rlimit_as = limit;
    }

    pub fn set_rlimit_data(&mut self, limit: u64) {
        self.rlimit_data = limit;
    }

    fn total_mapped_bytes(&self) -> u64 {
        self.vmas.values().fold(0u64, |acc, r| acc.saturating_add(r.len))
    }

    fn overlap_bytes(&self, start: u64, len: u64) -> u64 {
        let end = start.saturating_add(len);
        if start >= end {
            return 0;
        }
        let mut ov = 0u64;
        if let Some((&prev_s, prev_r)) = self.vmas.range(..start).next_back() {
            let e = prev_s.saturating_add(prev_r.len);
            if e > start {
                ov = ov.saturating_add(end.min(e) - start.max(prev_s));
            }
        }
        for (&s, r) in self.vmas.range(start..end) {
            let e = s.saturating_add(r.len);
            if e > start && s < end {
                ov = ov.saturating_add(end.min(e) - start.max(s));
            }
        }
        ov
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
            if new_mapped_end.saturating_sub(self.brk_start) > self.rlimit_data {
                return self.brk_current;
            }
            let delta = new_mapped_end - self.brk_mapped_end;
            if self.total_mapped_bytes().saturating_add(delta) > self.rlimit_as {
                return self.brk_current;
            }
            if self.overlaps_any_except(self.brk_mapped_end, delta, self.brk_start) {
                return self.brk_current;
            }
            if mem
                .map_pages(self.brk_mapped_end, delta, PagePerms::USER_RW)
                .is_err()
            {
                return self.brk_current;
            }
            if mem.reclaim_anon_pages(self.brk_mapped_end, delta).is_err() {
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
                    needs_zero: false,
                    wx_jit_dual: false,
                    wx_jit_prot: 0,
                    wipe_on_fork: false,
                    growsdown: false,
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
                        needs_zero: false,
                        wx_jit_dual: false,
                        wx_jit_prot: 0,
                        wipe_on_fork: false,
                        growsdown: false,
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

    fn find_sparse_gap_top_down(&self, aligned_len: u64) -> Option<u64> {
        self.find_gap_in_range(SPARSE_VA_MIN, SPARSE_VA_TOP, aligned_len)
    }

    fn find_gap_in_range(&self, low: u64, high: u64, aligned_len: u64) -> Option<u64> {
        let mut ceiling = high;
        for (&start, r) in self.vmas.range(low..high).rev() {
            let end = start.saturating_add(r.len);
            if end <= ceiling && ceiling.saturating_sub(end) >= aligned_len {
                let cand = ceiling - aligned_len;
                if cand >= low {
                    return Some(cand);
                }
            }
            if start < ceiling {
                ceiling = start;
            }
            if ceiling < low.saturating_add(aligned_len) {
                return None;
            }
        }
        if ceiling >= low.saturating_add(aligned_len) {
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

    /// Zero-copy `MAP_PRIVATE` file overlay for immutable read-only-mounted files (e.g.
    /// `/nix/store/*` shared libraries): directly overlays whole file pages via
    /// `mem.map_private_file` without reading them into a temporary heap buffer, and copies
    /// only the <= 4 KiB partial trailing page + zero BSS tail.
    #[allow(clippy::too_many_arguments)]
    pub fn mmap_private_readonly_file<M: GuestMemory>(
        &mut self,
        mem: &mut M,
        addr_hint: u64,
        len: u64,
        prot: u32,
        flags: u32,
        raw_fd: i32,
        file_offset: u64,
        file_len: u64,
        tail_bytes: &[u8],
        label: Option<&str>,
    ) -> Option<i64> {
        if len == 0 || (file_offset & 0xFFF) != 0 {
            return None;
        }
        let aligned_len = page_up(len)?;
        let avail = file_len.saturating_sub(file_offset);
        let direct_pages = (avail & !0xFFF).min(aligned_len);
        if direct_pages == 0 {
            return None;
        }
        let wants_rwx = (prot & PROT_WRITE) != 0 && (prot & PROT_EXEC) != 0;
        let (perms, wx_jit_dual) = if wants_rwx && self.allow_jit_wx {
            (PagePerms::USER_RW, true)
        } else {
            match PagePerms::from_linux_prot(prot) {
                Ok(p) => (p, false),
                Err(_) => return Some(errno::neg(EACCES)),
            }
        };
        if !perms.read && !perms.write && !perms.exec {
            return None;
        }

        let is_fixed = (flags & MAP_FIXED) != 0;
        let is_fixed_noreplace = (flags & MAP_FIXED_NOREPLACE) != 0;
        const MAP_32BIT: u32 = 0x0040;
        let is_32bit = (flags & MAP_32BIT) != 0 && !is_fixed && !is_fixed_noreplace;
        let sparse_ok = mem.supports_sparse_va();
        if sparse_ok
            && !is_fixed
            && !is_fixed_noreplace
            && !is_32bit
            && addr_hint >= SPARSE_VA_MIN
            && (addr_hint & 0xFFF) == 0
            && addr_hint
                .checked_add(aligned_len)
                .is_some_and(|e| e <= SPARSE_VA_TOP)
            && !self.overlaps_any(addr_hint, aligned_len)
        {
            // Let `mmap_with_backing` honour the sparse 48-bit hint directly
            // (e.g. Bun `.bun_aot` random-address executable mappings).
            return None;
        }
        let target = if is_fixed || is_fixed_noreplace {
            if (addr_hint & 0xFFF) != 0 {
                return Some(errno::neg(EINVAL));
            }
            if is_fixed_noreplace && self.overlaps_any(addr_hint, aligned_len) {
                return Some(errno::neg(EEXIST));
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
            match self.find_free_gap_top_down(aligned_len) {
                Some(c) => c,
                // Fall back to `mmap_with_backing` (sparse 48-bit VA) when low RAM
                // has no contiguous gap instead of failing early with `ENOMEM`.
                None if sparse_ok && !is_32bit => return None,
                None => return Some(errno::neg(ENOMEM)),
            }
        };
        if is_32bit && target.saturating_add(aligned_len) > 0x8000_0000 {
            return Some(errno::neg(ENOMEM));
        }

        if is_fixed {
            if self.has_sealed_in_range(target, target.saturating_add(aligned_len)) {
                return Some(errno::neg(EPERM));
            }
            let replaced = self.overlap_bytes(target, aligned_len);
            let net_add = aligned_len.saturating_sub(replaced);
            if self.total_mapped_bytes().saturating_add(net_add) > self.rlimit_as {
                return Some(errno::neg(ENOMEM));
            }
            self.flush_shared_range(mem, target, aligned_len);
        } else if self.total_mapped_bytes().saturating_add(aligned_len) > self.rlimit_as {
            return Some(errno::neg(ENOMEM));
        }

        match mem.map_private_file(target, direct_pages, raw_fd, file_offset) {
            Ok(true) => {}
            _ => return None,
        }
        if direct_pages < aligned_len {
            let tail_start = target.saturating_add(direct_pages);
            let tail_len = aligned_len - direct_pages;
            let _ = mem.unmap_shared_file(tail_start, tail_len);
            if mem.map_pages(tail_start, tail_len, PagePerms::USER_RW).is_err() {
                return Some(errno::neg(ENOMEM));
            }
            let copy_n = tail_bytes.len().min(tail_len as usize);
            if copy_n > 0 && mem.write_bytes(tail_start, &tail_bytes[..copy_n]).is_err() {
                return Some(errno::neg(ENOMEM));
            }
            let zero_rem = (tail_len as usize).saturating_sub(copy_n);
            if zero_rem > 0
                && mem
                    .zero_bytes(tail_start.saturating_add(copy_n as u64), zero_rem)
                    .is_err()
            {
                return Some(errno::neg(ENOMEM));
            }
        }
        if mem.map_pages(target, aligned_len, perms).is_err() {
            return Some(errno::neg(ENOMEM));
        }

        self.clear_vma_range(target, aligned_len);
        {
            let end = target.saturating_add(aligned_len);
            self.dontneed_pages.retain(|&p| p < target || p >= end);
            const MAP_LOCKED: u32 = 0x2000;
            if (flags & MAP_LOCKED) != 0 || self.mlockall_future {
                let mut p = target;
                while p < end {
                    self.locked_pages.insert(p);
                    p = p.saturating_add(PAGE_SIZE);
                }
            }
        }
        if wx_jit_dual {
            let mut cur = target;
            let end = target.saturating_add(aligned_len);
            while cur < end {
                self.committed_wx_pages.insert(cur);
                cur += PAGE_SIZE;
            }
        }
        self.vmas.insert(
            target,
            VmaRegion {
                len: aligned_len,
                perms,
                label: label.unwrap_or("").to_string(),
                shared_backing: None,
                needs_zero: false,
                wx_jit_dual,
                wx_jit_prot: if wx_jit_dual { prot & (PROT_READ | PROT_WRITE | PROT_EXEC) } else { 0 },
                wipe_on_fork: false,
                growsdown: (flags & 0x0100) != 0,
            },
        );
        Some(target as i64)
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
        mut shared_backing: Option<SharedFileBacking>,
    ) -> i64 {
        if len == 0 {
            return errno::neg(EINVAL);
        }
        let Some(aligned_len) = page_up(len) else {
            return errno::neg(ENOMEM);
        };
        let wants_rwx = (prot & PROT_WRITE) != 0 && (prot & PROT_EXEC) != 0;
        let (perms, wx_jit_dual) = if wants_rwx && self.allow_jit_wx {
            (PagePerms::USER_RW, true)
        } else {
            match PagePerms::from_linux_prot(prot) {
                Ok(p) => (p, false),
                Err(_) => return errno::neg(EACCES),
            }
        };

        let is_fixed = (flags & MAP_FIXED) != 0;
        let is_fixed_noreplace = (flags & MAP_FIXED_NOREPLACE) != 0;
        const MAP_32BIT: u32 = 0x0040;
        let is_32bit = (flags & MAP_32BIT) != 0 && !is_fixed && !is_fixed_noreplace;
        let is_lazy_prot_none = !perms.read
            && !perms.write
            && !perms.exec
            && initial_data.is_none()
            && shared_backing.is_none();
        let sparse_ok = mem.supports_sparse_va();

        let target = if is_fixed || is_fixed_noreplace {
            if (addr_hint & 0xFFF) != 0 {
                return errno::neg(EINVAL);
            }
            if is_fixed_noreplace && self.overlaps_any(addr_hint, aligned_len) {
                return errno::neg(EEXIST);
            }
            addr_hint
        } else if is_32bit && is_lazy_prot_none {
            match self.find_gap_in_range(0x1000_0000, 0x8000_0000, aligned_len) {
                Some(c) => c,
                None => return errno::neg(ENOMEM),
            }
        } else if sparse_ok
            && addr_hint >= SPARSE_VA_MIN
            && (addr_hint & 0xFFF) == 0
            && addr_hint
                .checked_add(aligned_len)
                .is_some_and(|e| e <= SPARSE_VA_TOP)
            && !self.overlaps_any(addr_hint, aligned_len)
        {
            addr_hint
        } else if sparse_ok && is_lazy_prot_none && aligned_len >= 4 * 1024 * 1024 {
            match self.find_sparse_gap_top_down(aligned_len) {
                Some(c) => c,
                None => return errno::neg(ENOMEM),
            }
        } else if addr_hint != 0
            && (addr_hint & 0xFFF) == 0
            && addr_hint >= self.brk_mapped_end.saturating_add(PAGE_SIZE)
            && addr_hint.saturating_add(aligned_len) <= self.mmap_top_limit
            && !self.overlaps_any(addr_hint, aligned_len)
        {
            addr_hint
        } else if let Some(candidate) = self.find_free_gap_top_down(aligned_len) {
            candidate
        } else if sparse_ok {
            match self.find_sparse_gap_top_down(aligned_len) {
                Some(c) => c,
                None => return errno::neg(ENOMEM),
            }
        } else {
            return errno::neg(ENOMEM);
        };
        if is_32bit && target.saturating_add(aligned_len) > 0x8000_0000 {
            return errno::neg(ENOMEM);
        }

        if is_fixed {
            if self.has_sealed_in_range(target, target.saturating_add(aligned_len)) {
                return errno::neg(EPERM);
            }
            let delta = self.munmap_vma_delta(target, aligned_len) + 1;
            if delta > 0
                && self.vmas.len().saturating_add(delta as usize) > self.max_map_count_limit()
            {
                return errno::neg(ENOMEM);
            }
            if self.rlimit_as != u64::MAX {
                let replaced = self.overlap_bytes(target, aligned_len);
                let net_add = aligned_len.saturating_sub(replaced);
                if self.total_mapped_bytes().saturating_add(net_add) > self.rlimit_as {
                    return errno::neg(ENOMEM);
                }
            }
            self.flush_shared_range(mem, target, aligned_len);
        } else {
            if self.vmas.len().saturating_add(1) > self.max_map_count_limit() {
                return errno::neg(ENOMEM);
            }
            if self.rlimit_as != u64::MAX
                && self.total_mapped_bytes().saturating_add(aligned_len) > self.rlimit_as
            {
                return errno::neg(ENOMEM);
            }
        }

        if is_lazy_prot_none || (wx_jit_dual && initial_data.is_none() && shared_backing.is_none()) {
            // Reserve virtual address space lazily without faulting physical RAM or
            // allocating page tables until pages are committed via `mprotect` or `#PF`.
            if is_lazy_prot_none && (is_32bit || sparse_ok) {
                let _ = mem.unmap_pages(target, aligned_len);
            } else if mem.unmap_pages(target, aligned_len).is_err() {
                return errno::neg(ENOMEM);
            }
        } else {
            let mut direct_len = 0u64;
            let mut direct_backed_len = aligned_len;
            let mut requires_direct_mmap = false;
            if let Some(ref mut sb) = shared_backing {
                let is_zero_backed = sb.host_path == Path::new("/dev/zero") || sb.shm_removed.is_some();
                requires_direct_mmap = initial_data.is_none() && !is_zero_backed;
                if (sb.file_offset & 0xFFF) == 0 {
                    if let Ok(true) = mem.map_shared_file(
                        target,
                        aligned_len,
                        sb.file.as_raw_fd(),
                        sb.file_offset,
                        sb.writable,
                    ) {
                        sb.host_direct_mmap = true;
                        sb.last_synced.clear();
                        sb.last_synced.shrink_to_fit();
                        direct_len = aligned_len;
                        if sb.host_path != Path::new("/dev/zero") {
                            let file_len = sb.file.metadata().map(|m| m.len()).unwrap_or(0);
                            let avail = file_len.saturating_sub(sb.file_offset);
                            direct_backed_len = page_up(avail).unwrap_or(0).min(aligned_len);
                        }
                    }
                }
                if direct_len == 0 && !requires_direct_mmap && sb.last_synced.is_empty() {
                    let sync_len = if sb.mapped_len > 0 {
                        sb.mapped_len as usize
                    } else {
                        aligned_len as usize
                    };
                    let mut ls = vec![0u8; sync_len];
                    if let Some(bytes) = initial_data {
                        let copy_n = bytes.len().min(sync_len);
                        ls[..copy_n].copy_from_slice(&bytes[..copy_n]);
                    }
                    sb.last_synced = ls;
                }
            }
            if direct_len == 0 {
                if requires_direct_mmap {
                    return errno::neg(hypercage_abi::errno::ENODEV);
                }
                // Always detach any prior `MAP_SHARED`/`MAP_PRIVATE` file overlay on this VA range
                // before writing or zeroing anonymous memory so a truncated prior file can never
                // cause SIGBUS or cross-file corruption when a freed VA is reused.
                let _ = mem.unmap_shared_file(target, aligned_len);
                if mem.map_pages(target, aligned_len, PagePerms::USER_RW).is_err() {
                    return errno::neg(ENOMEM);
                }
                if let Some(bytes) = initial_data {
                    let copy_len = bytes.len().min(aligned_len as usize);
                    if copy_len > 0 && mem.write_bytes(target, &bytes[..copy_len]).is_err() {
                        return errno::neg(ENOMEM);
                    }
                    let tail_len = aligned_len.saturating_sub(copy_len as u64);
                    if tail_len > 0
                        && mem
                            .reclaim_anon_pages(target.saturating_add(copy_len as u64), tail_len)
                            .is_err()
                    {
                        return errno::neg(ENOMEM);
                    }
                } else if mem.reclaim_anon_pages(target, aligned_len).is_err() {
                    return errno::neg(ENOMEM);
                }
                if perms != PagePerms::USER_RW && mem.map_pages(target, aligned_len, perms).is_err()
                {
                    return errno::neg(ENOMEM);
                }
            } else {
                if direct_len < aligned_len {
                    let tail_start = target.saturating_add(direct_len);
                    let tail_len = aligned_len - direct_len;
                    let _ = mem.unmap_shared_file(tail_start, tail_len);
                    if mem.map_pages(tail_start, tail_len, PagePerms::USER_RW).is_err() {
                        return errno::neg(ENOMEM);
                    }
                    if mem.reclaim_anon_pages(tail_start, tail_len).is_err() {
                        return errno::neg(ENOMEM);
                    }
                }
                if !perms.read && !perms.write && !perms.exec {
                    if mem.unmap_pages(target, aligned_len).is_err() {
                        return errno::neg(ENOMEM);
                    }
                } else {
                    if direct_backed_len > 0
                        && mem.map_pages(target, direct_backed_len, perms).is_err()
                    {
                        return errno::neg(ENOMEM);
                    }
                    if direct_backed_len < aligned_len
                        && mem
                            .unmap_pages(
                                target.saturating_add(direct_backed_len),
                                aligned_len - direct_backed_len,
                            )
                            .is_err()
                    {
                        return errno::neg(ENOMEM);
                    }
                }
            }
        }
        self.clear_vma_range(target, aligned_len);
        {
            let end = target.saturating_add(aligned_len);
            self.dontneed_pages.retain(|&p| p < target || p >= end);
            const MAP_LOCKED: u32 = 0x2000;
            if (flags & MAP_LOCKED) != 0 || self.mlockall_future {
                let mut p = target;
                while p < end {
                    self.locked_pages.insert(p);
                    p = p.saturating_add(PAGE_SIZE);
                }
            }
        }
        if wx_jit_dual && (initial_data.is_some() || shared_backing.is_some()) {
            let mut cur = target;
            let end = target.saturating_add(aligned_len);
            while cur < end {
                self.committed_wx_pages.insert(cur);
                cur += PAGE_SIZE;
            }
        }
        self.vmas.insert(
            target,
            VmaRegion {
                len: aligned_len,
                perms,
                label: label.unwrap_or("").to_string(),
                shared_backing,
                needs_zero: is_lazy_prot_none,
                wx_jit_dual,
                wx_jit_prot: if wx_jit_dual {
                    prot & (PROT_READ | PROT_WRITE | PROT_EXEC)
                } else {
                    0
                },
                wipe_on_fork: false,
                growsdown: (flags & 0x0100) != 0,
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
        if self.has_sealed_in_range(addr, addr.saturating_add(aligned_len)) {
            return errno::neg(EPERM);
        }
        let vma_delta = self.munmap_vma_delta(addr, aligned_len);
        if vma_delta > 0
            && self.vmas.len().saturating_add(vma_delta as usize) > self.max_map_count_limit()
        {
            return errno::neg(ENOMEM);
        }
        self.flush_shared_range(mem, addr, aligned_len);
        let _ = mem.unmap_shared_file(addr, aligned_len);
        let is_lazy_only = self.vmas.get(&addr).is_some_and(|r| {
            r.needs_zero && !r.perms.read && !r.perms.write && !r.perms.exec
        });
        if is_lazy_only {
            let _ = mem.unmap_pages(addr, aligned_len);
        } else if mem.unmap_pages(addr, aligned_len).is_err() {
            return errno::neg(EINVAL);
        }
        self.clear_vma_range(addr, aligned_len);
        let end = addr.saturating_add(aligned_len);
        self.locked_pages.retain(|&p| p < addr || p >= end);
        self.dontneed_pages.retain(|&p| p < addr || p >= end);
        0
    }

    fn has_sealed_in_range(&self, addr: u64, end: u64) -> bool {
        if end <= addr || self.sealed_ranges.is_empty() {
            return false;
        }
        for (&s, &e) in self.sealed_ranges.range(..end) {
            if e > addr && s < end {
                return true;
            }
        }
        false
    }

    pub fn mseal(&mut self, addr: u64, len: u64, flags: u64) -> i64 {
        if flags != 0 || (addr & 0xFFF) != 0 {
            return errno::neg(EINVAL);
        }
        if len == 0 {
            return 0;
        }
        let Some(aligned_len) = page_up(len) else {
            return errno::neg(EINVAL);
        };
        let Some(end) = addr.checked_add(aligned_len) else {
            return errno::neg(EINVAL);
        };
        if !self.is_range_fully_mapped(addr, end) {
            return errno::neg(ENOMEM);
        }
        let mut new_start = addr;
        let mut new_end = end;
        let to_remove: Vec<u64> = self
            .sealed_ranges
            .range(..=end)
            .filter_map(|(&s, &e)| {
                if e >= addr {
                    new_start = new_start.min(s);
                    new_end = new_end.max(e);
                    Some(s)
                } else {
                    None
                }
            })
            .collect();
        for k in to_remove {
            self.sealed_ranges.remove(&k);
        }
        self.sealed_ranges.insert(new_start, new_end);
        0
    }

    fn is_range_fully_mapped(&self, addr: u64, end: u64) -> bool {
        let mut cursor = addr;
        for (&vstart, vma) in &self.vmas {
            let vend = vstart.saturating_add(vma.len);
            if vend <= cursor {
                continue;
            }
            if vstart > cursor {
                return false;
            }
            cursor = vend.min(end);
            if cursor >= end {
                return true;
            }
        }
        cursor >= end
    }

    pub fn mincore<M: GuestMemory>(
        &self,
        mem: &mut M,
        addr: u64,
        len: u64,
        vec_addr: u64,
    ) -> i64 {
        if (addr & 0xFFF) != 0 {
            return errno::neg(EINVAL);
        }
        if len == 0 {
            return 0;
        }
        let Some(aligned_len) = page_up(len) else {
            return errno::neg(ENOMEM);
        };
        let Some(end) = addr.checked_add(aligned_len) else {
            return errno::neg(ENOMEM);
        };
        if !self.is_range_fully_mapped(addr, end) {
            return errno::neg(ENOMEM);
        }
        let pages = (aligned_len / PAGE_SIZE) as usize;
        if vec_addr == 0 || !self.is_range_writable(vec_addr, pages as u64) {
            return errno::neg(EFAULT);
        }
        let mut resident = vec![1u8; pages];
        let mut page_buf = [0u8; PAGE_SIZE as usize];
        for (i, slot) in resident.iter_mut().enumerate() {
            let page_va = addr.saturating_add((i as u64) * PAGE_SIZE);
            if self.locked_pages.contains(&page_va) {
                *slot = 1;
                continue;
            }
            if self.dontneed_pages.contains(&page_va) {
                *slot = 0;
                continue;
            }
            // Untouched anonymous private pages (all zeros and not mlocked) are not
            // yet faulted into resident RAM on Linux (`mincore03`).
            let is_anon_private = self
                .vmas
                .range(..=page_va)
                .next_back()
                .filter(|(&s, v)| page_va < s.saturating_add(v.len))
                .is_some_and(|(_, v)| v.shared_backing.is_none() && v.label.is_empty());
            if is_anon_private
                && mem.read_bytes(page_va, &mut page_buf).is_ok()
                && page_buf.iter().all(|&b| b == 0)
            {
                *slot = 0;
            }
        }
        if mem.write_bytes(vec_addr, &resident).is_err() {
            return errno::neg(EFAULT);
        }
        0
    }

    pub fn mlock_with_limit(
        &mut self,
        addr: u64,
        len: u64,
        lock: bool,
        rlim_memlock: u64,
        has_cap_ipc_lock: bool,
    ) -> i64 {
        if len == 0 {
            return 0;
        }
        let start = addr & !(PAGE_SIZE - 1);
        let Some(raw_end) = addr.checked_add(len) else {
            return errno::neg(ENOMEM);
        };
        let Some(end) = page_up(raw_end) else {
            return errno::neg(ENOMEM);
        };
        if !self.is_range_fully_mapped(start, end) {
            return errno::neg(ENOMEM);
        }
        if lock && !has_cap_ipc_lock {
            let mut add_pages = 0u64;
            let mut p = start;
            while p < end {
                if !self.locked_pages.contains(&p) {
                    add_pages += 1;
                }
                p = p.saturating_add(PAGE_SIZE);
            }
            let total_bytes = (self.locked_pages.len() as u64 + add_pages)
                .saturating_mul(PAGE_SIZE);
            if total_bytes > rlim_memlock {
                return errno::neg(if rlim_memlock == 0 { EPERM } else { ENOMEM });
            }
        }
        let mut p = start;
        while p < end {
            if lock {
                self.locked_pages.insert(p);
                self.dontneed_pages.remove(&p);
            } else {
                self.locked_pages.remove(&p);
            }
            p = p.saturating_add(PAGE_SIZE);
        }
        0
    }

    pub fn mlock(&mut self, addr: u64, len: u64, lock: bool) -> i64 {
        self.mlock_with_limit(addr, len, lock, u64::MAX, true)
    }

    pub fn mlockall_with_limit(
        &mut self,
        flags: i32,
        rlim_memlock: u64,
        has_cap_ipc_lock: bool,
    ) -> i64 {
        const MCL_CURRENT: i32 = 1;
        const MCL_FUTURE: i32 = 2;
        const MCL_ONFAULT: i32 = 4;
        if flags == 0 || (flags & !(MCL_CURRENT | MCL_FUTURE | MCL_ONFAULT)) != 0 {
            return errno::neg(EINVAL);
        }
        if !has_cap_ipc_lock {
            if rlim_memlock == 0 {
                return errno::neg(EPERM);
            }
            if (flags & MCL_CURRENT) != 0 {
                let total_bytes = self.total_mapped_bytes();
                if total_bytes > rlim_memlock {
                    return errno::neg(ENOMEM);
                }
            }
        }
        if (flags & MCL_CURRENT) != 0 {
            let ranges: Vec<(u64, u64)> = self
                .vmas
                .iter()
                .map(|(&s, r)| (s, s.saturating_add(r.len)))
                .collect();
            for (s, e) in ranges {
                let mut p = s;
                while p < e {
                    self.locked_pages.insert(p);
                    p = p.saturating_add(PAGE_SIZE);
                }
            }
        }
        if (flags & MCL_FUTURE) != 0 {
            self.mlockall_future = true;
        }
        0
    }

    pub fn mlockall(&mut self, flags: i32) -> i64 {
        self.mlockall_with_limit(flags, u64::MAX, true)
    }

    pub fn munlockall(&mut self) -> i64 {
        self.locked_pages.clear();
        self.mlockall_future = false;
        0
    }

    pub fn msync<M: GuestMemory>(&mut self, mem: &M, addr: u64, len: u64, flags: u32) -> i64 {
        const MS_ASYNC: u32 = 1;
        const MS_INVALIDATE: u32 = 2;
        const MS_SYNC: u32 = 4;
        if (addr & 0xFFF) != 0 {
            return errno::neg(EINVAL);
        }
        if (flags & !(MS_ASYNC | MS_INVALIDATE | MS_SYNC)) != 0 {
            return errno::neg(EINVAL);
        }
        if (flags & MS_ASYNC) != 0 && (flags & MS_SYNC) != 0 {
            return errno::neg(EINVAL);
        }
        if len == 0 {
            return 0;
        }
        let Some(aligned_len) = page_up(len) else {
            return errno::neg(ENOMEM);
        };
        let Some(end) = addr.checked_add(aligned_len) else {
            return errno::neg(ENOMEM);
        };
        if !self.is_range_fully_mapped(addr, end) {
            return errno::neg(ENOMEM);
        }
        if (flags & MS_INVALIDATE) != 0 {
            if self.mlockall_future
                || self.locked_pages.range(addr..end).next().is_some()
            {
                return errno::neg(EBUSY);
            }
        }
        self.flush_shared_range(mem, addr, aligned_len);
        0
    }

    /// Returns `true` if every byte in `[addr, addr + len)` lies inside mapped readable VMAs
    /// (or if `len == 0`).
    pub fn is_range_readable(&self, addr: u64, len: u64) -> bool {
        if len == 0 {
            return true;
        }
        let Some(end) = addr.checked_add(len) else {
            return false;
        };
        let mut cursor = addr;
        for (&vstart, vma) in &self.vmas {
            let vend = vstart.saturating_add(vma.len);
            if vend <= cursor {
                continue;
            }
            if vstart > cursor {
                return false;
            }
            if !vma.perms.read {
                return false;
            }
            cursor = vend.min(end);
            if cursor >= end {
                return true;
            }
        }
        false
    }

    /// Returns `true` if every byte in `[addr, addr + len)` lies inside mapped writable VMAs
    /// (or if `len == 0`). Used to reject kernel write-back into `PROT_READ`/`PROT_NONE` pages.
    pub fn is_range_writable(&self, addr: u64, len: u64) -> bool {
        if len == 0 {
            return true;
        }
        let Some(end) = addr.checked_add(len) else {
            return false;
        };
        let mut cursor = addr;
        for (&vstart, vma) in &self.vmas {
            let vend = vstart.saturating_add(vma.len);
            if vend <= cursor {
                continue;
            }
            if vstart > cursor {
                return false;
            }
            if !vma.perms.write {
                return false;
            }
            cursor = vend.min(end);
            if cursor >= end {
                return true;
            }
        }
        false
    }

    pub fn has_shared_mappings(&self) -> bool {
        self.vmas.values().any(|r| r.shared_backing.is_some())
    }

    pub fn has_buffered_shared_mappings(&self) -> bool {
        self.vmas
            .values()
            .any(|r| r.shared_backing.as_ref().is_some_and(|sb| !sb.host_direct_mmap))
    }

    /// Returns `true` if `[addr, addr + len)` falls inside a host-direct `MAP_SHARED` file
    /// mapping beyond the backing file's current page-aligned EOF (where a raw host read
    /// would raise `SIGBUS` instead of returning `-EFAULT`).
    pub fn is_shared_file_past_eof(&self, addr: u64, len: u64) -> bool {
        let Some((&start, region)) = self.vmas.range(..=addr).next_back() else {
            return false;
        };
        let vma_end = start.saturating_add(region.len);
        if addr >= vma_end {
            return false;
        }
        let Some(ref sb) = region.shared_backing else {
            return false;
        };
        if !sb.host_direct_mmap {
            return false;
        }
        let file_size = sb.file.metadata().map(|m| m.len()).unwrap_or(0);
        let page_aligned_eof = (file_size.saturating_add(4095)) & !4095;
        let rel_end = addr.saturating_add(len).saturating_sub(start);
        sb.file_offset.saturating_add(rel_end) > page_aligned_eof
    }

    pub fn flush_all_shared<M: GuestMemory>(&mut self, mem: &M) {
        for (&start, r) in &mut self.vmas {
            if r.shared_backing.is_some() {
                let end = start.saturating_add(r.len);
                flush_vma_region(mem, start, r, start, end);
            }
        }
    }

    pub fn flush_shared_for_path<M: GuestMemory>(&mut self, mem: &M, host_path: &Path) {
        for (&start, r) in &mut self.vmas {
            if r.shared_backing
                .as_ref()
                .is_some_and(|sb| sb.writable && sb.host_path == host_path)
            {
                let end = start.saturating_add(r.len);
                flush_vma_region(mem, start, r, start, end);
            }
        }
    }

    pub fn refresh_shared_for_path<M: GuestMemory>(&mut self, mem: &mut M, host_path: &Path) {
        for (&start, r) in &mut self.vmas {
            let Some(ref mut sb) = r.shared_backing else {
                continue;
            };
            if sb.host_direct_mmap || sb.host_path != host_path || sb.mapped_len == 0 {
                continue;
            }
            let len = sb.mapped_len as usize;
            let mut disk_buf = vec![0u8; len];
            let mut read_total = 0usize;
            while read_total < len {
                match sb
                    .file
                    .read_at(&mut disk_buf[read_total..], sb.file_offset + read_total as u64)
                {
                    Ok(0) | Err(_) => break,
                    Ok(n) => read_total += n,
                }
            }
            let mut guest_buf = vec![0u8; len];
            if mem.read_bytes(start, &mut guest_buf).is_err() {
                continue;
            }
            if sb.last_synced.len() != len {
                sb.last_synced.resize(len, 0);
            }
            let mut i = 0usize;
            while i < len {
                if disk_buf[i] != sb.last_synced[i]
                    && (!sb.writable || guest_buf[i] == sb.last_synced[i])
                {
                    let run_start = i;
                    while i < len
                        && disk_buf[i] != sb.last_synced[i]
                        && (!sb.writable || guest_buf[i] == sb.last_synced[i])
                    {
                        guest_buf[i] = disk_buf[i];
                        sb.last_synced[i] = disk_buf[i];
                        i += 1;
                    }
                    let _ = mem.write_bytes(
                        start + run_start as u64,
                        &guest_buf[run_start..i],
                    );
                } else {
                    i += 1;
                }
            }
        }
    }

    fn flush_shared_range<M: GuestMemory>(&mut self, mem: &M, start: u64, len: u64) {
        let end = start.saturating_add(len);
        if start >= end {
            return;
        }
        let keys = self.overlapping_keys(start, end);
        for s in keys {
            if let Some(r) = self.vmas.get_mut(&s) {
                if r.shared_backing.is_none() {
                    continue;
                }
                let e = s.saturating_add(r.len);
                flush_vma_region(mem, s, r, start.max(s), end.min(e));
            }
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
        if (flags & (MREMAP_FIXED | MREMAP_DONTUNMAP)) != 0 && (flags & MREMAP_MAYMOVE) == 0 {
            return errno::neg(EINVAL);
        }
        let Some(old_aligned) = page_up(old_size) else {
            return errno::neg(EINVAL);
        };
        let Some(new_aligned) = page_up(new_size) else {
            return errno::neg(ENOMEM);
        };
        let Some((&vma_start, containing)) = self.vmas.range(..=old_addr).next_back() else {
            return errno::neg(EFAULT);
        };
        let vma_end = vma_start.saturating_add(containing.len);
        if old_addr >= vma_end {
            return errno::neg(EFAULT);
        }
        let delta_in_vma = old_addr - vma_start;
        let max_old_in_vma = vma_end - old_addr;
        let old_len = if old_aligned == 0 {
            max_old_in_vma
        } else {
            old_aligned
        };
        let Some(old_end_check) = old_addr.checked_add(old_len) else {
            return errno::neg(EFAULT);
        };
        if !self.is_range_covered_by_vmas(old_addr, old_end_check) {
            return errno::neg(EFAULT);
        }
        if (flags & MREMAP_DONTUNMAP) != 0 && new_aligned != old_len {
            return errno::neg(EINVAL);
        }
        if (flags & MREMAP_FIXED) != 0 && new_addr_arg < USER_MIN_ADDR {
            return errno::neg(ENOMEM);
        }
        if self.has_sealed_in_range(old_addr, old_end_check) {
            return errno::neg(EPERM);
        }
        if (flags & MREMAP_FIXED) != 0
            && self.has_sealed_in_range(new_addr_arg, new_addr_arg.saturating_add(new_aligned))
        {
            return errno::neg(EPERM);
        }
        let is_multi_vma = old_len > max_old_in_vma;
        let orig = {
            let mut o = containing.clone();
            o.len = old_len;
            o.shared_backing = if is_multi_vma {
                None
            } else {
                containing
                    .shared_backing
                    .as_ref()
                    .and_then(|sb| sb.subslice(delta_in_vma, old_len))
            };
            o
        };
        let is_subslice = is_multi_vma || vma_start != old_addr || old_len != containing.len;
        let copy_bytes = old_len.min(new_aligned) as usize;

        // Case 1: Shrink in place (unless MREMAP_FIXED or MREMAP_DONTUNMAP forces relocation).
        if (flags & (MREMAP_FIXED | MREMAP_DONTUNMAP)) == 0 && new_aligned <= old_len {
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
        if (flags & (MREMAP_FIXED | MREMAP_DONTUNMAP)) == 0
            && new_aligned > old_len
            && !is_subslice
        {
            let grow_start = old_addr.saturating_add(old_len);
            let grow_len = new_aligned - old_len;
            if self.total_mapped_bytes().saturating_add(grow_len) > self.rlimit_as {
                return errno::neg(ENOMEM);
            }
            if grow_start.saturating_add(grow_len) <= self.mmap_top_limit
                && !self.overlaps_any(grow_start, grow_len)
            {
                let mut shared_direct_ok = false;
                if let Some(ref sb) = orig.shared_backing {
                    if sb.host_direct_mmap && (sb.file_offset & 0xFFF) == 0 {
                        let grow_file_off = sb.file_offset.saturating_add(old_len);
                        let file_len = sb.file.metadata().map(|m| m.len()).unwrap_or(0);
                        let avail = file_len.saturating_sub(grow_file_off);
                        let backed = page_up(avail).unwrap_or(0).min(grow_len);
                        if backed > 0
                            && mem
                                .map_shared_file(
                                    grow_start,
                                    backed,
                                    sb.file.as_raw_fd(),
                                    grow_file_off,
                                    sb.writable,
                                )
                                .unwrap_or(false)
                        {
                            shared_direct_ok = mem.map_pages(grow_start, grow_len, orig.perms).is_ok();
                        }
                    }
                }
                let mapped_ok = if shared_direct_ok {
                    true
                } else if orig.needs_zero {
                    mem.unmap_pages(grow_start, grow_len).is_ok()
                } else {
                    mem.map_pages(grow_start, grow_len, PagePerms::USER_RW).is_ok()
                        && mem.zero_bytes(grow_start, grow_len as usize).is_ok()
                        && (orig.perms == PagePerms::USER_RW
                            || mem.map_pages(grow_start, grow_len, orig.perms).is_ok())
                };
                if mapped_ok {
                    if let Some(v) = self.vmas.get_mut(&old_addr) {
                        v.len = new_aligned;
                        if let Some(ref mut sb) = v.shared_backing {
                            sb.mapped_len = new_aligned;
                            if !sb.host_direct_mmap {
                                sb.last_synced.resize(new_aligned as usize, 0);
                            }
                        }
                    }
                    return old_addr as i64;
                }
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
            let removed = if (flags & MREMAP_DONTUNMAP) == 0 {
                old_len
            } else {
                0
            }
            .saturating_add(self.overlap_bytes(new_addr_arg, new_aligned));
            let net_add = new_aligned.saturating_sub(removed);
            if self.total_mapped_bytes().saturating_add(net_add) > self.rlimit_as {
                return errno::neg(ENOMEM);
            }
            self.flush_shared_range(mem, new_addr_arg, new_aligned);
            new_addr_arg
        } else {
            let removed = if (flags & MREMAP_DONTUNMAP) == 0 {
                old_len
            } else {
                0
            };
            let net_add = new_aligned.saturating_sub(removed);
            if self.total_mapped_bytes().saturating_add(net_add) > self.rlimit_as {
                return errno::neg(ENOMEM);
            }
            let cand = if let Some(c) = self.find_free_gap_top_down(new_aligned) {
                c
            } else if mem.supports_sparse_va() {
                match self.find_sparse_gap_top_down(new_aligned) {
                    Some(c) => c,
                    None => return errno::neg(ENOMEM),
                }
            } else {
                return errno::neg(ENOMEM);
            };
            cand
        };

        let mut new_backing = orig.shared_backing.clone();
        if let Some(ref mut sb) = new_backing {
            sb.mapped_len = new_aligned;
            if !sb.host_direct_mmap {
                sb.last_synced.resize(new_aligned as usize, 0);
            }
        }
        let mut saved = vec![0u8; copy_bytes];
        if !orig.needs_zero && copy_bytes > 0 && mem.read_bytes(old_addr, &mut saved).is_err() {
            return errno::neg(EFAULT);
        }
        if (flags & MREMAP_FIXED) != 0 {
            let _ = mem.unmap_shared_file(target, new_aligned);
        }
        if orig.needs_zero {
            if mem.unmap_pages(target, new_aligned).is_err() {
                return errno::neg(ENOMEM);
            }
        } else {
            let mut mapped_direct = false;
            if let Some(ref mut sb) = new_backing {
                if sb.host_direct_mmap && (sb.file_offset & 0xFFF) == 0 {
                    let file_len = sb.file.metadata().map(|m| m.len()).unwrap_or(0);
                    let avail = file_len.saturating_sub(sb.file_offset);
                    let backed = page_up(avail).unwrap_or(0).min(new_aligned);
                    if backed > 0
                        && mem
                            .map_shared_file(
                                target,
                                backed,
                                sb.file.as_raw_fd(),
                                sb.file_offset,
                                sb.writable,
                            )
                            .unwrap_or(false)
                    {
                        if backed < new_aligned {
                            let tail = target + backed;
                            let tlen = new_aligned - backed;
                            let _ = mem.map_pages(tail, tlen, PagePerms::USER_RW);
                            let _ = mem.zero_bytes(tail, tlen as usize);
                        }
                        if mem.map_pages(target, new_aligned, orig.perms).is_err() {
                            return errno::neg(ENOMEM);
                        }
                        mapped_direct = true;
                    }
                }
            }
            if !mapped_direct {
                if mem.map_pages(target, new_aligned, PagePerms::USER_RW).is_err() {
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
                if orig.perms != PagePerms::USER_RW
                    && mem.map_pages(target, new_aligned, orig.perms).is_err()
                {
                    let _ = mem.unmap_pages(target, new_aligned);
                    return errno::neg(ENOMEM);
                }
            }
        }
        if (flags & MREMAP_DONTUNMAP) == 0 {
            let _ = mem.unmap_pages(old_addr, old_len);
            self.clear_vma_range(old_addr, old_len);
        } else if !orig.needs_zero && orig.shared_backing.is_none() {
            // Linux `MREMAP_DONTUNMAP` leaves the old anonymous private mapping unpopulated:
            // if registered with `userfaultfd` `MODE_MISSING`, unmap it so subsequent touches
            // raise `UFFD_EVENT_PAGEFAULT` (`mremap07`); otherwise zero-fill it.
            let old_end = old_addr.saturating_add(old_len);
            let mut p = old_addr;
            while p < old_end {
                let has_uffd_missing = self.uffd_regs.iter().any(|reg| {
                    !reg.uffd.is_closed()
                        && p >= reg.start
                        && p < reg.end
                        && (reg.mode & UFFDIO_REGISTER_MODE_MISSING) != 0
                });
                if has_uffd_missing {
                    let _ = mem.unmap_pages(p, PAGE_SIZE);
                    self.uffd_missing_pages.insert(p);
                    self.uffd_wp_pages.remove(&p);
                    self.dontneed_pages.insert(p);
                } else {
                    let _ = mem.map_pages(p, PAGE_SIZE, PagePerms::USER_RW);
                    let _ = mem.zero_bytes(p, PAGE_SIZE as usize);
                    if orig.perms != PagePerms::USER_RW {
                        let _ = mem.map_pages(p, PAGE_SIZE, orig.perms);
                    }
                    self.dontneed_pages.insert(p);
                }
                p = p.saturating_add(PAGE_SIZE);
            }
        }
        self.clear_vma_range(target, new_aligned);
        self.vmas.insert(
            target,
            VmaRegion {
                len: new_aligned,
                perms: orig.perms,
                label: orig.label,
                shared_backing: new_backing,
                needs_zero: orig.needs_zero,
                wx_jit_dual: orig.wx_jit_dual,
                wx_jit_prot: orig.wx_jit_prot,
                wipe_on_fork: orig.wipe_on_fork,
                growsdown: orig.growsdown,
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
        if self.has_sealed_in_range(addr, addr.saturating_add(aligned_len)) {
            return errno::neg(EPERM);
        }
        let extra = self.mprotect_extra_vmas(addr, aligned_len);
        if extra > 0 && self.vmas.len().saturating_add(extra) > self.max_map_count_limit() {
            return errno::neg(ENOMEM);
        }
        let wants_rwx = (prot & PROT_WRITE) != 0 && (prot & PROT_EXEC) != 0;
        if wants_rwx && self.allow_jit_wx {
            // Opt-in Hardware W^X Page-Flipping JIT VMA: NEVER maps any hardware PTE W+X.
            // Preserve already-initialized non-lazy pages in `committed_wx_pages`, leave
            // previously lazy `PROT_NONE` pages unmapped for demand zero+flip on `#PF`.
            let end = addr.saturating_add(aligned_len);
            let pre_initialized: Vec<(u64, u64)> = self
                .overlapping_keys(addr, end)
                .into_iter()
                .filter_map(|s| {
                    let r = self.vmas.get(&s)?;
                    if r.needs_zero || r.wx_jit_dual {
                        return None;
                    }
                    let e = s.saturating_add(r.len);
                    Some((s.max(addr), e.min(end)))
                })
                .collect();
            for (ps, pe) in pre_initialized {
                let mut cur = ps;
                while cur < pe {
                    self.committed_wx_pages.insert(cur);
                    cur += PAGE_SIZE;
                }
                if mem.unmap_pages(ps, pe - ps).is_err() {
                    return errno::neg(ENOMEM);
                }
            }
            self.update_vma_perms(
                addr,
                aligned_len,
                PagePerms::USER_RW,
                true,
                true,
                prot & (PROT_READ | PROT_WRITE | PROT_EXEC),
            );
            return 0;
        }
        let perms = match PagePerms::from_linux_prot(prot) {
            Ok(p) => p,
            Err(_) => return errno::neg(EACCES),
        };
        // Reject upgrading a read-only or write-sealed MAP_SHARED backing to PROT_WRITE!
        let end = addr.saturating_add(aligned_len);
        if perms.write {
            for s in self.overlapping_keys(addr, end) {
                if let Some(r) = self.vmas.get(&s) {
                    if let Some(ref sb) = r.shared_backing {
                        if !sb.is_write_allowed() {
                            return errno::neg(EACCES);
                        }
                    }
                }
            }
        }
        let is_prot_none = !perms.read && !perms.write && !perms.exec;
        if is_prot_none {
            // Preserve physical page contents across PROT_NONE -> PROT_READ/RW transitions
            // (Linux never discards private page data on mprotect(PROT_NONE)).
            if mem.protect_none_pages(addr, aligned_len).is_err() {
                return errno::neg(ENOMEM);
            }
            self.drop_committed_wx_range(addr, end);
            self.update_vma_perms(addr, aligned_len, perms, false, false, 0);
            return 0;
        }
        // Zero any subranges that were lazily reserved as `PROT_NONE` or untouched `wx_jit_dual`
        // before exposing them with concrete non-dual permissions.
        // Fast path: on sparse-VA backends (KVM 48-bit GigaCage, `va >= SPARSE_VA_MIN`),
        // unmapped `PROT_NONE` pages are backed on first `map_pages` by guaranteed-zero
        // anonymous frames (fresh host anonymous pages or `MADV_DONTNEED`-reclaimed free
        // frames), avoiding both double `map_pages` and redundant host `MADV_DONTNEED`
        // TLB shootdowns.
        let sparse_backend = mem.supports_sparse_va();
        let to_zero: Vec<(u64, u64)> = self
            .overlapping_keys(addr, end)
            .into_iter()
            .filter_map(|s| {
                let r = self.vmas.get(&s)?;
                if !r.needs_zero && !r.wx_jit_dual {
                    return None;
                }
                let e = s.saturating_add(r.len);
                let z_start = s.max(addr);
                let z_end = e.min(end);
                if sparse_backend
                    && !r.wx_jit_dual
                    && !r.perms.read
                    && !r.perms.write
                    && !r.perms.exec
                    && z_start >= SPARSE_VA_MIN
                {
                    return None;
                }
                Some((z_start, z_end - z_start))
            })
            .collect();
        let mut cur_z = 0usize;
        while cur_z < to_zero.len() {
            let (z_start, z_len) = to_zero[cur_z];
            cur_z += 1;
            let z_end = z_start.saturating_add(z_len);
            if self.committed_wx_pages.range(z_start..z_end).next().is_none() {
                if mem.map_pages(z_start, z_len, PagePerms::USER_RW).is_err()
                    || mem.reclaim_anon_pages(z_start, z_len).is_err()
                {
                    return errno::neg(ENOMEM);
                }
            } else {
                let mut cur = z_start;
                while cur < z_end {
                    if !self.committed_wx_pages.contains(&cur) {
                        if mem.map_pages(cur, PAGE_SIZE, PagePerms::USER_RW).is_err()
                            || mem.reclaim_anon_pages(cur, PAGE_SIZE).is_err()
                        {
                            return errno::neg(ENOMEM);
                        }
                    }
                    cur += PAGE_SIZE;
                }
            }
        }
        if mem.map_pages(addr, aligned_len, perms).is_err() {
            return errno::neg(ENOMEM);
        }
        self.drop_committed_wx_range(addr, end);
        self.update_vma_perms(addr, aligned_len, perms, true, false, 0);
        0
    }

    /// Handle a Ring-3 hardware `#PF` inside an opt-in `wx_jit_dual` JIT VMA by flipping
    /// the single faulting 4 KiB page between `USER_RW` (data access) and `USER_RX`
    /// (instruction fetch, `error_code & 0x10 != 0`), preserving strict hardware W^X at all times.
    pub fn handle_wx_page_fault<M: GuestMemory>(
        &mut self,
        mem: &mut M,
        cr2: u64,
        error_code: u64,
    ) -> bool {
        if !self.allow_jit_wx {
            return false;
        }
        let page_va = cr2 & !(PAGE_SIZE - 1);
        let (in_dual, has_shared) = match self.vmas.range(..=page_va).next_back() {
            Some((&s, r)) if r.wx_jit_dual && page_va < s.saturating_add(r.len) => {
                (true, r.shared_backing.is_some())
            }
            _ => (false, false),
        };
        if !in_dual {
            return false;
        }
        if has_shared && self.is_shared_file_past_eof(page_va, 1) {
            return false;
        }
        let is_exec_fault = (error_code & 0x10) != 0;
        let perms = if is_exec_fault {
            PagePerms::USER_RX
        } else {
            PagePerms::USER_RW
        };
        if self.committed_wx_pages.insert(page_va) {
            if has_shared {
                return mem.map_pages(page_va, PAGE_SIZE, perms).is_ok();
            }
            if mem.map_pages(page_va, PAGE_SIZE, PagePerms::USER_RW).is_err()
                || mem.zero_bytes(page_va, PAGE_SIZE as usize).is_err()
            {
                self.committed_wx_pages.remove(&page_va);
                return false;
            }
            if perms == PagePerms::USER_RW {
                return true;
            }
        }
        mem.map_pages(page_va, PAGE_SIZE, perms).is_ok()
    }

    /// Handle a demand `#PF` inside a `host_direct_mmap` `MAP_SHARED` file VMA:
    /// if the backing file has grown to cover `cr2`, map the single page and resume;
    /// otherwise return `false` so the caller delivers `SIGBUS` (`BUS_ADRERR`).
    pub fn handle_shared_file_fault<M: GuestMemory>(
        &mut self,
        mem: &mut M,
        cr2: u64,
        error_code: u64,
    ) -> bool {
        // Protection violation on an already-present page (bit 0 = P) must raise SIGSEGV,
        // never loop remapping the page (`mprotect02` / `mprotect03`).
        if (error_code & 1) != 0 {
            return false;
        }
        let page_va = cr2 & !(PAGE_SIZE - 1);
        let Some((&start, region)) = self.vmas.range(..=page_va).next_back() else {
            return false;
        };
        if page_va >= start.saturating_add(region.len) {
            return false;
        }
        let Some(ref sb) = region.shared_backing else {
            return false;
        };
        if !sb.host_direct_mmap || sb.host_path == Path::new("/dev/zero") {
            return false;
        }
        if !region.perms.read && !region.perms.write && !region.perms.exec {
            return false;
        }
        if (error_code & 2) != 0 && !region.perms.write {
            return false;
        }
        if (error_code & 16) != 0 && !region.perms.exec {
            return false;
        }
        let file_size = sb.file.metadata().map(|m| m.len()).unwrap_or(0);
        let page_aligned_eof = (file_size.saturating_add(4095)) & !4095;
        let rel = page_va.saturating_sub(start);
        if sb.file_offset.saturating_add(rel) >= page_aligned_eof {
            return false;
        }
        mem.map_pages(page_va, PAGE_SIZE, region.perms).is_ok()
    }

    /// Expand a `MAP_GROWSDOWN` VMA downward to cover `fault_addr` on page fault,
    /// enforcing Linux's 1 MiB (`256 * PAGE_SIZE`) stack guard gap above any lower VMA
    /// and `RLIMIT_STACK`.
    pub fn handle_growsdown_fault<M: GuestMemory>(
        &mut self,
        mem: &mut M,
        fault_addr: u64,
        rlimit_stack: u64,
    ) -> bool {
        const GROWSDOWN_GUARD_GAP: u64 = 256 * PAGE_SIZE;
        let fault_page = fault_addr & !(PAGE_SIZE - 1);
        let floor = mem.user_va_base().max(0x10000);
        if fault_page < floor {
            return false;
        }
        // If `fault_page` already lies inside an existing VMA, this is a permission fault.
        if let Some((&s, r)) = self.vmas.range(..=fault_page).next_back() {
            if fault_page < s.saturating_add(r.len) {
                return false;
            }
        }
        let Some((&vma_start, vma_ref)) = self.vmas.range((fault_page + 1)..).next() else {
            return false;
        };
        if !vma_ref.growsdown || vma_start <= fault_page {
            return false;
        }
        let vma_end = vma_start.saturating_add(vma_ref.len);
        let new_len = vma_end.saturating_sub(fault_page);
        if rlimit_stack != u64::MAX && new_len > rlimit_stack {
            return false;
        }
        if let Some((&prev_start, prev)) = self.vmas.range(..fault_page).next_back() {
            let prev_end = prev_start.saturating_add(prev.len);
            if !prev.growsdown && fault_page < prev_end.saturating_add(GROWSDOWN_GUARD_GAP) {
                return false;
            }
        }
        let grow_len = vma_start - fault_page;
        let perms = vma_ref.perms;
        if mem.map_pages(fault_page, grow_len, PagePerms::USER_RW).is_err() {
            return false;
        }
        if mem.zero_bytes(fault_page, grow_len as usize).is_err() {
            let _ = mem.unmap_pages(fault_page, grow_len);
            return false;
        }
        if perms != PagePerms::USER_RW && mem.map_pages(fault_page, grow_len, perms).is_err() {
            let _ = mem.unmap_pages(fault_page, grow_len);
            return false;
        }
        let mut region = self.vmas.remove(&vma_start).unwrap();
        region.len = new_len;
        self.vmas.insert(fault_page, region);
        true
    }

    fn drop_committed_wx_range(&mut self, start: u64, end: u64) {
        let doomed: Vec<u64> = self
            .committed_wx_pages
            .range(start..end)
            .copied()
            .collect();
        for p in doomed {
            self.committed_wx_pages.remove(&p);
        }
    }

    /// Implement Linux `madvise` semantics:
    /// - `MADV_DONTNEED`: zero anonymous/private mapped pages in `[addr, addr + aligned_len)`.
    /// - `MADV_GUARD_INSTALL`: unmap guard pages in `[addr, addr + aligned_len)`.
    /// - `MADV_GUARD_REMOVE`: remap pages back to their VMA permissions and zero them.
    /// - All other hints (`MADV_FREE`, `MADV_DONTFORK`, `MADV_WILLNEED`, etc.): no-op returning 0.
    pub fn madvise<M: GuestMemory>(&mut self, mem: &mut M, addr: u64, len: u64, advice: i32) -> i64 {
        if (addr & 0xFFF) != 0 {
            return errno::neg(EINVAL);
        }
        if len == 0 {
            return 0;
        }
        let Some(aligned_len) = page_up(len) else {
            return errno::neg(ENOMEM);
        };
        let Some(end) = addr.checked_add(aligned_len) else {
            return errno::neg(ENOMEM);
        };
        const MADV_NORMAL: i32 = 0;
        const MADV_RANDOM: i32 = 1;
        const MADV_SEQUENTIAL: i32 = 2;
        const MADV_WILLNEED: i32 = 3;
        const MADV_FREE: i32 = 8;
        const MADV_REMOVE: i32 = 9;
        const MADV_DONTFORK: i32 = 10;
        const MADV_DOFORK: i32 = 11;
        const MADV_MERGEABLE: i32 = 12;
        const MADV_UNMERGEABLE: i32 = 13;
        const MADV_HUGEPAGE: i32 = 14;
        const MADV_NOHUGEPAGE: i32 = 15;
        const MADV_DONTDUMP: i32 = 16;
        const MADV_DODUMP: i32 = 17;
        const MADV_COLD: i32 = 20;
        const MADV_PAGEOUT: i32 = 21;
        const MADV_POPULATE_READ: i32 = 22;
        const MADV_POPULATE_WRITE: i32 = 23;
        const MADV_DONTNEED_LOCKED: i32 = 24;
        const MADV_COLLAPSE: i32 = 25;
        const MADV_HWPOISON: i32 = 100;
        const MADV_SOFT_OFFLINE: i32 = 101;
        match advice {
            MADV_DONTNEED => {
                // Linux rejects MADV_DONTNEED on sealed read-only anonymous mappings with -EPERM (`mseal01`).
                if self.has_sealed_in_range(addr, end) {
                    for s in self.overlapping_keys(addr, end) {
                        if let Some(r) = self.vmas.get(&s) {
                            if r.shared_backing.is_none() && !r.perms.write {
                                return errno::neg(EPERM);
                            }
                        }
                    }
                }
                // Linux rejects MADV_DONTNEED on mlock()'d pages with -EINVAL (`madvise02`).
                if self.mlockall_future
                    || self.locked_pages.range(addr..end).next().is_some()
                {
                    return errno::neg(EINVAL);
                }
                // Fast-path: for `wx_jit_dual` VMAs, discard only committed pages in [addr, end)
                // and unmap them so large 512 MiB V8 CodeRange `MADV_DONTNEED` takes microseconds!
                let wx_doomed: Vec<u64> = self
                    .committed_wx_pages
                    .range(addr..end)
                    .copied()
                    .collect();
                for page in wx_doomed {
                    self.committed_wx_pages.remove(&page);
                    let _ = mem.unmap_pages(page, PAGE_SIZE);
                }
                // Zero all committed private non-dual pages overlapping [addr, end).
                let mut ranges: Vec<(u64, u64, bool)> = Vec::new();
                let mut restore: Vec<(u64, u64, PagePerms)> = Vec::new();
                for s in self.overlapping_keys(addr, end) {
                    let Some(r) = self.vmas.get(&s) else {
                        continue;
                    };
                    if r.needs_zero
                        || r.wx_jit_dual
                        || r.shared_backing.is_some()
                        || (!r.perms.read && !r.perms.write && !r.perms.exec)
                    {
                        continue;
                    }
                    let e = s.saturating_add(r.len);
                    let z_start = s.max(addr);
                    let z_end = e.min(end);
                    let z_len = z_end - z_start;
                    let needs_rw_upgrade = r.perms != PagePerms::USER_RW;
                    ranges.push((z_start, z_len, needs_rw_upgrade));
                    if needs_rw_upgrade {
                        restore.push((z_start, z_len, r.perms));
                    }
                }
                for (z_start, z_len, needs_rw_upgrade) in ranges {
                    if needs_rw_upgrade {
                        let _ = mem.map_pages(z_start, z_len, PagePerms::USER_RW);
                    }
                    let _ = mem.reclaim_anon_pages(z_start, z_len);
                }
                for (r_start, r_len, perms) in restore {
                    let _ = mem.map_pages(r_start, r_len, perms);
                }
                let mut p = addr;
                while p < end {
                    if !self.locked_pages.contains(&p) {
                        self.dontneed_pages.insert(p);
                    }
                    // If page is registered with `userfaultfd` (`MODE_MISSING` or `MODE_MINOR`),
                    // unmap the guest PTE so the next touch triggers a userfaultfd `#PF` (`userfaultfd07`).
                    let mut mode_mask = 0u64;
                    for reg in &self.uffd_regs {
                        if !reg.uffd.is_closed() && p >= reg.start && p < reg.end {
                            mode_mask |= reg.mode;
                        }
                    }
                    if (mode_mask & UFFDIO_REGISTER_MODE_MINOR) != 0 {
                        // Flush non-direct shared backing before dropping PTE.
                        if let Some((&s, r)) = self.vmas.range_mut(..=p).next_back() {
                            if p < s.saturating_add(r.len) {
                                flush_vma_region(mem, s, r, p, p.saturating_add(PAGE_SIZE));
                            }
                        }
                        let _ = mem.unmap_pages(p, PAGE_SIZE);
                        self.uffd_minor_pages.insert(p);
                        self.uffd_wp_pages.remove(&p);
                    } else if (mode_mask & UFFDIO_REGISTER_MODE_MISSING) != 0 {
                        let _ = mem.unmap_pages(p, PAGE_SIZE);
                        self.uffd_missing_pages.insert(p);
                        self.uffd_wp_pages.remove(&p);
                    }
                    p = p.saturating_add(PAGE_SIZE);
                }
                0
            }
            MADV_GUARD_INSTALL => {
                let _ = self.mprotect(mem, addr, aligned_len, 0);
                0
            }
            MADV_GUARD_REMOVE => {
                let _ = self.mprotect(mem, addr, aligned_len, 0x1 | 0x2); // PROT_READ | PROT_WRITE
                let _ = mem.zero_bytes(addr, aligned_len as usize);
                0
            }
            MADV_WIPEONFORK => {
                // Linux rejects MADV_WIPEONFORK on shared or file-backed mappings with -EINVAL.
                for s in self.overlapping_keys(addr, end) {
                    if let Some(r) = self.vmas.get(&s) {
                        let is_file = r.label.starts_with('/') && !r.label.starts_with("/dev/zero");
                        if r.shared_backing.is_some() || is_file {
                            return errno::neg(EINVAL);
                        }
                    }
                }
                self.set_wipe_on_fork(addr, aligned_len, true);
                0
            }
            MADV_KEEPONFORK => {
                self.set_wipe_on_fork(addr, aligned_len, false);
                0
            }
            MADV_FREE => {
                // Linux MADV_FREE is only valid on private anonymous mappings (`madvise02`).
                for s in self.overlapping_keys(addr, end) {
                    if let Some(r) = self.vmas.get(&s) {
                        let is_file = r.label.starts_with('/') && !r.label.starts_with("/dev/zero");
                        if r.shared_backing.is_some() || is_file {
                            return errno::neg(EINVAL);
                        }
                    }
                }
                0
            }
            MADV_REMOVE => {
                // Reject on non-writable or non-shared mappings (`madvise02`).
                for s in self.overlapping_keys(addr, end) {
                    if let Some(r) = self.vmas.get(&s) {
                        if !r.perms.write || r.shared_backing.is_none() {
                            return errno::neg(EINVAL);
                        }
                    }
                }
                0
            }
            MADV_MERGEABLE | MADV_UNMERGEABLE => errno::neg(EINVAL),
            MADV_NORMAL | MADV_RANDOM | MADV_SEQUENTIAL | MADV_WILLNEED => {
                if !self.is_range_fully_mapped(addr, end) {
                    return errno::neg(ENOMEM);
                }
                0
            }
            MADV_HWPOISON => {
                if !self.is_range_fully_mapped(addr, end) {
                    return errno::neg(ENOMEM);
                }
                let _ = mem.unmap_pages(addr, aligned_len);
                let mut p = addr;
                while p < end {
                    self.poisoned_pages.insert(p);
                    p = p.saturating_add(PAGE_SIZE);
                }
                0
            }
            MADV_DONTDUMP => {
                if !self.is_range_fully_mapped(addr, end) {
                    return errno::neg(ENOMEM);
                }
                self.add_dontdump_range(addr, end);
                0
            }
            MADV_DODUMP => {
                if !self.is_range_fully_mapped(addr, end) {
                    return errno::neg(ENOMEM);
                }
                self.remove_dontdump_range(addr, end);
                0
            }
            MADV_DONTFORK
            | MADV_DOFORK
            | MADV_HUGEPAGE
            | MADV_NOHUGEPAGE
            | MADV_COLD
            | MADV_PAGEOUT
            | MADV_POPULATE_READ
            | MADV_POPULATE_WRITE
            | MADV_DONTNEED_LOCKED
            | MADV_COLLAPSE
            | MADV_SOFT_OFFLINE => 0,
            _ => errno::neg(EINVAL),
        }
    }

    /// Execute Linux 6.11+ `PROCMAP_QUERY` ioctl over the active VMA table (`ioctl10`).
    /// Returns `(vma_start, vma_end, vma_flags, vma_offset, label)` or `None` (`-ENOENT`).
    pub fn procmap_query(
        &self,
        query_addr: u64,
        query_flags: u64,
    ) -> Option<(u64, u64, u64, u64, String)> {
        const Q_READABLE: u64 = 0x01;
        const Q_WRITABLE: u64 = 0x02;
        const Q_EXECUTABLE: u64 = 0x04;
        const Q_SHARED: u64 = 0x08;
        const Q_COVERING_OR_NEXT: u64 = 0x10;
        const Q_FILE_BACKED: u64 = 0x20;
        let req_perms = query_flags & (Q_READABLE | Q_WRITABLE | Q_EXECUTABLE | Q_SHARED);
        let covering_or_next = (query_flags & Q_COVERING_OR_NEXT) != 0;
        let file_only = (query_flags & Q_FILE_BACKED) != 0;

        for (&start, r) in &self.vmas {
            let end = start.saturating_add(r.len);
            if end <= query_addr {
                continue;
            }
            if !covering_or_next && start > query_addr {
                return None;
            }
            let mut vf = 0u64;
            if r.perms.read {
                vf |= Q_READABLE;
            }
            if r.perms.write {
                vf |= Q_WRITABLE;
            }
            if r.perms.exec {
                vf |= Q_EXECUTABLE;
            }
            if r.shared_backing.is_some() {
                vf |= Q_SHARED;
            }
            let is_file = r.label.starts_with('/') && !r.label.starts_with("/dev/zero");
            if (vf & req_perms) != req_perms || (file_only && !is_file) {
                if covering_or_next {
                    continue;
                }
                return None;
            }
            let off = r
                .shared_backing
                .as_ref()
                .map(|sb| sb.file_offset)
                .unwrap_or(0);
            return Some((start, end, vf, off, r.label.clone()));
        }
        None
    }

    pub fn has_writable_shared_memfd(&self, seals: &Arc<Mutex<u32>>) -> bool {
        self.vmas.values().any(|r| {
            r.perms.write
                && r.shared_backing.as_ref().is_some_and(|sb| {
                    sb.writable
                        && sb
                            .memfd_seals
                            .as_ref()
                            .is_some_and(|s| Arc::ptr_eq(s, seals))
                })
        })
    }

    fn overlapping_keys(&self, start: u64, end: u64) -> Vec<u64> {
        let mut out = Vec::new();
        if start >= end {
            return out;
        }
        if let Some((&prev_s, prev_r)) = self.vmas.range(..start).next_back() {
            if prev_s.saturating_add(prev_r.len) > start {
                out.push(prev_s);
            }
        }
        for (&s, _) in self.vmas.range(start..end) {
            out.push(s);
        }
        out
    }

    fn can_merge_vmas(a_start: u64, a: &VmaRegion, b_start: u64, b: &VmaRegion) -> bool {
        a_start.saturating_add(a.len) == b_start
            && a.perms == b.perms
            && a.needs_zero == b.needs_zero
            && a.wx_jit_dual == b.wx_jit_dual
            && a.wx_jit_prot == b.wx_jit_prot
            && a.wipe_on_fork == b.wipe_on_fork
            && a.growsdown == b.growsdown
            && a.shared_backing.is_none()
            && b.shared_backing.is_none()
            && a.label == b.label
    }

    fn coalesce_around(&mut self, start: u64, end: u64) {
        let anchor = self
            .vmas
            .range(..=start)
            .next_back()
            .map(|(&k, _)| k)
            .unwrap_or(start);
        let mut cur_key = anchor;
        loop {
            let Some(cur) = self.vmas.get(&cur_key).cloned() else {
                break;
            };
            let next_start = cur_key.saturating_add(cur.len);
            if let Some(next) = self.vmas.get(&next_start).cloned() {
                if Self::can_merge_vmas(cur_key, &cur, next_start, &next) {
                    self.vmas.remove(&next_start);
                    if let Some(entry) = self.vmas.get_mut(&cur_key) {
                        entry.len = entry.len.saturating_add(next.len);
                    }
                    continue;
                }
            }
            if next_start > end {
                break;
            }
            let Some((&nk, _)) = self.vmas.range(next_start..).next() else {
                break;
            };
            if nk > end {
                break;
            }
            cur_key = nk;
        }
    }

    fn set_wipe_on_fork(&mut self, start: u64, len: u64, flag: bool) {
        let end = start.saturating_add(len);
        let keys = self.overlapping_keys(start, end);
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
                let prefix_backing = r.shared_backing.as_ref().and_then(|sb| sb.subslice(0, prefix_len));
                self.vmas.insert(
                    s,
                    VmaRegion {
                        len: prefix_len,
                        perms: r.perms,
                        label: r.label.clone(),
                        shared_backing: prefix_backing,
                        needs_zero: r.needs_zero,
                        wx_jit_dual: r.wx_jit_dual,
                        wx_jit_prot: r.wx_jit_prot,
                        wipe_on_fork: r.wipe_on_fork,
                        growsdown: r.growsdown,
                    },
                );
            }
            let mid_start = s.max(start);
            let mid_end = e.min(end);
            let mid_delta = mid_start - s;
            let mid_len = mid_end - mid_start;
            let mid_backing = r
                .shared_backing
                .as_ref()
                .and_then(|sb| sb.subslice(mid_delta, mid_len));
            self.vmas.insert(
                mid_start,
                VmaRegion {
                    len: mid_len,
                    perms: r.perms,
                    label: r.label.clone(),
                    shared_backing: mid_backing,
                    needs_zero: r.needs_zero,
                    wx_jit_dual: r.wx_jit_dual,
                    wx_jit_prot: r.wx_jit_prot,
                    wipe_on_fork: flag,
                    growsdown: r.growsdown,
                },
            );
            if e > end {
                let delta = end - s;
                let suffix_backing = r
                    .shared_backing
                    .as_ref()
                    .and_then(|sb| sb.subslice(delta, u64::MAX));
                self.vmas.insert(
                    end,
                    VmaRegion {
                        len: e - end,
                        perms: r.perms,
                        label: r.label,
                        shared_backing: suffix_backing,
                        needs_zero: r.needs_zero,
                        wx_jit_dual: r.wx_jit_dual,
                        wx_jit_prot: r.wx_jit_prot,
                        wipe_on_fork: r.wipe_on_fork,
                        growsdown: r.growsdown,
                    },
                );
            }
        }
    }

    /// Zero any `MADV_WIPEONFORK` private VMAs in a COW-forked child VM without
    /// redundantly re-`mmap`ing `host_direct_mmap` regions already preserved by host `fork()`.
    /// Also clears any inherited `userfaultfd` registrations (when `UFFD_FEATURE_EVENT_FORK`
    /// is not supported/active) so the forked child never deadlocks waiting on the parent's uffd.
    pub fn wipe_on_fork_mappings<M: GuestMemory>(&mut self, mem: &mut M) {
        self.clear_uffd_on_fork(mem);
        let mut to_wipe: Vec<(u64, u64, PagePerms)> = Vec::new();
        for (&start, r) in &self.vmas {
            if r.wipe_on_fork && r.shared_backing.is_none() && !r.needs_zero {
                to_wipe.push((start, r.len, r.perms));
            }
        }
        for (start, len, perms) in to_wipe {
            let is_prot_none = !perms.read && !perms.write && !perms.exec;
            if is_prot_none {
                // Zero even PROT_NONE wipe-on-fork pages in the child so a subsequent
                // mprotect(PROT_READ) in the child cannot observe leaked parent bytes!
                let _ = mem.map_pages(start, len, PagePerms::USER_RW);
                let _ = mem.zero_bytes(start, len as usize);
                let _ = mem.protect_none_pages(start, len);
            } else {
                let _ = mem.map_pages(start, len, PagePerms::USER_RW);
                let _ = mem.zero_bytes(start, len as usize);
                if perms != PagePerms::USER_RW {
                    let _ = mem.map_pages(start, len, perms);
                }
            }
        }
    }

    /// Clear `userfaultfd` registrations in a forked child VM (Linux clears child uffd
    /// VMAs on `fork()` unless `UFFD_FEATURE_EVENT_FORK` is active) and restore demand-zero
    /// PTEs for any previously missing/WP pages so touching them in the child never deadlocks.
    pub fn clear_uffd_on_fork<M: GuestMemory>(&mut self, mem: &mut M) {
        if self.uffd_regs.is_empty()
            && self.uffd_missing_pages.is_empty()
            && self.uffd_minor_pages.is_empty()
            && self.uffd_wp_pages.is_empty()
        {
            return;
        }
        self.uffd_regs.clear();
        let missing: Vec<u64> = std::mem::take(&mut self.uffd_missing_pages)
            .into_iter()
            .collect();
        let minor: Vec<u64> = std::mem::take(&mut self.uffd_minor_pages)
            .into_iter()
            .collect();
        let wp: Vec<u64> = std::mem::take(&mut self.uffd_wp_pages)
            .into_iter()
            .collect();
        for p in missing {
            if let Some((_, r)) = self.vma_region_covering(p) {
                let perms = r.perms;
                if perms.read || perms.write || perms.exec {
                    let _ = mem.map_pages(p, PAGE_SIZE, PagePerms::USER_RW);
                    let _ = mem.zero_bytes(p, PAGE_SIZE as usize);
                    if perms != PagePerms::USER_RW {
                        let _ = mem.map_pages(p, PAGE_SIZE, perms);
                    }
                }
            }
        }
        for p in minor {
            if let Some((_, r)) = self.vma_region_covering(p) {
                let perms = r.perms;
                let _ = self.remap_shared_minor_page(mem, p, perms);
            }
        }
        for p in wp {
            if let Some((_, r)) = self.vma_region_covering(p) {
                let perms = r.perms;
                if perms.read || perms.write || perms.exec {
                    let _ = mem.map_pages(p, PAGE_SIZE, perms);
                }
            }
        }
    }

    /// Re-overlay all `host_direct_mmap` `MAP_SHARED` file mappings into a freshly
    /// created child KVM VM after `fork()` + `restore_user_memory()` so parent and child
    /// share the exact same hardware physical RAM pages, and zero any `MADV_WIPEONFORK`
    /// private VMAs in the child.
    pub fn rebind_shared_mappings<M: GuestMemory>(&mut self, mem: &mut M) {
        self.clear_uffd_on_fork(mem);
        let mut to_wipe: Vec<(u64, u64, PagePerms)> = Vec::new();
        for (&start, r) in &mut self.vmas {
            if r.wipe_on_fork && r.shared_backing.is_none() && !r.needs_zero {
                to_wipe.push((start, r.len, r.perms));
            }
            let Some(ref mut sb) = r.shared_backing else {
                continue;
            };
            if !sb.host_direct_mmap || (sb.file_offset & 0xFFF) != 0 {
                continue;
            }
            let file_len = sb.file.metadata().map(|m| m.len()).unwrap_or(0);
            let avail = file_len.saturating_sub(sb.file_offset);
            let backed_pages = page_up(avail).unwrap_or(0).min(r.len);
            if backed_pages > 0 {
                let _ = mem.map_shared_file(
                    start,
                    backed_pages,
                    sb.file.as_raw_fd(),
                    sb.file_offset,
                    sb.writable,
                );
            }
        }
        for (start, len, perms) in to_wipe {
            let is_prot_none = !perms.read && !perms.write && !perms.exec;
            if is_prot_none {
                let _ = mem.map_pages(start, len, PagePerms::USER_RW);
                let _ = mem.zero_bytes(start, len as usize);
                let _ = mem.protect_none_pages(start, len);
            } else {
                let _ = mem.map_pages(start, len, PagePerms::USER_RW);
                let _ = mem.zero_bytes(start, len as usize);
                if perms != PagePerms::USER_RW {
                    let _ = mem.map_pages(start, len, perms);
                }
            }
        }
    }

    /// Render Linux `/proc/self/maps` format from active VMAs.
    pub fn render_proc_maps(&self) -> String {
        let mut out = String::new();
        for (&start, r) in &self.vmas {
            let end = start.saturating_add(r.len);
            let (pr, pw, px) = if r.wx_jit_dual {
                (
                    if (r.wx_jit_prot & PROT_READ) != 0 { 'r' } else { '-' },
                    if (r.wx_jit_prot & PROT_WRITE) != 0 { 'w' } else { '-' },
                    if (r.wx_jit_prot & PROT_EXEC) != 0 { 'x' } else { '-' },
                )
            } else {
                (
                    if r.perms.read { 'r' } else { '-' },
                    if r.perms.write { 'w' } else { '-' },
                    if r.perms.exec { 'x' } else { '-' },
                )
            };
            let ps = if r.shared_backing.is_some() { 's' } else { 'p' };
            if r.label.is_empty() {
                let _ = writeln!(out, "{start:08x}-{end:08x} {pr}{pw}{px}{ps} 00000000 00:00 0");
            } else {
                let _ = writeln!(
                    out,
                    "{start:08x}-{end:08x} {pr}{pw}{px}{ps} 00000000 00:00 0          {}",
                    r.label
                );
            }
        }
        out
    }

    /// Render Linux `/proc/self/smaps` format from active VMAs including `Locked:` kB.
    pub fn render_proc_smaps(&self) -> String {
        let mut out = String::new();
        for (&start, r) in &self.vmas {
            let end = start.saturating_add(r.len);
            let (pr, pw, px) = if r.wx_jit_dual {
                (
                    if (r.wx_jit_prot & PROT_READ) != 0 { 'r' } else { '-' },
                    if (r.wx_jit_prot & PROT_WRITE) != 0 { 'w' } else { '-' },
                    if (r.wx_jit_prot & PROT_EXEC) != 0 { 'x' } else { '-' },
                )
            } else {
                (
                    if r.perms.read { 'r' } else { '-' },
                    if r.perms.write { 'w' } else { '-' },
                    if r.perms.exec { 'x' } else { '-' },
                )
            };
            let ps = if r.shared_backing.is_some() { 's' } else { 'p' };
            if r.label.is_empty() {
                let _ = writeln!(out, "{start:08x}-{end:08x} {pr}{pw}{px}{ps} 00000000 00:00 0");
            } else {
                let _ = writeln!(
                    out,
                    "{start:08x}-{end:08x} {pr}{pw}{px}{ps} 00000000 00:00 0          {}",
                    r.label
                );
            }
            let size_kb = r.len / 1024;
            let locked_pages = if self.mlockall_future {
                r.len / PAGE_SIZE
            } else {
                self.locked_pages.range(start..end).count() as u64
            };
            let locked_kb = locked_pages.saturating_mul(PAGE_SIZE / 1024);
            let _ = writeln!(
                out,
                "Size:           {size_kb:8} kB\n\
                 KernelPageSize:        4 kB\n\
                 MMUPageSize:           4 kB\n\
                 Rss:            {size_kb:8} kB\n\
                 Pss:            {size_kb:8} kB\n\
                 Locked:         {locked_kb:8} kB"
            );
        }
        out
    }

    /// Total mapped virtual memory in KiB (for `/proc/self/status` `VmSize`).
    pub fn total_mapped_kb(&self) -> u64 {
        let bytes: u64 = self.vmas.values().map(|r| r.len).sum();
        bytes / 1024
    }

    /// Total locked virtual memory in KiB (for `/proc/self/status` `VmLck`).
    pub fn locked_kb(&self) -> u64 {
        if self.mlockall_future {
            self.total_mapped_kb()
        } else {
            (self.locked_pages.len() as u64).saturating_mul(PAGE_SIZE / 1024)
        }
    }

    fn overlaps_any(&self, start: u64, len: u64) -> bool {
        let end = start.saturating_add(len);
        if start >= end {
            return false;
        }
        if let Some((&prev_s, prev_r)) = self.vmas.range(..start).next_back() {
            if prev_s.saturating_add(prev_r.len) > start {
                return true;
            }
        }
        self.vmas.range(start..end).next().is_some()
    }

    fn overlaps_any_except(&self, start: u64, len: u64, skip_key: u64) -> bool {
        let end = start.saturating_add(len);
        if start >= end {
            return false;
        }
        for (&s, r) in self.vmas.range(..start).rev().take(2) {
            if s == skip_key {
                continue;
            }
            if s.saturating_add(r.len) > start {
                return true;
            }
            break;
        }
        for (&s, _) in self.vmas.range(start..end) {
            if s != skip_key {
                return true;
            }
        }
        false
    }

    pub fn is_poisoned_page(&self, addr: u64) -> bool {
        self.poisoned_pages.contains(&(addr & !(PAGE_SIZE - 1)))
    }

    fn vma_region_covering(&self, page_va: u64) -> Option<(u64, &VmaRegion)> {
        let (&s, r) = self.vmas.range(..=page_va).next_back()?;
        if page_va < s.saturating_add(r.len) {
            Some((s, r))
        } else {
            None
        }
    }

    fn is_range_covered_by_vmas(&self, start: u64, end: u64) -> bool {
        let mut p = start;
        while p < end {
            let Some((s, r)) = self.vma_region_covering(p) else {
                return false;
            };
            let vma_end = s.saturating_add(r.len);
            if vma_end <= p {
                return false;
            }
            p = vma_end.min(end);
        }
        true
    }

    fn remove_uffd_regs_in_range(
        &mut self,
        start: u64,
        end: u64,
        only_uffd: Option<&Arc<UserfaultFd>>,
        emit_unmap: bool,
    ) {
        let old = std::mem::take(&mut self.uffd_regs);
        let mut kept = Vec::with_capacity(old.len());
        for reg in old {
            if reg.uffd.is_closed() {
                continue;
            }
            let matches_uffd = only_uffd.is_none_or(|u| Arc::ptr_eq(&reg.uffd, u));
            if !matches_uffd || reg.end <= start || reg.start >= end {
                kept.push(reg);
                continue;
            }
            let ov_start = reg.start.max(start);
            let ov_end = reg.end.min(end);
            if emit_unmap && ov_end > ov_start {
                reg.uffd.emit_unmap_event(ov_start, ov_end);
                // Wake faulted threads with SIGBUS so a thread blocked in a fault on
                // an unmapped VMA never retries and crashes with SIGSEGV instead of SIGBUS.
                reg.uffd.wake_range(ov_start, ov_end, true);
            } else {
                reg.uffd.wake_range(ov_start, ov_end, false);
            }
            if reg.start < start {
                kept.push(UffdRegistration {
                    start: reg.start,
                    end: start,
                    mode: reg.mode,
                    uffd: Arc::clone(&reg.uffd),
                });
            }
            if reg.end > end {
                kept.push(UffdRegistration {
                    start: end,
                    end: reg.end,
                    mode: reg.mode,
                    uffd: reg.uffd,
                });
            }
        }
        self.uffd_regs = kept;
    }

    pub fn uffd_register<M: GuestMemory>(
        &mut self,
        mem: &mut M,
        uffd: Arc<UserfaultFd>,
        start: u64,
        len: u64,
        mode: u64,
    ) -> Result<u64, i32> {
        if (start & 0xFFF) != 0 || len == 0 || (len & 0xFFF) != 0 {
            return Err(EINVAL);
        }
        let end = start.checked_add(len).ok_or(EINVAL)?;
        let valid_modes =
            UFFDIO_REGISTER_MODE_MISSING | UFFDIO_REGISTER_MODE_WP | UFFDIO_REGISTER_MODE_MINOR;
        if mode == 0 || (mode & !valid_modes) != 0 {
            return Err(EINVAL);
        }
        if !self.is_range_covered_by_vmas(start, end) {
            return Err(ENOMEM);
        }
        if (mode & UFFDIO_REGISTER_MODE_MINOR) != 0 {
            let mut p = start;
            while p < end {
                let Some((_, r)) = self.vma_region_covering(p) else {
                    return Err(ENOMEM);
                };
                if r.shared_backing.is_none() {
                    return Err(EINVAL);
                }
                p = p.saturating_add(PAGE_SIZE);
            }
        }
        // Replace any overlapping registration in [start, end).
        self.remove_uffd_regs_in_range(start, end, None, false);
        self.uffd_regs.push(UffdRegistration {
            start,
            end,
            mode,
            uffd,
        });
        let mut p = start;
        while p < end {
            if (mode & UFFDIO_REGISTER_MODE_MISSING) != 0 {
                let is_unpopulated = self.dontneed_pages.contains(&p)
                    || self.uffd_missing_pages.contains(&p)
                    || {
                        let mut page_buf = [0u8; PAGE_SIZE as usize];
                        match mem.read_bytes(p, &mut page_buf) {
                            Ok(()) => page_buf.iter().all(|&b| b == 0),
                            Err(_) => true,
                        }
                    };
                if is_unpopulated {
                    let _ = mem.unmap_pages(p, PAGE_SIZE);
                    self.uffd_missing_pages.insert(p);
                }
            }
            if (mode & UFFDIO_REGISTER_MODE_MINOR) != 0 && self.dontneed_pages.contains(&p) {
                let _ = mem.unmap_pages(p, PAGE_SIZE);
                self.uffd_minor_pages.insert(p);
            }
            p = p.saturating_add(PAGE_SIZE);
        }
        Ok(UFFD_API_RANGE_IOCTLS)
    }

    pub fn uffd_unregister<M: GuestMemory>(
        &mut self,
        mem: &mut M,
        uffd: &Arc<UserfaultFd>,
        start: u64,
        len: u64,
    ) -> Result<(), i32> {
        if (start & 0xFFF) != 0 || len == 0 || (len & 0xFFF) != 0 {
            return Err(EINVAL);
        }
        let end = start.checked_add(len).ok_or(EINVAL)?;
        if !self.is_range_covered_by_vmas(start, end) {
            return Err(ENOMEM);
        }
        self.remove_uffd_regs_in_range(start, end, Some(uffd), false);
        let mut p = start;
        while p < end {
            let perms = self
                .vma_region_covering(p)
                .map(|(_, r)| r.perms)
                .unwrap_or(PagePerms::USER_RW);
            let was_missing = self.uffd_missing_pages.remove(&p);
            let was_minor = self.uffd_minor_pages.remove(&p);
            let was_wp = self.uffd_wp_pages.remove(&p);
            if was_missing {
                let _ = mem.map_pages(p, PAGE_SIZE, PagePerms::USER_RW);
                let _ = mem.zero_bytes(p, PAGE_SIZE as usize);
                if perms != PagePerms::USER_RW {
                    let _ = mem.map_pages(p, PAGE_SIZE, perms);
                }
            } else if was_minor {
                let _ = self.remap_shared_minor_page(mem, p, perms);
            } else if was_wp {
                let _ = mem.map_pages(p, PAGE_SIZE, perms);
            }
            p = p.saturating_add(PAGE_SIZE);
        }
        uffd.wake_range(start, end, false);
        Ok(())
    }

    fn remap_shared_minor_page<M: GuestMemory>(
        &self,
        mem: &mut M,
        page_va: u64,
        final_perms: PagePerms,
    ) -> Result<(), i32> {
        let Some((vma_start, r)) = self.vma_region_covering(page_va) else {
            return Err(ENOMEM);
        };
        let Some(ref sb) = r.shared_backing else {
            return Err(EINVAL);
        };
        let rel = page_va.saturating_sub(vma_start);
        let foff = sb.file_offset.saturating_add(rel);
        if sb.host_direct_mmap
            && mem
                .map_shared_file(page_va, PAGE_SIZE, sb.file.as_raw_fd(), foff, sb.writable)
                .unwrap_or(false)
        {
            mem.map_pages(page_va, PAGE_SIZE, final_perms)
                .map_err(|_| ENOMEM)?;
            return Ok(());
        }
        let mut buf = [0u8; PAGE_SIZE as usize];
        let _ = sb.file.read_at(&mut buf, foff);
        mem.map_pages(page_va, PAGE_SIZE, PagePerms::USER_RW)
            .map_err(|_| ENOMEM)?;
        mem.write_bytes(page_va, &buf).map_err(|_| EFAULT)?;
        if final_perms != PagePerms::USER_RW {
            mem.map_pages(page_va, PAGE_SIZE, final_perms)
                .map_err(|_| ENOMEM)?;
        }
        Ok(())
    }

    fn is_range_uffd_registered(&self, uffd: &Arc<UserfaultFd>, start: u64, end: u64, required_mode: u64) -> bool {
        let mut cur = start;
        while cur < end {
            let mut next_cur = cur;
            for reg in &self.uffd_regs {
                if Arc::ptr_eq(&reg.uffd, uffd)
                    && !reg.uffd.is_closed()
                    && (required_mode == 0 || (reg.mode & required_mode) != 0)
                    && reg.start <= cur
                    && reg.end > cur
                {
                    next_cur = next_cur.max(reg.end.min(end));
                }
            }
            if next_cur <= cur {
                return false;
            }
            cur = next_cur;
        }
        true
    }

    pub fn uffd_copy<M: GuestMemory>(
        &mut self,
        mem: &mut M,
        uffd: &Arc<UserfaultFd>,
        dst: u64,
        src: u64,
        len: u64,
        mode: u64,
    ) -> Result<i64, i32> {
        const MAX_UFFD_OP_BYTES: u64 = 64 * 1024 * 1024;
        if (dst & 0xFFF) != 0 || len == 0 || (len & 0xFFF) != 0 {
            return Err(EINVAL);
        }
        if (mode & !(UFFDIO_COPY_MODE_DONTWAKE | UFFDIO_COPY_MODE_WP)) != 0 {
            return Err(EINVAL);
        }
        let end = dst.checked_add(len).ok_or(EINVAL)?;
        if src.checked_add(len).is_none() {
            return Err(EINVAL);
        }
        if !self.is_range_covered_by_vmas(dst, end) {
            return Err(ENOMEM);
        }
        if !self.is_range_uffd_registered(uffd, dst, end, 0) {
            return Err(ENOENT);
        }
        if len > MAX_UFFD_OP_BYTES {
            return Err(ENOMEM);
        }
        let mut buf = vec![0u8; len as usize];
        mem.read_bytes(src, &mut buf).map_err(|_| EFAULT)?;
        let set_wp = (mode & UFFDIO_COPY_MODE_WP) != 0;
        let mut offset = 0usize;
        let mut p = dst;
        while p < end {
            let vma_perms = self
                .vma_region_covering(p)
                .map(|(_, r)| r.perms)
                .unwrap_or(PagePerms::USER_RW);
            mem.map_pages(p, PAGE_SIZE, PagePerms::USER_RW)
                .map_err(|_| ENOMEM)?;
            mem.write_bytes(p, &buf[offset..offset + PAGE_SIZE as usize])
                .map_err(|_| EFAULT)?;
            let final_perms = if set_wp {
                self.uffd_wp_pages.insert(p);
                PagePerms::USER_RO
            } else {
                self.uffd_wp_pages.remove(&p);
                vma_perms
            };
            if final_perms != PagePerms::USER_RW {
                mem.map_pages(p, PAGE_SIZE, final_perms)
                    .map_err(|_| ENOMEM)?;
            }
            self.uffd_missing_pages.remove(&p);
            self.uffd_minor_pages.remove(&p);
            self.dontneed_pages.remove(&p);
            self.poisoned_pages.remove(&p);
            offset += PAGE_SIZE as usize;
            p = p.saturating_add(PAGE_SIZE);
        }
        if (mode & UFFDIO_COPY_MODE_DONTWAKE) == 0 {
            uffd.wake_range(dst, end, false);
        }
        Ok(len as i64)
    }

    pub fn uffd_zeropage<M: GuestMemory>(
        &mut self,
        mem: &mut M,
        uffd: &Arc<UserfaultFd>,
        start: u64,
        len: u64,
        mode: u64,
    ) -> Result<i64, i32> {
        const MAX_UFFD_OP_BYTES: u64 = 64 * 1024 * 1024;
        if (start & 0xFFF) != 0 || len == 0 || (len & 0xFFF) != 0 {
            return Err(EINVAL);
        }
        if (mode & !UFFDIO_ZEROPAGE_MODE_DONTWAKE) != 0 {
            return Err(EINVAL);
        }
        let end = start.checked_add(len).ok_or(EINVAL)?;
        if !self.is_range_covered_by_vmas(start, end) {
            return Err(ENOMEM);
        }
        if !self.is_range_uffd_registered(uffd, start, end, 0) {
            return Err(ENOENT);
        }
        if len > MAX_UFFD_OP_BYTES {
            return Err(ENOMEM);
        }
        let mut p = start;
        while p < end {
            let vma_perms = self
                .vma_region_covering(p)
                .map(|(_, r)| r.perms)
                .unwrap_or(PagePerms::USER_RW);
            mem.map_pages(p, PAGE_SIZE, PagePerms::USER_RW)
                .map_err(|_| ENOMEM)?;
            mem.zero_bytes(p, PAGE_SIZE as usize).map_err(|_| EFAULT)?;
            if vma_perms != PagePerms::USER_RW {
                mem.map_pages(p, PAGE_SIZE, vma_perms).map_err(|_| ENOMEM)?;
            }
            self.uffd_missing_pages.remove(&p);
            self.uffd_minor_pages.remove(&p);
            self.uffd_wp_pages.remove(&p);
            self.dontneed_pages.remove(&p);
            self.poisoned_pages.remove(&p);
            p = p.saturating_add(PAGE_SIZE);
        }
        if (mode & UFFDIO_ZEROPAGE_MODE_DONTWAKE) == 0 {
            uffd.wake_range(start, end, false);
        }
        Ok(len as i64)
    }

    pub fn uffd_move<M: GuestMemory>(
        &mut self,
        mem: &mut M,
        uffd: &Arc<UserfaultFd>,
        dst: u64,
        src: u64,
        len: u64,
        mode: u64,
    ) -> Result<i64, i32> {
        const MAX_UFFD_OP_BYTES: u64 = 64 * 1024 * 1024;
        if (dst & 0xFFF) != 0 || (src & 0xFFF) != 0 || len == 0 || (len & 0xFFF) != 0 {
            return Err(EINVAL);
        }
        if (mode & !(UFFDIO_MOVE_MODE_DONTWAKE | UFFDIO_MOVE_MODE_ALLOW_SRC_HOLES)) != 0 {
            return Err(EINVAL);
        }
        let dst_end = dst.checked_add(len).ok_or(EINVAL)?;
        let src_end = src.checked_add(len).ok_or(EINVAL)?;
        if !self.is_range_covered_by_vmas(dst, dst_end)
            || !self.is_range_covered_by_vmas(src, src_end)
        {
            return Err(ENOMEM);
        }
        if !self.is_range_uffd_registered(uffd, dst, dst_end, 0) {
            return Err(ENOENT);
        }
        if len > MAX_UFFD_OP_BYTES {
            return Err(ENOMEM);
        }
        let mut buf = vec![0u8; len as usize];
        mem.read_bytes(src, &mut buf).map_err(|_| EFAULT)?;
        let mut offset = 0usize;
        let mut p_dst = dst;
        let mut p_src = src;
        while p_dst < dst_end {
            let vma_perms = self
                .vma_region_covering(p_dst)
                .map(|(_, r)| r.perms)
                .unwrap_or(PagePerms::USER_RW);
            mem.map_pages(p_dst, PAGE_SIZE, PagePerms::USER_RW)
                .map_err(|_| ENOMEM)?;
            mem.write_bytes(p_dst, &buf[offset..offset + PAGE_SIZE as usize])
                .map_err(|_| EFAULT)?;
            if vma_perms != PagePerms::USER_RW {
                mem.map_pages(p_dst, PAGE_SIZE, vma_perms)
                    .map_err(|_| ENOMEM)?;
            }
            self.uffd_missing_pages.remove(&p_dst);
            self.uffd_minor_pages.remove(&p_dst);
            self.uffd_wp_pages.remove(&p_dst);
            self.dontneed_pages.remove(&p_dst);
            self.poisoned_pages.remove(&p_dst);

            // Clear moved source page to zero.
            let src_perms = self
                .vma_region_covering(p_src)
                .map(|(_, r)| r.perms)
                .unwrap_or(PagePerms::USER_RW);
            if src_perms.write {
                let _ = mem.zero_bytes(p_src, PAGE_SIZE as usize);
            }
            self.dontneed_pages.insert(p_src);

            offset += PAGE_SIZE as usize;
            p_dst = p_dst.saturating_add(PAGE_SIZE);
            p_src = p_src.saturating_add(PAGE_SIZE);
        }
        if (mode & UFFDIO_MOVE_MODE_DONTWAKE) == 0 {
            uffd.wake_range(dst, dst_end, false);
        }
        Ok(len as i64)
    }

    pub fn uffd_writeprotect<M: GuestMemory>(
        &mut self,
        mem: &mut M,
        uffd: &Arc<UserfaultFd>,
        start: u64,
        len: u64,
        mode: u64,
    ) -> Result<(), i32> {
        if (start & 0xFFF) != 0 || len == 0 || (len & 0xFFF) != 0 {
            return Err(EINVAL);
        }
        if (mode & !(UFFDIO_WRITEPROTECT_MODE_WP | UFFDIO_WRITEPROTECT_MODE_DONTWAKE)) != 0 {
            return Err(EINVAL);
        }
        let end = start.checked_add(len).ok_or(EINVAL)?;
        if !self.is_range_covered_by_vmas(start, end) {
            return Err(ENOMEM);
        }
        if !self.is_range_uffd_registered(uffd, start, end, UFFDIO_REGISTER_MODE_WP) {
            return Err(ENOENT);
        }
        let enable_wp = (mode & UFFDIO_WRITEPROTECT_MODE_WP) != 0;
        let mut p = start;
        while p < end {
            let vma_perms = self
                .vma_region_covering(p)
                .map(|(_, r)| r.perms)
                .unwrap_or(PagePerms::USER_RW);
            if enable_wp {
                self.uffd_wp_pages.insert(p);
                if !self.uffd_missing_pages.contains(&p) && !self.uffd_minor_pages.contains(&p) {
                    let ro = PagePerms {
                        read: vma_perms.read,
                        write: false,
                        exec: vma_perms.exec,
                        user: vma_perms.user,
                    };
                    let _ = mem.map_pages(p, PAGE_SIZE, ro);
                }
            } else {
                self.uffd_wp_pages.remove(&p);
                if !self.uffd_missing_pages.contains(&p) && !self.uffd_minor_pages.contains(&p) {
                    let _ = mem.map_pages(p, PAGE_SIZE, vma_perms);
                }
            }
            p = p.saturating_add(PAGE_SIZE);
        }
        if !enable_wp && (mode & UFFDIO_WRITEPROTECT_MODE_DONTWAKE) == 0 {
            uffd.wake_range(start, end, false);
        }
        Ok(())
    }

    pub fn uffd_continue<M: GuestMemory>(
        &mut self,
        mem: &mut M,
        uffd: &Arc<UserfaultFd>,
        start: u64,
        len: u64,
        mode: u64,
    ) -> Result<i64, i32> {
        const MAX_UFFD_OP_BYTES: u64 = 64 * 1024 * 1024;
        if (start & 0xFFF) != 0 || len == 0 || (len & 0xFFF) != 0 {
            return Err(EINVAL);
        }
        if (mode & !(UFFDIO_CONTINUE_MODE_DONTWAKE | UFFDIO_CONTINUE_MODE_WP)) != 0 {
            return Err(EINVAL);
        }
        let end = start.checked_add(len).ok_or(EINVAL)?;
        if !self.is_range_covered_by_vmas(start, end) {
            return Err(ENOMEM);
        }
        if !self.is_range_uffd_registered(uffd, start, end, UFFDIO_REGISTER_MODE_MINOR) {
            return Err(ENOENT);
        }
        if len > MAX_UFFD_OP_BYTES {
            return Err(ENOMEM);
        }
        let set_wp = (mode & UFFDIO_CONTINUE_MODE_WP) != 0;
        let mut p = start;
        while p < end {
            let vma_perms = self
                .vma_region_covering(p)
                .map(|(_, r)| r.perms)
                .unwrap_or(PagePerms::USER_RW);
            let final_perms = if set_wp {
                PagePerms::USER_RO
            } else {
                vma_perms
            };
            self.remap_shared_minor_page(mem, p, final_perms)?;
            if set_wp {
                self.uffd_wp_pages.insert(p);
            } else {
                self.uffd_wp_pages.remove(&p);
            }
            self.uffd_minor_pages.remove(&p);
            self.uffd_missing_pages.remove(&p);
            self.dontneed_pages.remove(&p);
            self.poisoned_pages.remove(&p);
            p = p.saturating_add(PAGE_SIZE);
        }
        if (mode & UFFDIO_CONTINUE_MODE_DONTWAKE) == 0 {
            uffd.wake_range(start, end, false);
        }
        Ok(len as i64)
    }

    pub fn uffd_poison<M: GuestMemory>(
        &mut self,
        mem: &mut M,
        uffd: &Arc<UserfaultFd>,
        start: u64,
        len: u64,
        mode: u64,
    ) -> Result<i64, i32> {
        const MAX_UFFD_OP_BYTES: u64 = 64 * 1024 * 1024;
        if (start & 0xFFF) != 0 || len == 0 || (len & 0xFFF) != 0 {
            return Err(EINVAL);
        }
        if (mode & !UFFDIO_POISON_MODE_DONTWAKE) != 0 {
            return Err(EINVAL);
        }
        let end = start.checked_add(len).ok_or(EINVAL)?;
        if !self.is_range_covered_by_vmas(start, end) {
            return Err(ENOMEM);
        }
        if !self.is_range_uffd_registered(uffd, start, end, 0) {
            return Err(ENOENT);
        }
        if len > MAX_UFFD_OP_BYTES {
            return Err(ENOMEM);
        }
        let mut p = start;
        while p < end {
            self.poisoned_pages.insert(p);
            self.uffd_missing_pages.remove(&p);
            self.uffd_minor_pages.remove(&p);
            self.uffd_wp_pages.remove(&p);
            let _ = mem.unmap_pages(p, PAGE_SIZE);
            p = p.saturating_add(PAGE_SIZE);
        }
        if (mode & UFFDIO_POISON_MODE_DONTWAKE) == 0 {
            uffd.wake_range(start, end, true);
        }
        Ok(len as i64)
    }

    pub fn lookup_uffd_fault(&self, cr2: u64, error_code: u64) -> Option<(Arc<UserfaultFd>, u64, u64)> {
        let page_va = cr2 & !(PAGE_SIZE - 1);
        let is_present = (error_code & 1) != 0;
        let is_write = (error_code & 2) != 0;
        for reg in &self.uffd_regs {
            if reg.uffd.is_closed() || page_va < reg.start || page_va >= reg.end {
                continue;
            }
            if !is_present
                && (reg.mode & UFFDIO_REGISTER_MODE_MISSING) != 0
                && self.uffd_missing_pages.contains(&page_va)
            {
                let flags = if is_write {
                    UFFD_PAGEFAULT_FLAG_WRITE
                } else {
                    0
                };
                return Some((Arc::clone(&reg.uffd), page_va, flags));
            }
            if !is_present
                && (reg.mode & UFFDIO_REGISTER_MODE_MINOR) != 0
                && self.uffd_minor_pages.contains(&page_va)
            {
                let mut flags = UFFD_PAGEFAULT_FLAG_MINOR;
                if is_write {
                    flags |= UFFD_PAGEFAULT_FLAG_WRITE;
                }
                return Some((Arc::clone(&reg.uffd), page_va, flags));
            }
            if is_present
                && is_write
                && (reg.mode & UFFDIO_REGISTER_MODE_WP) != 0
                && self.uffd_wp_pages.contains(&page_va)
            {
                return Some((
                    Arc::clone(&reg.uffd),
                    page_va,
                    UFFD_PAGEFAULT_FLAG_WRITE | UFFD_PAGEFAULT_FLAG_WP,
                ));
            }
        }
        None
    }

    fn add_dontdump_range(&mut self, start: u64, end: u64) {
        if start >= end {
            return;
        }
        let mut new_start = start;
        let mut new_end = end;
        let overlapping: Vec<(u64, u64)> = self
            .dontdump_ranges
            .iter()
            .filter(|&(&s, &e)| e >= start && s <= end)
            .map(|(&s, &e)| (s, e))
            .collect();
        for (s, e) in overlapping {
            self.dontdump_ranges.remove(&s);
            new_start = new_start.min(s);
            new_end = new_end.max(e);
        }
        self.dontdump_ranges.insert(new_start, new_end);
    }

    fn remove_dontdump_range(&mut self, start: u64, end: u64) {
        if start >= end {
            return;
        }
        let overlapping: Vec<(u64, u64)> = self
            .dontdump_ranges
            .iter()
            .filter(|&(&s, &e)| e > start && s < end)
            .map(|(&s, &e)| (s, e))
            .collect();
        for (s, e) in overlapping {
            self.dontdump_ranges.remove(&s);
            if s < start {
                self.dontdump_ranges.insert(s, start);
            }
            if e > end {
                self.dontdump_ranges.insert(end, e);
            }
        }
    }

    /// Return dumpable readable VMA sub-ranges `(start, len)` excluding `MADV_DONTDUMP`
    /// regions, `needs_zero` reservations, and `[vvar]`/`[vdso]`, with writable/anonymous
    /// VMAs ordered first so core-size limits always retain heap/stack/anonymous data.
    pub fn collect_dumpable_ranges(&self) -> Vec<(u64, u64)> {
        let mut anon_rw = Vec::new();
        let mut other = Vec::new();
        for (&vma_start, r) in &self.vmas {
            if !r.perms.read || r.needs_zero || r.len == 0 {
                continue;
            }
            if r.label == "[vvar]" || r.label == "[vdso]" {
                continue;
            }
            let vma_end = vma_start.saturating_add(r.len);
            let mut cur = vma_start;
            let dst = if r.perms.write { &mut anon_rw } else { &mut other };
            for (&ds, &de) in &self.dontdump_ranges {
                if de <= cur {
                    continue;
                }
                if ds >= vma_end {
                    break;
                }
                if ds > cur {
                    dst.push((cur, ds - cur));
                }
                cur = cur.max(de.min(vma_end));
                if cur >= vma_end {
                    break;
                }
            }
            if cur < vma_end {
                dst.push((cur, vma_end - cur));
            }
        }
        anon_rw.extend(other);
        anon_rw
    }

    fn clear_vma_range(&mut self, start: u64, len: u64) {
        let end = start.saturating_add(len);
        self.remove_dontdump_range(start, end);
        self.poisoned_pages.retain(|&p| p < start || p >= end);
        self.uffd_missing_pages.retain(|&p| p < start || p >= end);
        self.uffd_minor_pages.retain(|&p| p < start || p >= end);
        self.uffd_wp_pages.retain(|&p| p < start || p >= end);
        self.remove_uffd_regs_in_range(start, end, None, true);
        self.drop_committed_wx_range(start, end);
        let keys = self.overlapping_keys(start, end);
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
                let prefix_backing = r.shared_backing.as_ref().and_then(|sb| sb.subslice(0, prefix_len));
                self.vmas.insert(
                    s,
                    VmaRegion {
                        len: prefix_len,
                        perms: r.perms,
                        label: r.label.clone(),
                        shared_backing: prefix_backing,
                        needs_zero: r.needs_zero,
                        wx_jit_dual: r.wx_jit_dual,
                        wx_jit_prot: r.wx_jit_prot,
                        wipe_on_fork: r.wipe_on_fork,
                        growsdown: r.growsdown,
                    },
                );
            }
            if e > end {
                let delta = end - s;
                let suffix_backing = r
                    .shared_backing
                    .as_ref()
                    .and_then(|sb| sb.subslice(delta, u64::MAX));
                self.vmas.insert(
                    end,
                    VmaRegion {
                        len: e - end,
                        perms: r.perms,
                        label: r.label,
                        shared_backing: suffix_backing,
                        needs_zero: r.needs_zero,
                        wx_jit_dual: r.wx_jit_dual,
                        wx_jit_prot: r.wx_jit_prot,
                        wipe_on_fork: r.wipe_on_fork,
                        growsdown: r.growsdown,
                    },
                );
            }
        }
    }

    fn update_vma_perms(
        &mut self,
        start: u64,
        len: u64,
        perms: PagePerms,
        clear_needs_zero: bool,
        wx_jit_dual: bool,
        wx_jit_prot: u32,
    ) {
        let end = start.saturating_add(len);
        let keys = self.overlapping_keys(start, end);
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
                let prefix_backing = r.shared_backing.as_ref().and_then(|sb| sb.subslice(0, prefix_len));
                self.vmas.insert(
                    s,
                    VmaRegion {
                        len: prefix_len,
                        perms: r.perms,
                        label: r.label.clone(),
                        shared_backing: prefix_backing,
                        needs_zero: r.needs_zero,
                        wx_jit_dual: r.wx_jit_dual,
                        wx_jit_prot: r.wx_jit_prot,
                        wipe_on_fork: r.wipe_on_fork,
                        growsdown: r.growsdown,
                    },
                );
            }
            let mid_start = s.max(start);
            let mid_end = e.min(end);
            let mid_delta = mid_start - s;
            let mid_len = mid_end - mid_start;
            let mid_backing = r
                .shared_backing
                .as_ref()
                .and_then(|sb| sb.subslice(mid_delta, mid_len));
            self.vmas.insert(
                mid_start,
                VmaRegion {
                    len: mid_len,
                    perms,
                    label: r.label.clone(),
                    shared_backing: mid_backing,
                    needs_zero: if clear_needs_zero { false } else { r.needs_zero },
                    wx_jit_dual,
                    wx_jit_prot,
                    wipe_on_fork: r.wipe_on_fork,
                    growsdown: r.growsdown,
                },
            );
            if e > end {
                let delta = end - s;
                let suffix_backing = r
                    .shared_backing
                    .as_ref()
                    .and_then(|sb| sb.subslice(delta, u64::MAX));
                self.vmas.insert(
                    end,
                    VmaRegion {
                        len: e - end,
                        perms: r.perms,
                        label: r.label,
                        shared_backing: suffix_backing,
                        needs_zero: r.needs_zero,
                        wx_jit_dual: r.wx_jit_dual,
                        wx_jit_prot: r.wx_jit_prot,
                        wipe_on_fork: r.wipe_on_fork,
                        growsdown: r.growsdown,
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
                    needs_zero: false,
                    wx_jit_dual,
                    wx_jit_prot,
                    wipe_on_fork: false,
                    growsdown: false,
                },
            );
        }
        self.coalesce_around(start, end);
    }
}

/// Thread-safe shared wrapper around `MemoryManager` so `clone(CLONE_VM | CLONE_THREAD)`
/// guest threads share a single synchronized VMA table and `brk`/`mmap` allocator.
#[derive(Debug, Clone)]
pub struct SharedMemoryManager {
    inner: Arc<Mutex<MemoryManager>>,
    has_buffered_shared: Arc<AtomicBool>,
}

impl SharedMemoryManager {
    pub fn new(brk_start: u64, mmap_top: u64) -> Self {
        Self {
            inner: Arc::new(Mutex::new(MemoryManager::new(brk_start, mmap_top))),
            has_buffered_shared: Arc::new(AtomicBool::new(false)),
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
            has_buffered_shared: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn set_max_map_count_shared(&self, shared: Arc<AtomicU32>) {
        self.inner.lock().unwrap().set_max_map_count_shared(shared);
    }

    /// Replace the inner VMA table in place (used by `execve` so background RPC
    /// observers holding a cloned `SharedMemoryManager` see the new address space).
    pub fn reset_with_initial_mappings(
        &self,
        brk_start: u64,
        mmap_top: u64,
        initial: &[InitialMapping],
    ) {
        let mut g = self.inner.lock().unwrap();
        let shared_max_map = Arc::clone(&g.max_map_count);
        let mut fresh = MemoryManager::with_initial_mappings(brk_start, mmap_top, initial);
        fresh.set_max_map_count_shared(shared_max_map);
        *g = fresh;
        self.has_buffered_shared.store(false, Ordering::Release);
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
        let mut g = self.inner.lock().unwrap();
        let ret = g.mmap_with_backing(
            mem,
            addr_hint,
            len,
            prot,
            flags,
            initial_data,
            label,
            shared_backing,
        );
        self.has_buffered_shared
            .store(g.has_buffered_shared_mappings(), Ordering::Release);
        ret
    }

    pub fn munmap<M: GuestMemory>(&self, mem: &mut M, addr: u64, len: u64) -> i64 {
        let mut g = self.inner.lock().unwrap();
        let ret = g.munmap(mem, addr, len);
        if self.has_buffered_shared.load(Ordering::Relaxed) {
            self.has_buffered_shared
                .store(g.has_buffered_shared_mappings(), Ordering::Release);
        }
        ret
    }

    pub fn msync<M: GuestMemory>(&self, mem: &M, addr: u64, len: u64, flags: u32) -> i64 {
        self.inner.lock().unwrap().msync(mem, addr, len, flags)
    }

    pub fn mincore<M: GuestMemory>(
        &self,
        mem: &mut M,
        addr: u64,
        len: u64,
        vec_addr: u64,
    ) -> i64 {
        self.inner.lock().unwrap().mincore(mem, addr, len, vec_addr)
    }

    pub fn mlock(&self, addr: u64, len: u64, lock: bool) -> i64 {
        self.inner.lock().unwrap().mlock(addr, len, lock)
    }

    pub fn mlock_with_limit(
        &self,
        addr: u64,
        len: u64,
        lock: bool,
        rlim_memlock: u64,
        has_cap_ipc_lock: bool,
    ) -> i64 {
        self.inner
            .lock()
            .unwrap()
            .mlock_with_limit(addr, len, lock, rlim_memlock, has_cap_ipc_lock)
    }

    pub fn mlockall(&self, flags: i32) -> i64 {
        self.inner.lock().unwrap().mlockall(flags)
    }

    pub fn mlockall_with_limit(
        &self,
        flags: i32,
        rlim_memlock: u64,
        has_cap_ipc_lock: bool,
    ) -> i64 {
        self.inner
            .lock()
            .unwrap()
            .mlockall_with_limit(flags, rlim_memlock, has_cap_ipc_lock)
    }

    pub fn munlockall(&self) -> i64 {
        self.inner.lock().unwrap().munlockall()
    }

    pub fn is_range_readable(&self, addr: u64, len: u64) -> bool {
        self.inner.lock().unwrap().is_range_readable(addr, len)
    }

    pub fn is_range_writable(&self, addr: u64, len: u64) -> bool {
        self.inner.lock().unwrap().is_range_writable(addr, len)
    }

    pub fn flush_all_shared<M: GuestMemory>(&self, mem: &M) {
        self.inner.lock().unwrap().flush_all_shared(mem);
    }

    pub fn has_shared_mappings(&self) -> bool {
        self.inner.lock().unwrap().has_shared_mappings()
    }

    /// Lock-free O(1) check for non-host-direct `MAP_SHARED` file mappings that
    /// require explicit flush/refresh around `fcntl`/`flock`/`close`/`fsync`/`sendmsg`.
    /// Always `false` on KVM and DarwinUserX86 host-direct `MAP_SHARED` mappings.
    #[inline]
    pub fn has_buffered_shared_mappings(&self) -> bool {
        self.has_buffered_shared.load(Ordering::Acquire)
    }

    pub fn is_shared_file_past_eof(&self, addr: u64, len: u64) -> bool {
        self.inner.lock().unwrap().is_shared_file_past_eof(addr, len)
    }

    pub fn is_poisoned_page(&self, addr: u64) -> bool {
        self.inner.lock().unwrap().is_poisoned_page(addr)
    }

    pub fn has_writable_shared_memfd(&self, seals: &Arc<Mutex<u32>>) -> bool {
        self.inner.lock().unwrap().has_writable_shared_memfd(seals)
    }

    pub fn flush_shared_for_path<M: GuestMemory>(&self, mem: &M, host_path: &Path) {
        self.inner
            .lock()
            .unwrap()
            .flush_shared_for_path(mem, host_path);
    }

    pub fn refresh_shared_for_path<M: GuestMemory>(&self, mem: &mut M, host_path: &Path) {
        self.inner
            .lock()
            .unwrap()
            .refresh_shared_for_path(mem, host_path);
    }

    pub fn wipe_on_fork_mappings<M: GuestMemory>(&self, mem: &mut M) {
        let mut g = self.inner.lock().unwrap();
        g.wipe_on_fork_mappings(mem);
    }

    pub fn rebind_shared_mappings<M: GuestMemory>(&self, mem: &mut M) {
        let mut g = self.inner.lock().unwrap();
        g.rebind_shared_mappings(mem);
        self.has_buffered_shared
            .store(g.has_buffered_shared_mappings(), Ordering::Release);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn mmap_private_readonly_file<M: GuestMemory>(
        &self,
        mem: &mut M,
        addr_hint: u64,
        len: u64,
        prot: u32,
        flags: u32,
        raw_fd: i32,
        file_offset: u64,
        file_len: u64,
        tail_bytes: &[u8],
        label: Option<&str>,
    ) -> Option<i64> {
        self.inner.lock().unwrap().mmap_private_readonly_file(
            mem,
            addr_hint,
            len,
            prot,
            flags,
            raw_fd,
            file_offset,
            file_len,
            tail_bytes,
            label,
        )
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
        let mut g = self.inner.lock().unwrap();
        let ret = g.mremap(mem, old_addr, old_size, new_size, flags, new_addr);
        if self.has_buffered_shared.load(Ordering::Relaxed) {
            self.has_buffered_shared
                .store(g.has_buffered_shared_mappings(), Ordering::Release);
        }
        ret
    }

    pub fn mprotect<M: GuestMemory>(&self, mem: &mut M, addr: u64, len: u64, prot: u32) -> i64 {
        self.inner.lock().unwrap().mprotect(mem, addr, len, prot)
    }

    pub fn madvise<M: GuestMemory>(&self, mem: &mut M, addr: u64, len: u64, advice: i32) -> i64 {
        self.inner.lock().unwrap().madvise(mem, addr, len, advice)
    }

    pub fn collect_dumpable_ranges(&self) -> Vec<(u64, u64)> {
        self.inner.lock().unwrap().collect_dumpable_ranges()
    }

    pub fn mseal(&self, addr: u64, len: u64, flags: u64) -> i64 {
        self.inner.lock().unwrap().mseal(addr, len, flags)
    }

    pub fn procmap_query(
        &self,
        query_addr: u64,
        query_flags: u64,
    ) -> Option<(u64, u64, u64, u64, String)> {
        self.inner
            .lock()
            .unwrap()
            .procmap_query(query_addr, query_flags)
    }

    pub fn render_proc_maps(&self) -> String {
        self.inner.lock().unwrap().render_proc_maps()
    }

    pub fn render_proc_smaps(&self) -> String {
        self.inner.lock().unwrap().render_proc_smaps()
    }

    pub fn total_mapped_kb(&self) -> u64 {
        self.inner.lock().unwrap().total_mapped_kb()
    }

    pub fn locked_kb(&self) -> u64 {
        self.inner.lock().unwrap().locked_kb()
    }

    pub fn set_rlimit_as(&self, limit: u64) {
        self.inner.lock().unwrap().set_rlimit_as(limit);
    }

    pub fn set_rlimit_data(&self, limit: u64) {
        self.inner.lock().unwrap().set_rlimit_data(limit);
    }

    pub fn set_allow_jit_wx(&self, allow: bool) {
        self.inner.lock().unwrap().set_allow_jit_wx(allow);
    }

    pub fn handle_wx_page_fault<M: GuestMemory>(
        &self,
        mem: &mut M,
        cr2: u64,
        error_code: u64,
    ) -> bool {
        self.inner
            .lock()
            .unwrap()
            .handle_wx_page_fault(mem, cr2, error_code)
    }

    pub fn handle_shared_file_fault<M: GuestMemory>(
        &self,
        mem: &mut M,
        cr2: u64,
        error_code: u64,
    ) -> bool {
        self.inner
            .lock()
            .unwrap()
            .handle_shared_file_fault(mem, cr2, error_code)
    }

    pub fn handle_growsdown_fault<M: GuestMemory>(
        &self,
        mem: &mut M,
        fault_addr: u64,
        rlimit_stack: u64,
    ) -> bool {
        self.inner
            .lock()
            .unwrap()
            .handle_growsdown_fault(mem, fault_addr, rlimit_stack)
    }

    pub fn lookup_uffd_fault(&self, cr2: u64, error_code: u64) -> Option<(Arc<UserfaultFd>, u64, u64)> {
        self.inner.lock().unwrap().lookup_uffd_fault(cr2, error_code)
    }

    pub fn uffd_register<M: GuestMemory>(
        &self,
        mem: &mut M,
        uffd: Arc<UserfaultFd>,
        start: u64,
        len: u64,
        mode: u64,
    ) -> Result<u64, i32> {
        self.inner
            .lock()
            .unwrap()
            .uffd_register(mem, uffd, start, len, mode)
    }

    pub fn uffd_unregister<M: GuestMemory>(
        &self,
        mem: &mut M,
        uffd: &Arc<UserfaultFd>,
        start: u64,
        len: u64,
    ) -> Result<(), i32> {
        self.inner
            .lock()
            .unwrap()
            .uffd_unregister(mem, uffd, start, len)
    }

    pub fn uffd_copy<M: GuestMemory>(
        &self,
        mem: &mut M,
        uffd: &Arc<UserfaultFd>,
        dst: u64,
        src: u64,
        len: u64,
        mode: u64,
    ) -> Result<i64, i32> {
        self.inner
            .lock()
            .unwrap()
            .uffd_copy(mem, uffd, dst, src, len, mode)
    }

    pub fn uffd_zeropage<M: GuestMemory>(
        &self,
        mem: &mut M,
        uffd: &Arc<UserfaultFd>,
        start: u64,
        len: u64,
        mode: u64,
    ) -> Result<i64, i32> {
        self.inner
            .lock()
            .unwrap()
            .uffd_zeropage(mem, uffd, start, len, mode)
    }

    pub fn uffd_move<M: GuestMemory>(
        &self,
        mem: &mut M,
        uffd: &Arc<UserfaultFd>,
        dst: u64,
        src: u64,
        len: u64,
        mode: u64,
    ) -> Result<i64, i32> {
        self.inner
            .lock()
            .unwrap()
            .uffd_move(mem, uffd, dst, src, len, mode)
    }

    pub fn uffd_writeprotect<M: GuestMemory>(
        &self,
        mem: &mut M,
        uffd: &Arc<UserfaultFd>,
        start: u64,
        len: u64,
        mode: u64,
    ) -> Result<(), i32> {
        self.inner
            .lock()
            .unwrap()
            .uffd_writeprotect(mem, uffd, start, len, mode)
    }

    pub fn uffd_continue<M: GuestMemory>(
        &self,
        mem: &mut M,
        uffd: &Arc<UserfaultFd>,
        start: u64,
        len: u64,
        mode: u64,
    ) -> Result<i64, i32> {
        self.inner
            .lock()
            .unwrap()
            .uffd_continue(mem, uffd, start, len, mode)
    }

    pub fn uffd_poison<M: GuestMemory>(
        &self,
        mem: &mut M,
        uffd: &Arc<UserfaultFd>,
        start: u64,
        len: u64,
        mode: u64,
    ) -> Result<i64, i32> {
        self.inner
            .lock()
            .unwrap()
            .uffd_poison(mem, uffd, start, len, mode)
    }

    pub fn mark_vma_growsdown(&self, start: u64) {
        if let Some(r) = self.inner.lock().unwrap().vmas.get_mut(&start) {
            r.growsdown = true;
        }
    }

    pub fn growsdown_starts(&self) -> Vec<u64> {
        self.inner
            .lock()
            .unwrap()
            .vmas
            .iter()
            .filter(|(_, r)| r.growsdown)
            .map(|(&s, _)| s)
            .collect()
    }

    /// Snapshot `(brk_start, brk_current, mmap_top, Vec<(start, len, perms, wipe_on_fork)>)`
    /// for cross-process Darwin `posix_spawn("--fork-child")` RAM reconstruction.
    pub fn snapshot_vmas(&self) -> (u64, u64, u64, Vec<(u64, u64, PagePerms, bool)>) {
        let g = self.inner.lock().unwrap();
        let vmas = g
            .vmas
            .iter()
            .map(|(&s, r)| (s, r.len, r.perms, r.wipe_on_fork))
            .collect();
        (g.brk_start, g.brk_current, g.mmap_top_limit, vmas)
    }

    /// Export all active `MAP_SHARED` file-backed VMAs along with their raw host FDs
    /// so cross-process Darwin `fork()` can re-overlay them via `MAP_SHARED` and preserve
    /// hardware coherence across parent/child processes (e.g. `LTP_IPC_PATH`, Wayland shm,
    /// SQLite WAL shm).
    #[allow(clippy::type_complexity)]
    pub fn export_shared_vmas(
        &self,
    ) -> (Vec<(u64, u64, PagePerms, u64, bool, String)>, Vec<i32>) {
        let g = self.inner.lock().unwrap();
        let mut specs = Vec::new();
        let mut raw_fds = Vec::new();
        for (&start, r) in &g.vmas {
            if let Some(ref sb) = r.shared_backing {
                specs.push((
                    start,
                    r.len,
                    r.perms,
                    sb.file_offset,
                    sb.writable,
                    sb.host_path.to_string_lossy().into_owned(),
                ));
                raw_fds.push(sb.file.as_raw_fd());
            }
        }
        (specs, raw_fds)
    }

    /// Re-attach a `MAP_SHARED` file backing onto an existing VMA inside a freshly
    /// bootstrapped Darwin fork child.
    #[allow(clippy::too_many_arguments)]
    pub fn attach_fork_shared_vma(
        &self,
        start: u64,
        len: u64,
        perms: PagePerms,
        file: Arc<File>,
        host_path: PathBuf,
        file_offset: u64,
        writable: bool,
        host_direct_mmap: bool,
    ) {
        let mut g = self.inner.lock().unwrap();
        let backing = SharedFileBacking {
            file,
            host_path,
            file_offset,
            mapped_len: len,
            writable,
            host_direct_mmap,
            memfd_seals: None,
            shm_removed: None,
            last_synced: Vec::new(),
        };
        if let Some(region) = g.vmas.get_mut(&start) {
            region.shared_backing = Some(backing);
        } else {
            g.vmas.insert(
                start,
                VmaRegion {
                    len,
                    perms,
                    label: "fork-shared".to_string(),
                    shared_backing: Some(backing),
                    needs_zero: false,
                    wx_jit_dual: false,
                    wx_jit_prot: 0,
                    wipe_on_fork: false,
                    growsdown: false,
                },
            );
        }
        if !host_direct_mmap {
            self.has_buffered_shared.store(true, Ordering::Release);
        }
    }

    /// Restore `brk_current` (and `brk_mapped_end`) inside a freshly bootstrapped fork child
    /// so the child's next `brk()` expansion never zeroes existing restored heap pages.
    pub fn set_brk_current(&self, brk_current: u64) {
        let mut g = self.inner.lock().unwrap();
        g.brk_current = brk_current;
        let mapped_end = page_up(brk_current).unwrap_or(brk_current).max(g.brk_start);
        let vma_end = g
            .vmas
            .get(&g.brk_start)
            .map(|r| g.brk_start.saturating_add(r.len))
            .unwrap_or(g.brk_start);
        g.brk_mapped_end = mapped_end.max(vma_end);
    }

    /// Pure-safe Linux `remap_file_pages(2)` emulation: maps `size` bytes at `addr`
    /// inside an existing `MAP_SHARED` file-backed VMA to file page offset `pgoff`.
    pub fn remap_file_pages<M: GuestMemory>(
        &self,
        mem: &mut M,
        addr: u64,
        size: u64,
        prot: u64,
        pgoff: u64,
        _flags: u64,
    ) -> i64 {
        if prot != 0 {
            return errno::neg(EINVAL);
        }
        if (addr & 4095) != 0 || (size & 4095) != 0 {
            return errno::neg(EINVAL);
        }
        let len = if size == 0 { 4096 } else { size };
        let Some(end) = addr.checked_add(len) else {
            return errno::neg(EINVAL);
        };
        let Some(new_file_off) = pgoff.checked_mul(4096) else {
            return errno::neg(EINVAL);
        };
        let mut g = self.inner.lock().unwrap();
        // Find the VMA covering [addr, end).
        let Some((&vma_start, vma_ref)) = g.vmas.range(..=addr).next_back() else {
            return errno::neg(EINVAL);
        };
        let vma_end = vma_start.saturating_add(vma_ref.len);
        if end > vma_end {
            return errno::neg(EINVAL);
        }
        let Some(ref sb) = vma_ref.shared_backing else {
            return errno::neg(EINVAL);
        };
        if let Some(ref removed) = sb.shm_removed {
            if removed.load(Ordering::Acquire) {
                return errno::neg(hypercage_abi::errno::EIDRM);
            }
        }
        // Fast path (`shmctl05`): no-op remap when `[addr, end)` is already backed
        // at the requested file offset with unchanged protections, avoiding host
        // `fstat`, VMA split/reinsert, and page remapping.
        if new_file_off == sb.file_offset.saturating_add(addr - vma_start)
            && new_file_off.saturating_add(len) <= sb.file_offset.saturating_add(sb.mapped_len)
        {
            return 0;
        }
        if let Ok(meta) = sb.file.metadata() {
            let file_pages = (meta.len().saturating_add(4095)) & !4095u64;
            if new_file_off.saturating_add(len) > file_pages {
                return errno::neg(EINVAL);
            }
        }
        let file = Arc::clone(&sb.file);
        let host_path = sb.host_path.clone();
        let writable = sb.writable;
        let memfd_seals = sb.memfd_seals.as_ref().map(Arc::clone);
        let shm_removed = sb.shm_removed.as_ref().map(Arc::clone);
        let perms = vma_ref.perms;
        let label = vma_ref.label.clone();

        // Flush existing dirty pages of the VMA before remapping this slice.
        if let Some(region) = g.vmas.get_mut(&vma_start) {
            flush_vma_region(mem, vma_start, region, vma_start, vma_end);
        }

        // Split the VMA into [vma_start, addr), [addr, end), [end, vma_end).
        let orig = g.vmas.remove(&vma_start).unwrap();
        if addr > vma_start {
            let left_len = addr - vma_start;
            let left_sb = orig
                .shared_backing
                .as_ref()
                .and_then(|s| s.subslice(0, left_len));
            g.vmas.insert(
                vma_start,
                VmaRegion {
                    len: left_len,
                    perms: orig.perms,
                    label: orig.label.clone(),
                    shared_backing: left_sb,
                    needs_zero: false,
                    wx_jit_dual: false,
                    wx_jit_prot: 0,
                    wipe_on_fork: orig.wipe_on_fork,
                    growsdown: orig.growsdown,
                },
            );
        }
        if end < vma_end {
            let right_off = end - vma_start;
            let right_len = vma_end - end;
            let right_sb = orig
                .shared_backing
                .as_ref()
                .and_then(|s| s.subslice(right_off, right_len));
            g.vmas.insert(
                end,
                VmaRegion {
                    len: right_len,
                    perms: orig.perms,
                    label: orig.label.clone(),
                    shared_backing: right_sb,
                    needs_zero: false,
                    wx_jit_dual: false,
                    wx_jit_prot: 0,
                    wipe_on_fork: orig.wipe_on_fork,
                    growsdown: orig.growsdown,
                },
            );
        }

        // Populate [addr, end) from the backing file at `new_file_off` (direct mmap if supported).
        let direct_ok = mem
            .map_shared_file(addr, len, file.as_raw_fd(), new_file_off, writable)
            .unwrap_or(false);
        if direct_ok {
            let _ = mem.map_pages(addr, len, perms);
        }
        let mut last_synced = Vec::new();
        if !direct_ok {
            let mut data = vec![0u8; len as usize];
            let mut got = 0usize;
            while got < data.len() {
                match file.read_at(&mut data[got..], new_file_off + got as u64) {
                    Ok(0) | Err(_) => break,
                    Ok(k) => got += k,
                }
            }
            if mem.write_bytes(addr, &data).is_err() {
                return errno::neg(EINVAL);
            }
            last_synced = data;
            self.has_buffered_shared.store(true, Ordering::Release);
        }
        g.vmas.insert(
            addr,
            VmaRegion {
                len,
                perms,
                label,
                shared_backing: Some(SharedFileBacking {
                    file,
                    host_path,
                    file_offset: new_file_off,
                    mapped_len: len,
                    writable,
                    host_direct_mmap: direct_ok,
                    memfd_seals,
                    shm_removed,
                    last_synced,
                }),
                needs_zero: false,
                wx_jit_dual: false,
                wx_jit_prot: 0,
                wipe_on_fork: false,
                growsdown: false,
            },
        );
        0
    }

    /// Hold the VMA table lock across host `fork()` so no peer vCPU thread leaves it locked in the child.
    pub fn with_locked<R>(&self, f: impl FnOnce() -> R) -> R {
        let _guard = self.inner.lock().unwrap();
        f()
    }

    /// Inspect `(host_direct_mmap, last_synced.len(), last_synced.capacity())` for the
    /// shared-file-backed VMA covering `addr`, if any.
    pub fn shared_backing_info(&self, addr: u64) -> Option<(bool, usize, usize)> {
        let g = self.inner.lock().unwrap();
        let (&start, r) = g.vmas.range(..=addr).next_back()?;
        if addr < start.saturating_add(r.len) {
            r.shared_backing
                .as_ref()
                .map(|sb| (sb.host_direct_mmap, sb.last_synced.len(), sb.last_synced.capacity()))
        } else {
            None
        }
    }
}
