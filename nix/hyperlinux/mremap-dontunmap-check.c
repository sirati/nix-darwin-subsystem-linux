/* Portable Linux C regression suite for hl C sys_mremap MREMAP_DONTUNMAP,
 * file-backed/is_cow preservation (Wave 91 Chromium 155 / V8 RemapPages),
 * ARM64 I-cache invalidation, and follow-up mprotect(PROT_READ|PROT_EXEC). */
#define _GNU_SOURCE
#include <assert.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

#include "hl_pt_access.h"
#include "hl_pt_domain.h"

#define PAGE_SIZE          4096ULL
#define BLOCK_2MB          (2ULL * 1024 * 1024)
#define BLOCK_1GB          (1ULL * 1024 * 1024 * 1024)
#define ALIGN_2MB_DOWN(x)  ((x) & ~(BLOCK_2MB - 1))
#define ALIGN_2MB_UP(x)    (((x) + BLOCK_2MB - 1) & ~(BLOCK_2MB - 1))

#define HL_SPARSE_VA_BASE    0x0000020000000000ULL
#define HL_SPARSE_VA_LIMIT   0x0000700000000000ULL
#define GUEST_USER_VA_MAX    0x0000FFFFFFFFFFFFULL
#define GUEST_MAX_SPARSE_VAS 4096
#define GUEST_MAX_REGIONS    128
#define GUEST_MAX_PREANNOUNCED 16
#define GUEST_MAX_ALIASES    16
#define PT_POOL_SIZE         0x00400000ULL   /* 4 MiB simulated PT pool */
#define SIM_GUEST_SIZE       (32ULL * 1024 * 1024) /* 32 MiB simulated guest RAM */
#define SHIM_DATA_BASE_FOR(sz) ((sz) - PT_POOL_SIZE - BLOCK_2MB)
#define MMAP_RX_BASE         0x00400000ULL
#define MMAP_BASE            0x00800000ULL
#define TANGO32_MMAP_MIN_ADDR 0x00010000ULL

#define LINUX_PROT_NONE      0
#define LINUX_PROT_READ      1
#define LINUX_PROT_WRITE     2
#define LINUX_PROT_EXEC      4
#define LINUX_MAP_SHARED     0x01
#define LINUX_MAP_PRIVATE    0x02
#define LINUX_MAP_FIXED      0x10
#define LINUX_MAP_ANONYMOUS  0x20
#define HL_REGION_EVER_MAPPED 0x40000000
#define HL_REGION_WIPEONFORK  0x10000000

#define LINUX_EPERM          1
#define LINUX_ENOMEM         12
#define LINUX_EFAULT         14
#define LINUX_EINVAL         22

#define MEM_PERM_R    (1 << 0)
#define MEM_PERM_W    (1 << 1)
#define MEM_PERM_X    (1 << 2)
#define MEM_PERM_PRIV (1 << 3)
#define MEM_PERM_RW   (MEM_PERM_R | MEM_PERM_W)

#define PT_VALID       (1ULL << 0)
#define PT_TABLE       (1ULL << 1)
#define PT_BLOCK       (1ULL << 0)
#define PT_L3_PAGE     (3ULL)
#define PT_AF          (1ULL << 10)
#define PT_SH_ISH      (3ULL << 8)
#define PT_NS          (1ULL << 5)
#define PT_ATTR1       (1ULL << 2)
#define PT_UXN         (1ULL << 54)
#define PT_PXN         (1ULL << 53)
#define PT_AP_RW_EL0   (1ULL << 6)
#define PT_AP_RW_EL1   (0ULL << 6)
#define PT_AP_RO_EL1   (2ULL << 6)
#define PT_AP_RO       (3ULL << 6)

typedef struct {
    uint64_t va_start, gpa_start, size;
} guest_va_alias_t;

typedef struct {
    uint64_t start, end;
    int prot, flags;
    uint64_t offset, display_va, display_end;
    char name[64];
} guest_region_t;

typedef struct {
    uint64_t start, end;
    int prot, flags;
    char name[64];
} guest_sparse_va_t;

typedef struct guest {
    void *host_base;
    uint64_t guest_size;
    uint64_t ipa_base;
    uint64_t mmap_limit;
    uint64_t interp_base;
    uint64_t tango_mmap_base;
    uint64_t pt_pool_next;
    uint64_t ttbr0;
    int need_tlbi;
    guest_va_alias_t va_aliases[GUEST_MAX_ALIASES];
    int naliases;
    guest_region_t regions[GUEST_MAX_REGIONS];
    int nregions;
    guest_region_t preannounced[GUEST_MAX_PREANNOUNCED];
    int npreannounced;
    guest_sparse_va_t sparse_vas[GUEST_MAX_SPARSE_VAS];
    int nsparse_vas;
} guest_t;

typedef struct {
    uint64_t va, len, offset, ipa, view_offset, owner_len;
    int32_t prot, writable, is_cow, owner_idx;
} hl_wc_fork_record;

typedef struct {
    uint64_t ipa, file_offset, owner_len;
    int32_t writable, is_cow, exec_stage2, _pad;
    char guest_path[64];
} hl_wc_fork_owner;

typedef struct hl_wc_fork_plan { int dummy; } hl_wc_fork_plan;

static uint64_t mmap_rw_aslr_base = 0;
static uint64_t mmap_rw_gap_hint = MMAP_BASE;

static uint64_t guest_ipa(const guest_t *g, uint64_t off) {
    return g->ipa_base + off;
}

/* ---------- Simulated ARM64 I-cache invalidation recorder ---------- */
typedef struct {
    void *addr;
    size_t len;
} icache_event_t;
static icache_event_t icache_events[128];
static unsigned icache_event_count;

static void sys_icache_invalidate(void *addr, size_t len) {
    if (icache_event_count < 128) {
        icache_events[icache_event_count].addr = addr;
        icache_events[icache_event_count].len = len;
    }
    icache_event_count++;
}

static int icache_saw_range(const void *addr, size_t len) {
    /* Verify every page in [addr, addr + len) was covered by one or more
     * sys_icache_invalidate() calls (handles both contiguous and per-page calls). */
    uintptr_t lo = (uintptr_t)addr;
    uintptr_t hi = lo + len;
    for (uintptr_t p = lo; p < hi; ) {
        int covered = 0;
        for (unsigned i = 0; i < icache_event_count && i < 128; i++) {
            uintptr_t elo = (uintptr_t)icache_events[i].addr;
            uintptr_t ehi = elo + icache_events[i].len;
            if (elo <= p && ehi > p) {
                p = ehi;
                covered = 1;
                break;
            }
        }
        if (!covered) return 0;
    }
    return 1;
}

/* ---------- Simulated page-table pool & helpers ---------- */
#define SIM_PT_PAGES 512
static uint8_t sim_pt_mem[SIM_PT_PAGES * PAGE_SIZE] __attribute__((aligned(4096)));
static uint64_t sim_pt_base;
static unsigned sim_pt_allocs;

static uint64_t pt_alloc_page(guest_t *g) {
    assert(sim_pt_allocs < SIM_PT_PAGES);
    uint64_t gpa = sim_pt_base + (uint64_t)sim_pt_allocs * PAGE_SIZE;
    memset(sim_pt_mem + (uint64_t)sim_pt_allocs * PAGE_SIZE, 0, PAGE_SIZE);
    sim_pt_allocs++;
    g->pt_pool_next = gpa + PAGE_SIZE;
    return gpa;
}

static uint64_t *pt_at(const guest_t *g, uint64_t gpa) {
    (void)g;
    assert(gpa >= sim_pt_base && gpa < sim_pt_base + SIM_PT_PAGES * PAGE_SIZE);
    return (uint64_t *)(sim_pt_mem + (gpa - sim_pt_base));
}

static const uint64_t *sim_fetch_table(const void *ctx, uint64_t ipa) {
    const guest_t *g = ctx;
    if (ipa < g->ipa_base) return NULL;
    uint64_t off = ipa - g->ipa_base;
    if (off < sim_pt_base || off >= sim_pt_base + SIM_PT_PAGES * PAGE_SIZE)
        return NULL;
    return pt_at(g, off);
}

static int range_overlaps(uint64_t lo, uint64_t len, uint64_t begin, uint64_t end) {
    return len && lo < end && (len > UINT64_MAX - lo || lo + len > begin);
}

static int guest_control_gpa_overlap(const guest_t *g, uint64_t off, uint64_t len) {
    uint64_t shim_data = SHIM_DATA_BASE_FOR(g->guest_size);
    return range_overlaps(off, len, 0, BLOCK_2MB) ||
           range_overlaps(off, len, shim_data, g->guest_size);
}

static int guest_control_va_overlap(const guest_t *g, uint64_t va, uint64_t len) {
    if (va < g->ipa_base || va - g->ipa_base >= g->guest_size) return 0;
    return guest_control_gpa_overlap(g, va - g->ipa_base, len);
}

static void guest_zero_range(guest_t *g, uint64_t off, uint64_t len) {
    assert(off <= g->guest_size && len <= g->guest_size - off);
    memset((uint8_t *)g->host_base + off, 0, (size_t)len);
}

static void guest_zero_gpa_range(guest_t *g, uint64_t gpa, uint64_t len) {
    guest_zero_range(g, gpa, len);
}

static void guest_zero_backing_page(guest_t *g, uint64_t gpa) {
    guest_zero_range(g, gpa, PAGE_SIZE);
}

static void *guest_backing_gpa_ptr(const guest_t *g, uint64_t gpa, uint64_t *avail) {
    if (gpa >= g->guest_size) return NULL;
    if (avail) *avail = g->guest_size - gpa;
    return (uint8_t *)g->host_base + gpa;
}

static uint64_t make_block_desc(uint64_t gpa, int perms) {
    uint64_t desc = (gpa & 0xFFFFFFE00000ULL) | PT_AF | PT_SH_ISH | PT_NS | PT_ATTR1 | PT_BLOCK;
    if (!(perms & MEM_PERM_X)) desc |= PT_UXN | PT_PXN;
    if (perms & MEM_PERM_PRIV) {
        desc |= (perms & MEM_PERM_W) ? PT_AP_RW_EL1 : PT_AP_RO_EL1;
        desc |= PT_UXN;
    } else if (perms & MEM_PERM_W) {
        desc |= PT_AP_RW_EL0;
    } else {
        desc |= PT_AP_RO;
    }
    return desc;
}

static uint64_t make_page_desc(uint64_t pa, int perms) {
    uint64_t desc = (pa & 0xFFFFFFFFF000ULL) | PT_AF | PT_SH_ISH | PT_NS | PT_ATTR1 | PT_L3_PAGE;
    if (!(perms & MEM_PERM_X)) desc |= PT_UXN | PT_PXN;
    if (perms & MEM_PERM_PRIV) {
        desc |= (perms & MEM_PERM_W) ? PT_AP_RW_EL1 : PT_AP_RO_EL1;
        desc |= PT_UXN;
    } else if (perms & MEM_PERM_W) {
        desc |= PT_AP_RW_EL0;
    } else {
        desc |= PT_AP_RO;
    }
    return desc;
}

static int desc_to_perms(uint64_t desc) {
    int perms = MEM_PERM_R;
    int privileged = !(desc & (1ULL << 6));
    if (privileged) perms |= MEM_PERM_PRIV;
    if (!(desc & (privileged ? PT_PXN : PT_UXN))) perms |= MEM_PERM_X;
    if (!(desc & (1ULL << 7))) perms |= MEM_PERM_W;
    return perms;
}

static uint64_t *find_l2_entry(const guest_t *g, uint64_t va) {
    uint64_t base = g->ipa_base;
    uint64_t *l0 = pt_at(g, g->ttbr0 - base);
    unsigned l0_idx = (unsigned)(va / (512ULL * BLOCK_1GB));
    if (l0_idx >= 512 || !(l0[l0_idx] & PT_VALID)) return NULL;
    uint64_t *l1 = pt_at(g, (l0[l0_idx] & 0xFFFFFFFFF000ULL) - base);
    unsigned l1_idx = (unsigned)((va % (512ULL * BLOCK_1GB)) / BLOCK_1GB);
    if (!(l1[l1_idx] & PT_VALID)) return NULL;
    uint64_t *l2 = pt_at(g, (l1[l1_idx] & 0xFFFFFFFFF000ULL) - base);
    unsigned l2_idx = (unsigned)((va % BLOCK_1GB) / BLOCK_2MB);
    return &l2[l2_idx];
}

static uint64_t *ensure_l2(guest_t *g, uint64_t va) {
    uint64_t base = g->ipa_base;
    uint64_t *l0 = pt_at(g, g->ttbr0 - base);
    unsigned l0_idx = (unsigned)(va / (512ULL * BLOCK_1GB));
    if (l0_idx >= 512) return NULL;
    if (!(l0[l0_idx] & PT_VALID)) {
        uint64_t l1_gpa = pt_alloc_page(g);
        if (!l1_gpa) return NULL;
        l0[l0_idx] = (base + l1_gpa) | PT_VALID | PT_TABLE;
    }
    uint64_t *l1 = pt_at(g, (l0[l0_idx] & 0xFFFFFFFFF000ULL) - base);
    unsigned l1_idx = (unsigned)((va % (512ULL * BLOCK_1GB)) / BLOCK_1GB);
    if (!(l1[l1_idx] & PT_VALID)) {
        uint64_t l2_gpa = pt_alloc_page(g);
        if (!l2_gpa) return NULL;
        l1[l1_idx] = (base + l2_gpa) | PT_VALID | PT_TABLE;
    }
    uint64_t *l2 = pt_at(g, (l1[l1_idx] & 0xFFFFFFFFF000ULL) - base);
    unsigned l2_idx = (unsigned)((va % BLOCK_1GB) / BLOCK_2MB);
    return &l2[l2_idx];
}

static int split_l2_block(guest_t *g, uint64_t *l2_entry, int shared) {
    (void)shared;
    if (!l2_entry) return -1;
    if ((*l2_entry & 3) == 3) return 0;
    if (!(*l2_entry & PT_BLOCK)) return -1;
    int old_perms = desc_to_perms(*l2_entry);
    uint64_t l3_gpa = pt_alloc_page(g);
    if (!l3_gpa) return -1;
    uint64_t *l3 = pt_at(g, l3_gpa);
    uint64_t block_ipa = *l2_entry & 0xFFFFFFE00000ULL;
    for (int i = 0; i < 512; i++)
        l3[i] = make_page_desc(block_ipa + (uint64_t)i * PAGE_SIZE, old_perms);
    __atomic_store_n(l2_entry, (g->ipa_base + l3_gpa) | PT_VALID | PT_TABLE,
                     __ATOMIC_RELEASE);
    g->need_tlbi = 1;
    return 0;
}

static int pte_perms_at(const guest_t *g, uint64_t va) {
    uint64_t *l2 = find_l2_entry(g, va);
    if (!l2 || !(*l2 & PT_VALID)) return -1;
    if ((*l2 & 3) == 1) return desc_to_perms(*l2);
    uint64_t *l3 = pt_at(g, (*l2 & 0xFFFFFFFFF000ULL) - g->ipa_base);
    unsigned idx = (unsigned)((va % BLOCK_2MB) / PAGE_SIZE);
    if (!(l3[idx] & PT_VALID)) return -1;
    return desc_to_perms(l3[idx]);
}

/* ---------- Simulated hl_wc external/is_cow views ---------- */
typedef struct {
    int active;
    uint64_t va, end;
    int prot, is_cow;
    uint8_t *backing;
} sim_wc_view_t;

#define MAX_SIM_WC 16
static sim_wc_view_t sim_wc_views[MAX_SIM_WC];
static unsigned sim_materialize_calls;
static unsigned sim_copy_cow_calls;
static unsigned sim_wc_unmap_calls;

static void sim_wc_reset(void) {
    for (int i = 0; i < MAX_SIM_WC; i++) {
        free(sim_wc_views[i].backing);
        memset(&sim_wc_views[i], 0, sizeof(sim_wc_views[i]));
    }
    sim_materialize_calls = 0;
    sim_copy_cow_calls = 0;
    sim_wc_unmap_calls = 0;
}

static int hl_wc_contains(uint64_t va) {
    for (int i = 0; i < MAX_SIM_WC; i++)
        if (sim_wc_views[i].active && va >= sim_wc_views[i].va && va < sim_wc_views[i].end)
            return 1;
    return 0;
}

static int hl_wc_overlaps(uint64_t lo, uint64_t len) {
    if (!len || len > UINT64_MAX - lo) return 0;
    uint64_t hi = lo + len;
    for (int i = 0; i < MAX_SIM_WC; i++)
        if (sim_wc_views[i].active && lo < sim_wc_views[i].end && hi > sim_wc_views[i].va)
            return 1;
    return 0;
}

static int hl_wc_overlaps_non_cow(uint64_t lo, uint64_t len) {
    if (!len || len > UINT64_MAX - lo) return 0;
    uint64_t hi = lo + len;
    for (int i = 0; i < MAX_SIM_WC; i++)
        if (sim_wc_views[i].active && !sim_wc_views[i].is_cow &&
            lo < sim_wc_views[i].end && hi > sim_wc_views[i].va)
            return 1;
    return 0;
}

static int hl_wc_unmap(guest_t *g, uint64_t lo, uint64_t len) {
    (void)g;
    if (!len) return 0;
    uint64_t hi = lo + len;
    for (int i = 0; i < MAX_SIM_WC; i++) {
        if (!sim_wc_views[i].active) continue;
        if (lo <= sim_wc_views[i].va && hi >= sim_wc_views[i].end) {
            sim_wc_unmap_calls++;
            free(sim_wc_views[i].backing);
            sim_wc_views[i].backing = NULL;
            sim_wc_views[i].active = 0;
        }
    }
    return 0;
}

static int hl_wc_protect(guest_t *g, uint64_t lo, uint64_t len, int prot) {
    (void)g;
    uint64_t hi = lo + len;
    for (int i = 0; i < MAX_SIM_WC; i++) {
        if (!sim_wc_views[i].active) continue;
        if (lo < sim_wc_views[i].end && hi > sim_wc_views[i].va)
            sim_wc_views[i].prot = prot;
    }
    return 0;
}

static int hl_wc_materialize_cow_range(guest_t *g, uint64_t lo, uint64_t len) {
    sim_materialize_calls++;
    uint64_t hi = lo + len;
    for (int i = 0; i < MAX_SIM_WC; i++) {
        sim_wc_view_t *v = &sim_wc_views[i];
        if (!v->active || lo >= v->end || hi <= v->va) continue;
        if (!v->is_cow) return -1;
        uint64_t cs = lo > v->va ? lo : v->va;
        uint64_t ce = hi < v->end ? hi : v->end;
        memcpy((uint8_t *)g->host_base + (cs - g->ipa_base),
               v->backing + (cs - v->va), (size_t)(ce - cs));
        if (lo <= v->va && hi >= v->end) {
            free(v->backing);
            v->backing = NULL;
            v->active = 0;
        }
    }
    return 0;
}

static void *guest_private_backing_ptr(const guest_t *g, uint64_t va, uint64_t *avail) {
    uint64_t out_ipa = 0, out_avail = 0;
    if (hl_pt_access_translate(g, sim_fetch_table, g->ttbr0, va, 0, 1,
                               &out_ipa, &out_avail) < 0)
        return NULL;
    uint64_t gpa = out_ipa - g->ipa_base;
    if (gpa >= g->guest_size) return NULL;
    if (avail) {
        uint64_t max_avail = g->guest_size - gpa;
        *avail = out_avail < max_avail ? out_avail : max_avail;
    }
    return (uint8_t *)g->host_base + gpa;
}

static int hl_wc_copy_cow_range(guest_t *g, uint64_t src_va, uint64_t len, void *dst) {
    sim_copy_cow_calls++;
    uint8_t *out = (uint8_t *)dst;
    for (uint64_t off = 0; off < len; off += PAGE_SIZE) {
        uint64_t va = src_va + off;
        uint64_t ch = (len - off < PAGE_SIZE) ? (len - off) : PAGE_SIZE;
        int copied = 0;
        for (int i = 0; i < MAX_SIM_WC; i++) {
            sim_wc_view_t *v = &sim_wc_views[i];
            if (v->active && va >= v->va && va < v->end) {
                if (!v->is_cow) return -1;
                memcpy(out + off, v->backing + (va - v->va), (size_t)ch);
                copied = 1;
                break;
            }
        }
        if (!copied) {
            memcpy(out + off, (const uint8_t *)g->host_base + (va - g->ipa_base), (size_t)ch);
        }
    }
    return 0;
}

static hl_wc_fork_plan *hl_wc_fork_begin(int32_t *o, int32_t *v) { (void)o; (void)v; return NULL; }
static int hl_wc_fork_export_view(const hl_wc_fork_plan *p, int32_t i, hl_wc_fork_record *r) {
    (void)p; (void)i; (void)r; return -1;
}
static int hl_wc_fork_export_owner(hl_wc_fork_plan *p, int32_t i, hl_wc_fork_owner *o, int *fd) {
    (void)p; (void)i; (void)o; (void)fd; return -1;
}
static void hl_wc_fork_end(hl_wc_fork_plan *p) { (void)p; }
static int64_t hl_wc_mmap_host_fd_shared(guest_t *g, uint64_t a, uint64_t l, int p, int f, int fd, int64_t o, const char *gp) {
    (void)g; (void)a; (void)l; (void)p; (void)f; (void)fd; (void)o; (void)gp; return -LINUX_ENOMEM;
}
static void hl_mlock_remove(uint64_t a, uint64_t l) { (void)a; (void)l; }

/* Pull in real patched guest.c region, sparse-VA, and page-table functions */
#include "mremap-guest.inc"

/* Simple gap allocators & high-VA commit/unmap helpers backed by the real
 * guest_region_* and guest_map_high_va_commit() pulled in above. */
static uint64_t find_free_gap(const guest_t *g, uint64_t len, uint64_t base, uint64_t limit) {
    uint64_t cand = (base + PAGE_SIZE - 1) & ~(PAGE_SIZE - 1);
    while (cand <= limit && len <= limit - cand) {
        if (!guest_region_overlaps(g, cand, cand + len) &&
            !hl_wc_overlaps(g->ipa_base + cand, len))
            return cand;
        cand += PAGE_SIZE;
    }
    return UINT64_MAX;
}

static uint64_t find_free_gap_topdown(const guest_t *g, uint64_t len, uint64_t lo, uint64_t hi) {
    return find_free_gap(g, len, lo, hi);
}

static int64_t commit_high_va_range(guest_t *g, uint64_t va_start, uint64_t va_end,
                                    int prot, int page_perms) {
    uint64_t blk_start = ALIGN_2MB_DOWN(va_start);
    uint64_t blk_end = ALIGN_2MB_UP(va_end);
    for (uint64_t bva = blk_start; bva < blk_end; bva += BLOCK_2MB) {
        uint64_t lo = (va_start > bva) ? va_start : bva;
        uint64_t hi = (va_end < bva + BLOCK_2MB) ? va_end : (bva + BLOCK_2MB);
        uint64_t bgpa = guest_high_va_backing_gpa(g, bva);
        if (bgpa == UINT64_MAX) {
            uint64_t raw = find_free_gap(g, BLOCK_2MB * 2, MMAP_BASE, g->mmap_limit);
            if (raw == UINT64_MAX) return -LINUX_ENOMEM;
            bgpa = ALIGN_2MB_UP(raw);
            if (guest_region_add_high_va(g, bgpa, bgpa + BLOCK_2MB, prot,
                                         LINUX_MAP_PRIVATE | LINUX_MAP_ANONYMOUS |
                                         HL_REGION_EVER_MAPPED, bva, 0) < 0)
                return -LINUX_ENOMEM;
        } else {
            guest_high_va_mark_mapped(g, bva, prot);
        }
        if (guest_map_high_va_commit(g, bva, bgpa, lo, hi, page_perms) < 0)
            return -LINUX_ENOMEM;
    }
    return 0;
}

static void unmap_high_va_range(guest_t *g, uint64_t va_start, uint64_t va_end) {
    guest_sparse_va_remove(g, va_start, va_end);
    guest_invalidate_ptes(g, va_start, va_end);
    for (int i = g->nregions - 1; i >= 0; i--) {
        const guest_region_t *r = &g->regions[i];
        if (r->display_va == 0) continue;
        uint64_t bva = r->display_va;
        uint64_t bend = bva + (r->end - r->start);
        if (bend <= va_start || bva >= va_end) continue;
        uint64_t zs = va_start > bva ? va_start : bva;
        uint64_t ze = va_end < bend ? va_end : bend;
        if (ze > zs) guest_zero_gpa_range(g, r->start + (zs - bva), ze - zs);
    }
}

/* Pull in real patched sys_mremap + icache/dontunmap helpers from src/syscall.c */
#include "mremap-syscall.inc"

/* Mirror SYS_mprotect low-VA flow using the exact patched helpers. */
static int64_t sim_mprotect_low(guest_t *g, uint64_t addr, uint64_t len, int prot) {
    if (addr & 4095ULL) return -LINUX_EINVAL;
    if (len == 0) return 0;
    len = (len + 4095ULL) & ~4095ULL;
    uint64_t off = addr - g->ipa_base;
    if (!guest_low_va_range_mapped(g, off, len, 0)) return -LINUX_ENOMEM;
    int rc = hl_wc_protect(g, addr, len, prot);
    if (rc < 0) return rc;
    if (prot & LINUX_PROT_EXEC)
        invalidate_icache_low_va_mapped(g, off, len);
    if (!hl_wc_overlaps(addr, len)) {
        guest_region_set_prot(g, off, off + len, prot);
        if (prot != LINUX_PROT_NONE) {
            int page_perms = MEM_PERM_R;
            if (prot & LINUX_PROT_WRITE) page_perms |= MEM_PERM_W;
            if (prot & LINUX_PROT_EXEC)  page_perms |= MEM_PERM_X;
            if (guest_extend_page_tables(g, off, off + len, page_perms) < 0)
                return -LINUX_ENOMEM;
            guest_update_perms(g, off, off + len, page_perms);
        } else {
            guest_invalidate_ptes(g, off, off + len);
        }
    }
    g->need_tlbi = 1;
    return 0;
}

static guest_t *make_test_guest(void) {
    guest_t *g = calloc(1, sizeof(*g));
    assert(g != NULL);
    g->host_base = calloc(1, SIM_GUEST_SIZE);
    assert(g->host_base != NULL);
    g->guest_size = SIM_GUEST_SIZE;
    g->ipa_base = 0;
    g->mmap_limit = SHIM_DATA_BASE_FOR(SIM_GUEST_SIZE);
    g->interp_base = g->mmap_limit;
    sim_pt_base = g->guest_size - PT_POOL_SIZE;
    sim_pt_allocs = 0;
    g->ttbr0 = pt_alloc_page(g);
    icache_event_count = 0;
    sim_wc_reset();
    return g;
}

static void free_test_guest(guest_t *g) {
    sim_wc_reset();
    free(g->host_base);
    free(g);
}

static void fill_pattern(uint8_t *buf, size_t len, uint8_t seed) {
    for (size_t i = 0; i < len; i++)
        buf[i] = (uint8_t)(((i * 73u) ^ (i >> 5) ^ seed) | 1u);
}

static int is_all_zero(const uint8_t *buf, size_t len) {
    for (size_t i = 0; i < len; i++)
        if (buf[i] != 0) return 0;
    return 1;
}

static void test_mremap_validation(void) {
    guest_t *g = make_test_guest();
    uint64_t addr = 0x00800000ULL;
    uint64_t len = 4 * PAGE_SIZE;
    assert(guest_region_add(g, addr, addr + len, LINUX_PROT_READ | LINUX_PROT_WRITE,
                            LINUX_MAP_PRIVATE | LINUX_MAP_ANONYMOUS | HL_REGION_EVER_MAPPED,
                            0, NULL) == 0);

    /* MREMAP_DONTUNMAP without MREMAP_MAYMOVE -> -EINVAL */
    assert(sys_mremap(g, addr, len, len, LINUX_MREMAP_DONTUNMAP, 0) == -LINUX_EINVAL);
    /* MREMAP_DONTUNMAP with old_size != new_size -> -EINVAL */
    assert(sys_mremap(g, addr, len, len + PAGE_SIZE,
                      LINUX_MREMAP_MAYMOVE | LINUX_MREMAP_DONTUNMAP, 0) == -LINUX_EINVAL);
    assert(sys_mremap(g, addr, len, len - PAGE_SIZE,
                      LINUX_MREMAP_MAYMOVE | LINUX_MREMAP_DONTUNMAP, 0) == -LINUX_EINVAL);
    assert(sys_mremap(g, addr, 0, len,
                      LINUX_MREMAP_MAYMOVE | LINUX_MREMAP_DONTUNMAP, 0) == -LINUX_EINVAL);
    /* Alignment & overlap checks */
    assert(sys_mremap(g, addr + 1, len, len,
                      LINUX_MREMAP_MAYMOVE | LINUX_MREMAP_DONTUNMAP, 0) == -LINUX_EINVAL);
    assert(sys_mremap(g, addr, len, len,
                      LINUX_MREMAP_MAYMOVE | LINUX_MREMAP_FIXED | LINUX_MREMAP_DONTUNMAP,
                      0x00900001ULL) == -LINUX_EINVAL);
    assert(sys_mremap(g, addr, len, len,
                      LINUX_MREMAP_MAYMOVE | LINUX_MREMAP_FIXED | LINUX_MREMAP_DONTUNMAP,
                      addr + PAGE_SIZE) == -LINUX_EINVAL);
    /* Unmapped old_addr -> -EFAULT */
    assert(sys_mremap(g, 0x00b00000ULL, len, len,
                      LINUX_MREMAP_MAYMOVE | LINUX_MREMAP_DONTUNMAP, 0) == -LINUX_EFAULT);

    free_test_guest(g);
    puts("mremap-dontunmap-check: validation edge cases PASS");
}

static void test_mremap_dontunmap_anonymous(void) {
    guest_t *g = make_test_guest();
    uint64_t old_va = 0x00800000ULL;
    uint64_t new_va = 0x00900000ULL;
    uint64_t len = 8 * PAGE_SIZE;

    uint8_t *expected = malloc(len);
    assert(expected != NULL);
    fill_pattern(expected, len, 0xA5);
    memcpy((uint8_t *)g->host_base + old_va, expected, len);
    assert(guest_extend_page_tables(g, old_va, old_va + len, MEM_PERM_RW) == 0);
    assert(guest_region_add(g, old_va, old_va + len, LINUX_PROT_READ | LINUX_PROT_WRITE,
                            LINUX_MAP_PRIVATE | LINUX_MAP_ANONYMOUS | HL_REGION_EVER_MAPPED,
                            0, NULL) == 0);

    int64_t res = sys_mremap(g, old_va, len, len,
                             LINUX_MREMAP_MAYMOVE | LINUX_MREMAP_FIXED | LINUX_MREMAP_DONTUNMAP,
                             new_va);
    assert(res == (int64_t)new_va);
    /* new_addr gets old data; old_addr reads back ALL ZEROES */
    assert(memcmp((uint8_t *)g->host_base + new_va, expected, len) == 0);
    assert(is_all_zero((uint8_t *)g->host_base + old_va, len));
    /* Both old_addr and new_addr remain mapped RW anonymous */
    assert(pte_perms_at(g, old_va) == MEM_PERM_RW);
    assert(pte_perms_at(g, new_va) == MEM_PERM_RW);
    const guest_region_t *rold = guest_region_find(g, old_va);
    const guest_region_t *rnew = guest_region_find(g, new_va);
    assert(rold && (rold->flags & LINUX_MAP_ANONYMOUS));
    assert(rnew && (rnew->flags & LINUX_MAP_ANONYMOUS));

    free(expected);
    free_test_guest(g);
    puts("mremap-dontunmap-check: anonymous MREMAP_DONTUNMAP zeroes old_addr & moves data PASS");
}

static void test_mremap_dontunmap_is_cow_text_and_mprotect(void) {
    guest_t *g = make_test_guest();
    /* Exact Wave 91 Chromium 155 / V8 RemapPages scenario:
     * old_va is a file-backed is_cow .text segment (PROT_READ|PROT_EXEC),
     * new_va is a non-2MB-aligned target (mirroring 0xf7dc0000). */
    uint64_t old_va = 0x00440000ULL;
    uint64_t new_va = 0x00dc0000ULL;
    uint64_t len = 16 * PAGE_SIZE;

    uint8_t *text_bytes = malloc(len);
    assert(text_bytes != NULL);
    fill_pattern(text_bytes, len, 0x3C);

    /* Register is_cow view backed by text_bytes (host_base at old_va stays 0!) */
    sim_wc_views[0] = (sim_wc_view_t){
        .active = 1, .va = old_va, .end = old_va + len,
        .prot = LINUX_PROT_READ | LINUX_PROT_EXEC, .is_cow = 1,
        .backing = malloc(len),
    };
    assert(sim_wc_views[0].backing != NULL);
    memcpy(sim_wc_views[0].backing, text_bytes, len);
    assert(guest_extend_page_tables(g, old_va, old_va + len, MEM_PERM_R | MEM_PERM_X) == 0);
    assert(guest_region_add(g, old_va, old_va + len, LINUX_PROT_READ | LINUX_PROT_EXEC,
                            LINUX_MAP_PRIVATE | HL_REGION_EVER_MAPPED,
                            0x10000ULL, "/nix/store/chromium/bin/chrome") == 0);

    /* Reserve PROT_NONE at new_va (like V8 code range) */
    assert(guest_region_add(g, new_va, new_va + len, LINUX_PROT_NONE,
                            LINUX_MAP_PRIVATE | LINUX_MAP_ANONYMOUS, 0, NULL) == 0);

    icache_event_count = 0;
    int64_t res = sys_mremap(g, old_va, len, len,
                             LINUX_MREMAP_MAYMOVE | LINUX_MREMAP_FIXED | LINUX_MREMAP_DONTUNMAP,
                             new_va);
    assert(res == (int64_t)new_va);

    /* old_addr MUST remain an un-materialized zero-copy is_cow view with original bytes! */
    assert(sim_materialize_calls == 0);
    assert(sim_copy_cow_calls >= 1);
    assert(hl_wc_contains(old_va) == 1);
    assert(memcmp(sim_wc_views[0].backing, text_bytes, len) == 0);

    /* new_addr MUST contain exact .text bytes (V8 *(uint64_t*)old == *(uint64_t*)new) */
    assert(memcmp((uint8_t *)g->host_base + new_va, text_bytes, len) == 0);
    /* ARM64 I-cache MUST be invalidated for new_addr */
    assert(icache_saw_range((uint8_t *)g->host_base + new_va, len));
    /* Both old_va and new_va translate R+X (not writable) */
    assert(pte_perms_at(g, old_va) == (MEM_PERM_R | MEM_PERM_X));
    assert(pte_perms_at(g, new_va) == (MEM_PERM_R | MEM_PERM_X));
    assert(pte_perms_at(g, new_va + len - PAGE_SIZE) == (MEM_PERM_R | MEM_PERM_X));

    /* new_va preserves file-backed VMA metadata */
    const guest_region_t *rnew = guest_region_find(g, new_va);
    assert(rnew != NULL);
    assert(!(rnew->flags & LINUX_MAP_ANONYMOUS));
    assert(rnew->offset == 0x10000ULL);
    assert(strcmp(rnew->name, "/nix/store/chromium/bin/chrome") == 0);

    /* Follow-up mprotect(new_va, len, PROT_READ|PROT_EXEC) just like V8 RemapPages */
    icache_event_count = 0;
    assert(sim_mprotect_low(g, new_va, len, LINUX_PROT_READ | LINUX_PROT_EXEC) == 0);
    assert(icache_saw_range((uint8_t *)g->host_base + new_va, len));
    assert(pte_perms_at(g, new_va) == (MEM_PERM_R | MEM_PERM_X));
    assert(pte_perms_at(g, old_va) == (MEM_PERM_R | MEM_PERM_X));
    assert(memcmp(sim_wc_views[0].backing, text_bytes, len) == 0);
    assert(memcmp((uint8_t *)g->host_base + new_va, text_bytes, len) == 0);

    free(text_bytes);
    free_test_guest(g);
    puts("mremap-dontunmap-check: is_cow .text MREMAP_DONTUNMAP + mprotect(RX) + I-cache PASS");
}

static void test_mremap_dontunmap_private_file_and_mprotect_upgrade(void) {
    guest_t *g = make_test_guest();
    /* Private-RAM file-backed MAP_PRIVATE mapping (non-is_cow fallback):
     * starts PROT_READ only; MREMAP_DONTUNMAP copies to new_va and MUST NOT
     * zero old_va; mprotect(new_va, PROT_READ|PROT_EXEC) grants RX on new_va
     * while preserving PROT_READ (non-exec) on old_va. */
    uint64_t old_va = 0x00500000ULL;
    uint64_t new_va = 0x00a40000ULL;
    uint64_t len = 6 * PAGE_SIZE;

    uint8_t *file_bytes = malloc(len);
    assert(file_bytes != NULL);
    fill_pattern(file_bytes, len, 0x71);
    memcpy((uint8_t *)g->host_base + old_va, file_bytes, len);
    assert(guest_extend_page_tables(g, old_va, old_va + len, MEM_PERM_R) == 0);
    assert(guest_region_add(g, old_va, old_va + len, LINUX_PROT_READ,
                            LINUX_MAP_PRIVATE | HL_REGION_EVER_MAPPED,
                            0x4000ULL, "/lib/libtest.so") == 0);

    int64_t res = sys_mremap(g, old_va, len, len,
                             LINUX_MREMAP_MAYMOVE | LINUX_MREMAP_FIXED | LINUX_MREMAP_DONTUNMAP,
                             new_va);
    assert(res == (int64_t)new_va);
    /* BOTH new_va AND old_va retain exact original file bytes! */
    assert(memcmp((uint8_t *)g->host_base + new_va, file_bytes, len) == 0);
    assert(memcmp((uint8_t *)g->host_base + old_va, file_bytes, len) == 0);
    assert(pte_perms_at(g, old_va) == MEM_PERM_R);
    assert(pte_perms_at(g, new_va) == MEM_PERM_R);

    /* Upgrade ONLY new_va to PROT_READ|PROT_EXEC */
    icache_event_count = 0;
    assert(sim_mprotect_low(g, new_va, len, LINUX_PROT_READ | LINUX_PROT_EXEC) == 0);
    assert(icache_saw_range((uint8_t *)g->host_base + new_va, len));
    assert(pte_perms_at(g, new_va) == (MEM_PERM_R | MEM_PERM_X));
    /* old_va protection MUST stay PROT_READ (not PROT_EXEC) and bytes intact */
    assert(pte_perms_at(g, old_va) == MEM_PERM_R);
    const guest_region_t *rold = guest_region_find(g, old_va);
    const guest_region_t *rnew = guest_region_find(g, new_va);
    assert(rold && rold->prot == LINUX_PROT_READ && !(rold->flags & LINUX_MAP_ANONYMOUS));
    assert(rnew && rnew->prot == (LINUX_PROT_READ | LINUX_PROT_EXEC) && !(rnew->flags & LINUX_MAP_ANONYMOUS));
    assert(memcmp((uint8_t *)g->host_base + old_va, file_bytes, len) == 0);

    free(file_bytes);
    free_test_guest(g);
    puts("mremap-dontunmap-check: private file-backed MREMAP_DONTUNMAP + mprotect(RX) isolation PASS");
}

static void write_high_va(const guest_t *g, uint64_t va, const uint8_t *src, uint64_t len) {
    for (uint64_t off = 0; off < len; ) {
        uint64_t av = 0;
        uint8_t *p = guest_private_backing_ptr(g, va + off, &av);
        assert(p != NULL && av >= PAGE_SIZE);
        uint64_t ch = (len - off < av) ? (len - off) : av;
        memcpy(p, src + off, (size_t)ch);
        off += ch;
    }
}

static void assert_high_va_eq(const guest_t *g, uint64_t va, const uint8_t *exp, uint64_t len) {
    for (uint64_t off = 0; off < len; ) {
        uint64_t av = 0;
        uint8_t *p = guest_private_backing_ptr(g, va + off, &av);
        assert(p != NULL && av >= PAGE_SIZE);
        uint64_t ch = (len - off < av) ? (len - off) : av;
        assert(memcmp(p, exp + off, (size_t)ch) == 0);
        off += ch;
    }
}

static void assert_high_va_zero(const guest_t *g, uint64_t va, uint64_t len) {
    for (uint64_t off = 0; off < len; ) {
        uint64_t av = 0;
        uint8_t *p = guest_private_backing_ptr(g, va + off, &av);
        assert(p != NULL && av >= PAGE_SIZE);
        uint64_t ch = (len - off < av) ? (len - off) : av;
        assert(is_all_zero(p, (size_t)ch));
        off += ch;
    }
}

static void test_mremap_dontunmap_high_va_and_cross_boundary(void) {
    guest_t *g = make_test_guest();
    uint64_t len = 4 * PAGE_SIZE;

    /* 1. High-VA anonymous MREMAP_DONTUNMAP -> old_va zeroed, dst_va gets data */
    uint64_t hi_old = HL_SPARSE_VA_BASE + BLOCK_2MB;
    uint64_t hi_new = HL_SPARSE_VA_BASE + 4 * BLOCK_2MB;
    assert(guest_sparse_va_add(g, hi_old, hi_old + len, LINUX_PROT_READ | LINUX_PROT_WRITE,
                               LINUX_MAP_PRIVATE | LINUX_MAP_ANONYMOUS | HL_REGION_EVER_MAPPED,
                               NULL) == 0);
    assert(commit_high_va_range(g, hi_old, hi_old + len,
                                LINUX_PROT_READ | LINUX_PROT_WRITE, MEM_PERM_RW) == 0);
    uint8_t *anon_data = malloc(len);
    assert(anon_data != NULL);
    fill_pattern(anon_data, len, 0x9E);
    write_high_va(g, hi_old, anon_data, len);

    int64_t res = sys_mremap(g, hi_old, len, len,
                             LINUX_MREMAP_MAYMOVE | LINUX_MREMAP_FIXED | LINUX_MREMAP_DONTUNMAP,
                             hi_new);
    assert(res == (int64_t)hi_new);
    assert_high_va_eq(g, hi_new, anon_data, len);
    assert_high_va_zero(g, hi_old, len);

    /* 2. Cross-boundary low-VA is_cow .text -> high-VA MREMAP_FIXED|MREMAP_DONTUNMAP */
    uint64_t lo_text = 0x00480000ULL;
    uint64_t hi_text = HL_SPARSE_VA_BASE + 8 * BLOCK_2MB + 0x10000ULL;
    uint8_t *code_bytes = malloc(len);
    assert(code_bytes != NULL);
    fill_pattern(code_bytes, len, 0x55);
    sim_wc_views[0] = (sim_wc_view_t){
        .active = 1, .va = lo_text, .end = lo_text + len,
        .prot = LINUX_PROT_READ | LINUX_PROT_EXEC, .is_cow = 1,
        .backing = malloc(len),
    };
    assert(sim_wc_views[0].backing != NULL);
    memcpy(sim_wc_views[0].backing, code_bytes, len);
    assert(guest_extend_page_tables(g, lo_text, lo_text + len, MEM_PERM_R | MEM_PERM_X) == 0);
    assert(guest_region_add(g, lo_text, lo_text + len, LINUX_PROT_READ | LINUX_PROT_EXEC,
                            LINUX_MAP_PRIVATE | HL_REGION_EVER_MAPPED,
                            0x20000ULL, "/nix/store/chromium/bin/chrome") == 0);

    icache_event_count = 0;
    res = sys_mremap(g, lo_text, len, len,
                     LINUX_MREMAP_MAYMOVE | LINUX_MREMAP_FIXED | LINUX_MREMAP_DONTUNMAP,
                     hi_text);
    assert(res == (int64_t)hi_text);
    assert(sim_materialize_calls == 0);
    assert(hl_wc_contains(lo_text) == 1);
    assert(memcmp(sim_wc_views[0].backing, code_bytes, len) == 0);
    assert_high_va_eq(g, hi_text, code_bytes, len);
    uint64_t bgpa = guest_high_va_backing_gpa(g, hi_text & ~(BLOCK_2MB - 1));
    assert(bgpa != UINT64_MAX);
    uint8_t *p_hi_text = (uint8_t *)g->host_base + bgpa + (hi_text & (BLOCK_2MB - 1));
    assert(icache_saw_range(p_hi_text, len));
    assert(pte_perms_at(g, hi_text) == (MEM_PERM_R | MEM_PERM_X));
    const guest_sparse_va_t *sv = guest_sparse_va_find(g, hi_text);
    assert(sv && !(sv->flags & LINUX_MAP_ANONYMOUS) &&
           sv->prot == (LINUX_PROT_READ | LINUX_PROT_EXEC));

    /* Follow-up high-VA I-cache invalidation on mprotect(PROT_READ|PROT_EXEC) */
    icache_event_count = 0;
    invalidate_icache_high_va_mapped(g, hi_text, hi_text + len);
    assert(icache_saw_range(p_hi_text, len));

    /* 3. High-VA grow-in-place boundary: ext_va >= HL_SPARSE_VA_LIMIT must NOT
     *    underflow (HL_SPARSE_VA_LIMIT - ext_va) and grow in place without MAYMOVE. */
    uint64_t lim_va = HL_SPARSE_VA_LIMIT - len;
    assert(guest_sparse_va_add(g, lim_va, HL_SPARSE_VA_LIMIT, LINUX_PROT_READ | LINUX_PROT_WRITE,
                               LINUX_MAP_PRIVATE | LINUX_MAP_ANONYMOUS | HL_REGION_EVER_MAPPED,
                               NULL) == 0);
    assert(sys_mremap(g, lim_va, len, len + PAGE_SIZE, 0, 0) == -LINUX_ENOMEM);

    uint64_t past_lim_va = HL_SPARSE_VA_LIMIT;
    assert(guest_sparse_va_add(g, past_lim_va, past_lim_va + len, LINUX_PROT_READ | LINUX_PROT_WRITE,
                               LINUX_MAP_PRIVATE | LINUX_MAP_ANONYMOUS | HL_REGION_EVER_MAPPED,
                               NULL) == 0);
    assert(sys_mremap(g, past_lim_va, len, len + PAGE_SIZE, 0, 0) == -LINUX_ENOMEM);

    /* 4. Audit #4: guest_invalidate_ptes / guest_update_perms reject wrapping end
     *    addresses instead of rounding end to 0 or spinning infinitely at top of VA. */
    assert(guest_invalidate_ptes(g, 0x200000ULL, UINT64_MAX - 16ULL) == -1);
    assert(guest_update_perms(g, 0x200000ULL, UINT64_MAX - 16ULL, MEM_PERM_RW) == -1);
    assert(guest_invalidate_ptes(g, 0x400000ULL, 0x400000ULL) == 0);
    assert(guest_update_perms(g, 0x400000ULL, 0x400000ULL, MEM_PERM_RW) == 0);
    /* Top 2MB block near UINT64_MAX (end = UINT64_MAX - 4095) must terminate cleanly. */
    assert(guest_invalidate_ptes(g, UINT64_MAX - BLOCK_2MB + 1ULL, UINT64_MAX - PAGE_SIZE + 1ULL) == 0);
    assert(guest_update_perms(g, UINT64_MAX - BLOCK_2MB + 1ULL, UINT64_MAX - PAGE_SIZE + 1ULL, MEM_PERM_RW) == 0);

    free(anon_data);
    free(code_bytes);
    free_test_guest(g);
    puts("mremap-dontunmap-check: high-VA anon & cross-boundary low->high is_cow .text PASS");
}

int main(void) {
    test_mremap_validation();
    test_mremap_dontunmap_anonymous();
    test_mremap_dontunmap_is_cow_text_and_mprotect();
    test_mremap_dontunmap_private_file_and_mprotect_upgrade();
    test_mremap_dontunmap_high_va_and_cross_boundary();
    return 0;
}
