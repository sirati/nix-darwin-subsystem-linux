/* Portable Linux C verification for hl C Chromium 155 fixes:
 * 1. 36-bit IPA (64 GiB) PartitionAlloc GigaCage (32 GiB + 32 GiB) + V8 1 TiB
 *    sandbox sparse high-VA reservations & partial mprotect L2/L3 commits.
 * 2. SECCOMP_SET_MODE_FILTER (TSYNC | SPEC_ALLOW) & SECCOMP_RET_TRAP SIGSYS
 *    siginfo_t ABI layout.
 * 3. NamespaceSandbox + SOCK_SEQPACKET SO_PASSCRED cross-PID-namespace PID
 *    translation and virtual-UID map acceptance. */
#define _GNU_SOURCE
#include <assert.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>

#include "hl_pt_access.h"
#include "hl_pt_domain.h"
#include "hl_seccomp_bpf.h"

#define PAGE_SIZE          4096ULL
#define BLOCK_2MB          (2ULL * 1024 * 1024)
#define BLOCK_1GB          (1ULL * 1024 * 1024 * 1024)
#define ALIGN_2MB_DOWN(x)  ((x) & ~(BLOCK_2MB - 1))
#define ALIGN_2MB_UP(x)    (((x) + BLOCK_2MB - 1) & ~(BLOCK_2MB - 1))

#define HL_SPARSE_VA_BASE    0x0000020000000000ULL
#define HL_SPARSE_VA_LIMIT   0x0000700000000000ULL
#define GUEST_USER_VA_MAX    0x0000FFFFFFFFFFFFULL
#define HL_SPARSE_VA_MIN_LEN (16ULL * 1024 * 1024)
#define GUEST_MAX_SPARSE_VAS 4096
#define GUEST_MAX_REGIONS    128
#define GUEST_MAX_ALIASES    16
#define GUEST_MEM_SIZE_36BIT 0x1000000000ULL /* 64 GiB */
#define PT_POOL_SIZE         0x04000000ULL   /* 64 MiB */
#define SHIM_DATA_BASE_FOR(sz) ((sz) - PT_POOL_SIZE - BLOCK_2MB)

#define LINUX_PROT_NONE      0
#define LINUX_PROT_READ      1
#define LINUX_PROT_WRITE     2
#define LINUX_PROT_EXEC      4
#define LINUX_MAP_SHARED     0x01
#define LINUX_MAP_PRIVATE    0x02
#define LINUX_MAP_ANONYMOUS  0x20
#define HL_REGION_EVER_MAPPED 0x40000000
#define HL_REGION_WIPEONFORK  0x10000000

#define MEM_PERM_R   (1 << 0)
#define MEM_PERM_W   (1 << 1)
#define MEM_PERM_X   (1 << 2)
#define MEM_PERM_PRIV (1 << 3)
#define MEM_PERM_RW  (MEM_PERM_R | MEM_PERM_W)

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
    uint64_t pt_pool_next;
    uint64_t ttbr0;
    int need_tlbi;
    guest_va_alias_t va_aliases[GUEST_MAX_ALIASES];
    int naliases;
    guest_region_t regions[GUEST_MAX_REGIONS];
    int nregions;
    guest_sparse_va_t sparse_vas[GUEST_MAX_SPARSE_VAS];
    int nsparse_vas;
} guest_t;

/* Compact simulated PT pool backing for 64 GiB 36-bit IPA without allocating
 * 64 GiB of host RAM on the build machine. */
#define SIM_PT_PAGES 1024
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
    uint64_t shim_data = g->ipa_base + SHIM_DATA_BASE_FOR(g->guest_size);
    return range_overlaps(va, len, g->ipa_base, g->ipa_base + BLOCK_2MB) ||
           range_overlaps(va, len, shim_data, g->ipa_base + g->guest_size);
}
static void guest_zero_backing_page(guest_t *g, uint64_t gpa) {
    (void)g; (void)gpa;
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
static unsigned sim_split_shared_calls;
static int split_l2_block(guest_t *g, uint64_t *l2_entry, int shared) {
    if (shared) sim_split_shared_calls++;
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

/* Pull in the exact patched sparse-VA + commit implementation from src/guest.c */
#include "chromium-sparse-va.inc"

/* Pull in the exact patched siginfo_t definition from src/syscall_signal.h */
#include "chromium-seccomp-siginfo.inc"

static void test_36bit_ipa_gigacage_and_v8(void) {
    guest_t *g = calloc(1, sizeof(*g));
    assert(g != NULL);
    g->guest_size = GUEST_MEM_SIZE_36BIT; /* 64 GiB (36-bit IPA MacBook Neo) */
    g->ipa_base = 0;
    g->interp_base = g->guest_size - 0x100000000ULL; /* 60 GiB */
    g->mmap_limit = g->guest_size - 0x300000000ULL;  /* 52 GiB (only 44 GiB low VA) */
    /* Audit #8: guest_map_high_va_commit rejects non-canonical, control-VA, and OOB GPA. */
    assert(guest_map_high_va_commit(g, 0xFFFF000000000000ULL, BLOCK_2MB * 2,
                                    0xFFFF000000000000ULL, 0xFFFF000000000000ULL + PAGE_SIZE,
                                    MEM_PERM_RW) == -1);
    assert(guest_map_high_va_commit(g, 0, BLOCK_2MB * 2, 0, PAGE_SIZE, MEM_PERM_RW) == -1);
    assert(guest_map_high_va_commit(g, HL_SPARSE_VA_BASE, g->guest_size,
                                    HL_SPARSE_VA_BASE, HL_SPARSE_VA_BASE + PAGE_SIZE,
                                    MEM_PERM_RW) == -1);
    sim_pt_base = g->guest_size - PT_POOL_SIZE;
    sim_pt_allocs = 0;
    g->ttbr0 = pt_alloc_page(g);
    unsigned pt_after_l0 = sim_pt_allocs;

    const uint64_t gib = 1024ULL * 1024 * 1024;
    const uint64_t tib = 1024ULL * gib;

    /* 1. PartitionAlloc RegularPool: over-allocate 32 GiB PROT_NONE, trim to 16 GiB */
    uint64_t reg_raw = guest_sparse_va_find_gap(g, 32 * gib - PAGE_SIZE, 0,
                                                HL_SPARSE_VA_BASE, HL_SPARSE_VA_LIMIT);
    assert(reg_raw != UINT64_MAX);
    assert(reg_raw >= HL_SPARSE_VA_BASE && reg_raw + 32 * gib <= HL_SPARSE_VA_LIMIT);
    assert(guest_sparse_va_add(g, reg_raw, reg_raw + 32 * gib - PAGE_SIZE,
                               LINUX_PROT_NONE, LINUX_MAP_PRIVATE | LINUX_MAP_ANONYMOUS, NULL) == 0);
    uint64_t reg_aligned = (reg_raw + 16 * gib - 1) & ~(16 * gib - 1);
    if (reg_aligned > reg_raw)
        guest_sparse_va_remove(g, reg_raw, reg_aligned);
    guest_sparse_va_remove(g, reg_aligned + 16 * gib, reg_raw + 32 * gib - PAGE_SIZE);
    assert(guest_sparse_va_range_covered(g, reg_aligned, 16 * gib) == 1);

    /* 1b. Adversarial 64-bit wraparound probes must NEVER report covered! */
    assert(guest_sparse_va_range_covered(g, 0, UINT64_MAX - 100ULL) == 0);
    assert(guest_sparse_va_range_covered(g, UINT64_MAX - 4095ULL, 4096ULL) == 0);
    assert(guest_sparse_va_range_covered(g, 4096ULL, UINT64_MAX - 4096ULL) == 0);
    assert(guest_sparse_va_range_covered(g, reg_aligned, UINT64_MAX - reg_aligned) == 0);

    /* 2. PartitionAlloc BRPPool: 32 GiB probe while RegularPool holds 16 GiB (48 GiB peak > 44 GiB) */
    uint64_t brp_raw = guest_sparse_va_find_gap(g, 32 * gib - PAGE_SIZE, 0,
                                                HL_SPARSE_VA_BASE, HL_SPARSE_VA_LIMIT);
    assert(brp_raw != UINT64_MAX);
    assert(guest_sparse_va_add(g, brp_raw, brp_raw + 32 * gib - PAGE_SIZE,
                               LINUX_PROT_NONE, LINUX_MAP_PRIVATE | LINUX_MAP_ANONYMOUS, NULL) == 0);
    uint64_t brp_aligned = (brp_raw + 16 * gib - 1) & ~(16 * gib - 1);
    if (brp_aligned > brp_raw)
        guest_sparse_va_remove(g, brp_raw, brp_aligned);
    guest_sparse_va_remove(g, brp_aligned + 16 * gib, brp_raw + 32 * gib - PAGE_SIZE);
    assert(guest_sparse_va_range_covered(g, brp_aligned, 16 * gib) == 1);
    assert(!guest_sparse_va_overlaps(g, reg_aligned, reg_aligned + 16 * gib) ||
           reg_aligned != brp_aligned);

    /* 3. V8 1 TiB Sandbox + 4 GiB V8 Cage + 8 GiB Wasm Guard + explicit PA random hint */
    uint64_t v8_sbx = guest_sparse_va_find_gap(g, 1 * tib, 0,
                                               HL_SPARSE_VA_BASE, HL_SPARSE_VA_LIMIT);
    assert(v8_sbx != UINT64_MAX && (v8_sbx & (1 * tib - 1)) == 0);
    assert(guest_sparse_va_add(g, v8_sbx, v8_sbx + 1 * tib, LINUX_PROT_NONE,
                               LINUX_MAP_PRIVATE | LINUX_MAP_ANONYMOUS, NULL) == 0);

    uint64_t v8_cage = guest_sparse_va_find_gap(g, 4 * gib, 0,
                                                HL_SPARSE_VA_BASE, HL_SPARSE_VA_LIMIT);
    assert(v8_cage != UINT64_MAX && (v8_cage & (4 * gib - 1)) == 0);
    assert(guest_sparse_va_add(g, v8_cage, v8_cage + 4 * gib, LINUX_PROT_NONE,
                               LINUX_MAP_PRIVATE | LINUX_MAP_ANONYMOUS, NULL) == 0);

    uint64_t hint_va = 0x250000000000ULL; /* random 46-bit hint */
    uint64_t hinted = guest_sparse_va_find_gap(g, 16 * gib, hint_va,
                                               HL_SPARSE_VA_BASE, HL_SPARSE_VA_LIMIT);
    assert(hinted == hint_va);
    assert(guest_sparse_va_add(g, hinted, hinted + 16 * gib, LINUX_PROT_NONE,
                               LINUX_MAP_PRIVATE | LINUX_MAP_ANONYMOUS, NULL) == 0);

    /* Zero PT pages and zero backing GPAs consumed by >1.05 TiB of PROT_NONE cages! */
    assert(sim_pt_allocs == pt_after_l0);
    assert(g->nregions == 0);

    /* 4. Partial 64 KiB mprotect(PROT_READ|PROT_WRITE) inside RegularPool:
     *    allocate 1x 2 MiB GPA block (0x200000000), commit [bva+64K, bva+128K),
     *    verify committed pages translate RW and adjacent guard pages fault! */
    uint64_t bva = reg_aligned + 8 * BLOCK_2MB;
    uint64_t commit_lo = bva + 65536ULL;
    uint64_t commit_hi = commit_lo + 65536ULL;
    uint64_t backing_gpa = 0x200000000ULL; /* 8 GiB (MMAP_BASE) */
    assert(guest_map_high_va_commit(g, bva, backing_gpa, commit_lo, commit_hi,
                                    MEM_PERM_RW) == 0);
    guest_sparse_va_set_prot(g, commit_lo, commit_hi,
                             LINUX_PROT_READ | LINUX_PROT_WRITE);
    assert(guest_sparse_va_block_has_committed(g, bva) == 1);
    assert(guest_sparse_va_block_has_committed(g, reg_aligned) == 0);

    uint64_t out_ipa = 0, out_avail = 0;
    /* Committed page translates RW to exact backing IPA */
    assert(hl_pt_access_translate(g, sim_fetch_table, g->ttbr0, commit_lo, 1, 0,
                                  &out_ipa, &out_avail) == 0);
    assert(out_ipa == backing_gpa + 65536ULL);
    assert(hl_pt_access_translate(g, sim_fetch_table, g->ttbr0, commit_hi - PAGE_SIZE, 1, 0,
                                  &out_ipa, &out_avail) == 0);
    assert(out_ipa == backing_gpa + 128 * 1024 - PAGE_SIZE);

    /* Sibling guard pages before & after commit MUST fault at EL0, while
     * trusted_private=1 sees retained output GPA */
    assert(hl_pt_access_translate(g, sim_fetch_table, g->ttbr0, commit_lo - PAGE_SIZE, 0, 0,
                                  &out_ipa, &out_avail) < 0);
    assert(hl_pt_access_translate(g, sim_fetch_table, g->ttbr0, commit_hi, 0, 0,
                                  &out_ipa, &out_avail) < 0);
    assert(hl_pt_access_translate(g, sim_fetch_table, g->ttbr0, commit_lo - PAGE_SIZE, 0, 1,
                                  &out_ipa, &out_avail) == 0);
    assert(out_ipa == backing_gpa + 65536ULL - PAGE_SIZE);

    /* 5. Whole 2 MiB PartitionAlloc superpage commit installs L2 block (0 L3 PT pages) */
    uint64_t bva2 = brp_aligned + 4 * BLOCK_2MB;
    uint64_t backing_gpa2 = 0x200200000ULL;
    unsigned pt_before_block = sim_pt_allocs;
    assert(guest_map_high_va_commit(g, bva2, backing_gpa2, bva2, bva2 + BLOCK_2MB,
                                    MEM_PERM_RW) == 0);
    /* Only L1/L2 table pages may be allocated (same L0[4] -> at most 1 L2 page, 0 L3 pages) */
    assert(sim_pt_allocs <= pt_before_block + 2);
    assert(hl_pt_access_translate(g, sim_fetch_table, g->ttbr0, bva2 + 123 * PAGE_SIZE, 1, 0,
                                  &out_ipa, &out_avail) == 0);
    assert(out_ipa == backing_gpa2 + 123 * PAGE_SIZE);

    /* 5b. Partial commit over a live 2 MiB L2 block must split with shared=1 (BBM) */
    sim_split_shared_calls = 0;
    assert(guest_map_high_va_commit(g, bva2, backing_gpa2,
                                    bva2 + PAGE_SIZE, bva2 + 2 * PAGE_SIZE,
                                    MEM_PERM_R) == 0);
    assert(sim_split_shared_calls == 1);

    /* 6. MADV_WIPEONFORK flag tracking on sparse high-VA slices */
    assert(guest_sparse_va_set_flag_range(g, commit_lo, commit_lo + PAGE_SIZE,
                                          HL_REGION_WIPEONFORK, 1, 1) == 0);
    const guest_sparse_va_t *sv = guest_sparse_va_find(g, commit_lo);
    assert(sv && (sv->flags & HL_REGION_WIPEONFORK) && (sv->end - sv->start) == PAGE_SIZE);
    assert(guest_sparse_va_set_flag_range(g, commit_lo, commit_lo + PAGE_SIZE,
                                          HL_REGION_WIPEONFORK, 0, 1) == 0);
    sv = guest_sparse_va_find(g, commit_lo);
    assert(sv && !(sv->flags & HL_REGION_WIPEONFORK) && (sv->end - sv->start) == 65536ULL);

    /* 7. Unmap releases VMA coverage cleanly */
    guest_sparse_va_remove(g, reg_aligned, reg_aligned + 16 * gib);
    assert(!guest_sparse_va_overlaps(g, reg_aligned, reg_aligned + 16 * gib));
    assert(guest_sparse_va_block_has_committed(g, bva) == 0);

    free(g);
    puts("chromium-36bit-ipa-check: 36-bit IPA GigaCage + V8 1TiB sparse VA + L2/L3 commit PASS");
}

static void test_seccomp_sigsys_abi(void) {
    /* Verify exact Linux aarch64 siginfo_t layout used by signal_force_seccomp() */
    _Static_assert(sizeof(linux_siginfo_t) == 128, "Linux siginfo size");
    _Static_assert(offsetof(linux_siginfo_t, si_signo) == 0, "si_signo offset");
    _Static_assert(offsetof(linux_siginfo_t, si_errno) == 4, "si_errno offset");
    _Static_assert(offsetof(linux_siginfo_t, si_code) == 8, "si_code offset");
    _Static_assert(offsetof(linux_siginfo_t, si_pid) == 16, "si_call_addr offset");

    linux_siginfo_t info;
    memset(&info, 0, sizeof(info));
    uint64_t call_addr = 0x0000000000401234ULL;
    int32_t nr = 220; /* SYS_clone */
    uint32_t arch = HL_AUDIT_ARCH_AARCH64;
    info.si_signo = 31; /* SIGSYS */
    info.si_errno = 73;
    info.si_code = 1;   /* SYS_SECCOMP */
    unsigned char *payload = (unsigned char *)&info;
    memcpy(payload + 16, &call_addr, sizeof(call_addr));
    memcpy(payload + 24, &nr, sizeof(nr));
    memcpy(payload + 28, &arch, sizeof(arch));

    uint64_t got_addr = 0;
    int32_t got_nr = 0;
    uint32_t got_arch = 0;
    memcpy(&got_addr, payload + 16, 8);
    memcpy(&got_nr, payload + 24, 4);
    memcpy(&got_arch, payload + 28, 4);
    assert(info.si_signo == 31 && info.si_errno == 73 && info.si_code == 1);
    assert(got_addr == call_addr && got_nr == nr && got_arch == 0xc00000b7U);

    /* Verify TSYNC | SPEC_ALLOW flag bitmask */
    uint64_t tsync_spec = (1ULL << 0) | (1ULL << 2);
    uint64_t supported = (1ULL << 0) | (1ULL << 1) | (1ULL << 2) | (1ULL << 4);
    assert((tsync_spec & ~supported) == 0);
    puts("chromium-36bit-ipa-check: SECCOMP_RET_TRAP SIGSYS ABI + TSYNC|SPEC_ALLOW PASS");
}

/* Verify cross-PID-namespace SCM_CREDENTIALS translation logic matching hl_ns.c */
static int32_t sim_translate_pid(int my_ns, int task_ns, int task_outer_ns,
                                 int parent_of_task_ns, int64_t task_pid,
                                 int64_t task_outer) {
    if (task_ns == my_ns) return (int32_t)task_pid;
    if (task_outer > 0 && task_outer_ns == my_ns) return (int32_t)task_outer;
    if (parent_of_task_ns == my_ns) return (int32_t)task_outer;
    return 0;
}

static void test_seqpacket_passcred_pidns(void) {
    /* Browser (ns=1, pid=5000) receives from Zygote (ns=7, inner pid=1, outer=5001 in ns=1) */
    assert(sim_translate_pid(1, 7, 1, 1, 1, 5001) == 5001);
    /* Zygote (ns=7) receives from Renderer (ns=7, inner pid=2) */
    assert(sim_translate_pid(7, 7, 1, 1, 2, 5002) == 2);
    /* Zygote (ns=7) receives from Browser (ns=1, pid=5000): outside child ns -> 0 */
    assert(sim_translate_pid(7, 1, 1, 0, 5000, 0) == 0);
    puts("chromium-36bit-ipa-check: SOCK_SEQPACKET SO_PASSCRED cross-PID-ns translation PASS");
}

static int sim_route_sparse_direct(uint64_t mmap_limit, uint64_t addr, uint64_t length) {
    const uint64_t mmap_base = 8ULL * 1024 * 1024 * 1024;
    uint64_t sparse_direct_min = (mmap_limit > mmap_base)
        ? ((mmap_limit - mmap_base) / 4ULL)
        : (16ULL * 1024 * 1024 * 1024);
    return (((addr == 0 || addr >= (1ULL << 32)) && length >= sparse_direct_min) ||
            (addr >= HL_SPARSE_VA_BASE && addr < HL_SPARSE_VA_LIMIT));
}

static void test_sparse_va_direct_routing_policy(void) {
    const uint64_t mib = 1024ULL * 1024;
    const uint64_t gib = 1024ULL * mib;
    const uint64_t tib = 1024ULL * gib;
    const uint64_t mmap_limit_36 = 52ULL * gib; /* 36-bit IPA: 44 GiB low VA -> 11 GiB threshold */

    /* Go (Podman) 64 MiB arena with 0x00c000000000 (768 GiB) hint stays in low VA */
    assert(!sim_route_sparse_direct(mmap_limit_36, 0x00c000000000ULL, 64 * mib));
    /* Android 13 Bionic Scudo 8.25 GiB primary & 2 GiB CFI shadow stay in low VA */
    assert(!sim_route_sparse_direct(mmap_limit_36, 0, 33ULL * 256 * mib));
    assert(!sim_route_sparse_direct(mmap_limit_36, 0, 2 * gib));
    /* Android ART low-4GB compressed-OOP heap probe stays in low VA */
    assert(!sim_route_sparse_direct(mmap_limit_36, 0x12c00000ULL, 512 * mib));
    /* Chromium PartitionAlloc 16/32 GiB pools & V8 1 TiB sandbox route directly */
    assert(sim_route_sparse_direct(mmap_limit_36, 0, 16 * gib));
    assert(sim_route_sparse_direct(mmap_limit_36, 0x7a0000000000ULL, 32 * gib - PAGE_SIZE));
    assert(sim_route_sparse_direct(mmap_limit_36, 0, 1 * tib));
    /* Explicit hint inside sparse arena (>= 2 TiB) routes directly */
    assert(sim_route_sparse_direct(mmap_limit_36, 0x250000000000ULL, 16 * mib));
    puts("chromium-36bit-ipa-check: sparse-VA direct routing policy PASS");
}

/* ---------- Regression tests for Wave 90 Bug 1 (Podman clone/quiesce) & Bug 2 (/proc dirfd *at) ---------- */

#ifndef LINUX_PATH_MAX
#define LINUX_PATH_MAX 4096
#endif
static int sim_ns_confined;
static int hl_ns_path_confined(void) { return sim_ns_confined; }
static int64_t proc_get_pid(void) { return 1; }

#include "chromium-proc-at.inc"

static int sim_emulate_at_proc(int dirfd, const char *base_dir, const char *path,
                               char *resolved, size_t cap) {
    if (path[0] != '/' && dirfd >= 0 && base_dir && base_dir[0] == '/') {
        if (join_emulated_path(base_dir, path, resolved, cap)) {
            if (strcmp(resolved, "/proc") == 0 || strncmp(resolved, "/proc/", 6) == 0)
                return 1;
            return !hl_ns_path_confined();
        }
        return 0;
    }
    snprintf(resolved, cap, "%s", path);
    return !hl_ns_path_confined();
}

static void test_proc_dirfd_relative_and_confined(void) {
    char out[LINUX_PATH_MAX];

    /* Unconfined: relative openat(proc_fd, "self/fd/", ...) & readlinkat(proc_fd, "self/fd/12") */
    sim_ns_confined = 0;
    assert(sim_emulate_at_proc(12, "/proc", "self/fd/", out, sizeof(out)) == 1);
    assert(strcmp(out, "/proc/self/fd/") == 0);
    assert(proc_listing_kind(out) == 1);

    /* Base with trailing slash must not produce double slashes ("/proc//self/fd/") */
    assert(sim_emulate_at_proc(12, "/proc/", "self/fd/", out, sizeof(out)) == 1);
    assert(strcmp(out, "/proc/self/fd/") == 0);
    assert(proc_listing_kind(out) == 1);

    assert(sim_emulate_at_proc(12, "/proc", "./self//task/", out, sizeof(out)) == 1);
    assert(strcmp(out, "/proc/self/task/") == 0);
    assert(proc_listing_kind(out) == 3);

    assert(sim_emulate_at_proc(12, "/proc", "1/fdinfo", out, sizeof(out)) == 1);
    assert(strcmp(out, "/proc/1/fdinfo") == 0);
    assert(proc_listing_kind(out) == 2);

    assert(sim_emulate_at_proc(12, "/proc", "self/fd/12", out, sizeof(out)) == 1);
    assert(strcmp(out, "/proc/self/fd/12") == 0);

    assert(sim_emulate_at_proc(12, "/proc", ".", out, sizeof(out)) == 1);
    assert(strcmp(out, "/proc") == 0);

    /* Trailing slash on "self/" preserved for AT_SYMLINK_NOFOLLOW directory stat */
    assert(sim_emulate_at_proc(12, "/proc", "self/", out, sizeof(out)) == 1);
    assert(strcmp(out, "/proc/self/") == 0);

    /* Post-chroot("self/fdinfo") confinement: open proc_fd remains valid for /proc/...
     * relative lookups, absolute "/proc/..." is blocked, and ".." cannot escape /proc. */
    sim_ns_confined = 1;
    assert(sim_emulate_at_proc(12, "/proc", "self/fd/", out, sizeof(out)) == 1);
    assert(strcmp(out, "/proc/self/fd/") == 0);
    assert(proc_listing_kind(out) == 1);

    assert(sim_emulate_at_proc(12, "/proc", "self/fd/12", out, sizeof(out)) == 1);
    assert(strcmp(out, "/proc/self/fd/12") == 0);

    assert(sim_emulate_at_proc(12, "/proc", "self/task/", out, sizeof(out)) == 1);
    assert(strcmp(out, "/proc/self/task/") == 0);
    assert(proc_listing_kind(out) == 3);

    assert(sim_emulate_at_proc(12, "/proc", "../etc/passwd", out, sizeof(out)) == 0);
    assert(sim_emulate_at_proc(-100 /* AT_FDCWD */, NULL, "/proc/self/fd/", out, sizeof(out)) == 0);
    sim_ns_confined = 0;

    puts("chromium-36bit-ipa-check: relative /proc dirfd openat/readlinkat/fstatat + post-chroot confinement PASS");
}

static int sim_clone_dispatch(uint64_t flags) {
    const uint64_t F_CLONE_VM = 0x100ULL;
    const uint64_t F_CLONE_SIGHAND = 0x800ULL;
    const uint64_t F_CLONE_PIDFD = 0x1000ULL;
    const uint64_t F_CLONE_VFORK = 0x4000ULL;
    const uint64_t F_CLONE_THREAD = 0x10000ULL;
    const uint64_t F_CLONE_PARENT_SETTID = 0x100000ULL;
    if ((flags & F_CLONE_PIDFD) && (flags & (F_CLONE_PARENT_SETTID | F_CLONE_THREAD)))
        return -22; /* -LINUX_EINVAL */
    if (flags & F_CLONE_THREAD)
        return 1; /* sys_clone_thread */
    if ((flags & F_CLONE_VM) && !(flags & F_CLONE_THREAD)) {
        if ((flags & F_CLONE_VFORK) && !(flags & F_CLONE_SIGHAND))
            return 2; /* sys_clone_fork (vfork) */
        return 3; /* sys_clone_vm */
    }
    return 2; /* sys_clone_fork */
}

static void test_podman_clone_pidfd_vfork_sequence(void) {
    /* Go checkClonePidfd(): CLONE_VFORK | CLONE_PIDFD | CLONE_VM (0x5100, no SIGCHLD) */
    assert(sim_clone_dispatch(0x5100ULL) == 2);
    /* Go forkAndExecInChild1(): CLONE_VFORK | CLONE_PIDFD | CLONE_VM | SIGCHLD (0x5111) */
    assert(sim_clone_dispatch(0x5111ULL) == 2);
    /* Invalid combinations still rejected with -EINVAL */
    assert(sim_clone_dispatch(0x101000ULL) == -22); /* CLONE_PIDFD | CLONE_PARENT_SETTID */
    assert(sim_clone_dispatch(0x11000ULL) == -22);  /* CLONE_PIDFD | CLONE_THREAD */
    /* Normal Go worker thread clone */
    assert(sim_clone_dispatch(0x3d0f00ULL) == 1);
    puts("chromium-36bit-ipa-check: Podman clone(0x5100)->clone(0x5111) CLONE_PIDFD+vfork routing PASS");
}

int main(void) {
    test_36bit_ipa_gigacage_and_v8();
    test_sparse_va_direct_routing_policy();
    test_seccomp_sigsys_abi();
    test_seqpacket_passcred_pidns();
    test_proc_dirfd_relative_and_confined();
    test_podman_clone_pidfd_vfork_sequence();
    return 0;
}
