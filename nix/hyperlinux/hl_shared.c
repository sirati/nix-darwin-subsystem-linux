/* Embedded Rust backing + HVF maps. Host sockets carry bootstrap and bells only.
 * mmap_lock serializes changes with fork, exec, munmap and mprotect. The private
 * lock protects resolver readers; it is never held while acquiring shm_lock. */
#ifdef HL_WC_SHARED_TEST
#include "shared-test-platform.h"
#include <sys/stat.h>
#include <sys/param.h>
#include <fcntl.h>
#include <stdio.h>
#else
#include "hl_shared.h"
#include "hl_seals.h"
#include "hl_copy.h"
#include "vfs.h"
#include <sys/stat.h>
#include <sys/param.h>
#include <libkern/OSCacheControl.h>
#ifdef __APPLE__
#include <sys/clonefile.h>
#endif
#include "wc_hyperlinux.h"
#include "syscall.h"
#include "syscall_internal.h"
#include "fd_object.h"
#include <Hypervisor/Hypervisor.h>
#include "hl_hvmap.h"
#include <pthread.h>
#include <errno.h>
#include <stdlib.h>
#include <unistd.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#endif

#include <dirent.h>
#include <stdatomic.h>
#include <string.h>
#include <sys/file.h>
#include <time.h>

#define BLOCK (2ULL*1024*1024)
#define HL_COW_COALESCE_MAX (64ULL*1024*1024)
#define HL_RO_CACHE_MAX_BYTES (512ULL*1024*1024)
#define HL_RO_CACHE_DEFAULT_BUDGET_BYTES (2048ULL*1024*1024)
#define HL_RO_CACHE_DEFAULT_MAX_AGE_SEC  (14LL * 24 * 3600)
#define HL_RO_CACHE_DEFAULT_PRUNE_INTERVAL_SEC 30LL
#define HL_RO_CACHE_TMP_STALE_SEC        3600LL
#define HL_RO_CACHE_SAME_VOL_PARENT      "/nix/var/cache/waycompose"

#ifdef __APPLE__
#define HL_STAT_ATIME_SEC(st)  ((st)->st_atimespec.tv_sec)
#define HL_STAT_MTIME_SEC(st)  ((st)->st_mtimespec.tv_sec)
#define HL_STAT_MTIME_NSEC(st) ((st)->st_mtimespec.tv_nsec)
#define HL_STAT_CTIME_SEC(st)  ((st)->st_ctimespec.tv_sec)
#define HL_STAT_CTIME_NSEC(st) ((st)->st_ctimespec.tv_nsec)
#else
#define HL_STAT_ATIME_SEC(st)  ((st)->st_atim.tv_sec)
#define HL_STAT_MTIME_SEC(st)  ((st)->st_mtim.tv_sec)
#define HL_STAT_MTIME_NSEC(st) ((st)->st_mtim.tv_nsec)
#define HL_STAT_CTIME_SEC(st)  ((st)->st_ctim.tv_sec)
#define HL_STAT_CTIME_NSEC(st) ((st)->st_ctim.tv_nsec)
#endif

#ifdef O_NOFOLLOW_ANY
#define HL_RO_CACHE_NOFOLLOW O_NOFOLLOW_ANY
#else
#define HL_RO_CACHE_NOFOLLOW O_NOFOLLOW
#endif
typedef struct owner {
    wc_hl_backing *backing;
    wc_hl_mapping map;
    uint64_t ipa, span;
    int refs, writable, retired, stage2_removed, ipa_tracked;
    int exec_stage2, is_cow_owner;
    int32_t fork_idx;
    _Atomic int pins;
    int seal_fd;
    uint64_t seal_id;
    dev_t dev; ino_t ino;
    void *prime;
    char guest_path[64];
    struct owner *retained_next;
} owner;
typedef struct view {
    uint64_t va, end, offset;
    int prot, is_cow;
    owner *o;
    struct view *next;
} view;
typedef struct {
    uint64_t lo, hi;
} ipa_range;

static view *views;
static owner *retained;
static pthread_rwlock_t lock = PTHREAD_RWLOCK_INITIALIZER;

/* Sorted view index (by va, non-overlapping) for O(log N) lookup in
 * hl_wc_resolve / hl_wc_cow_writable / hl_wc_contains / hl_wc_overlaps /
 * split_at / hl_wc_unmap / hl_wc_protect. */
static view **view_arr;
static size_t view_len, view_cap;
static _Atomic size_t view_count_atomic;
static _Atomic uint32_t cow_view_count;

/* Sorted active-IPA array + coalescing free list + next-fit cursor for
 * O(1)/O(log M) find_ipa() and O(log M) hl_wc_ipa_busy(). */
static ipa_range *ipa_used;
static size_t ipa_used_len;
#ifndef HL_WC_SHARED_TEST
static size_t ipa_used_cap;
#endif
static ipa_range *ipa_free;
static size_t ipa_free_len, ipa_free_cap;
static uint64_t ipa_free_max;
static uint64_t ipa_win_lo, ipa_win_hi, ipa_cursor;

#ifndef HL_WC_SHARED_TEST
static uint64_t ipa_granule(void) {
    static _Atomic uint64_t cached;
    uint64_t g = atomic_load_explicit(&cached, memory_order_relaxed);
    if (g) return g;
    long p = sysconf(_SC_PAGESIZE);
    g = (p >= 4096 && (p & (p - 1)) == 0) ? (uint64_t)p : 16384ULL;
    atomic_store_explicit(&cached, g, memory_order_relaxed);
    return g;
}
#endif

static int overlap(uint64_t a, uint64_t b, uint64_t c, uint64_t d) {
    return a < d && c < b;
}

static int range_reserve(ipa_range **arr, size_t *cap, size_t need) {
    if (need <= *cap) return 0;
    size_t ncap = *cap ? *cap * 2 : 64;
    while (ncap < need) ncap *= 2;
    ipa_range *n = realloc(*arr, ncap * sizeof(*n));
    if (!n) return -1;
    *arr = n;
    *cap = ncap;
    return 0;
}

static size_t range_lower_bound_hi(const ipa_range *arr, size_t len, uint64_t lo) {
    size_t l = 0, r = len;
    while (l < r) {
        size_t m = l + (r - l) / 2;
        if (arr[m].hi <= lo) l = m + 1;
        else r = m;
    }
    return l;
}

static size_t range_lower_bound_lo(const ipa_range *arr, size_t len, uint64_t lo) {
    size_t l = 0, r = len;
    while (l < r) {
        size_t m = l + (r - l) / 2;
        if (arr[m].lo < lo) l = m + 1;
        else r = m;
    }
    return l;
}

#ifndef HL_WC_SHARED_TEST
static void ipa_free_subtract_locked(uint64_t lo, uint64_t hi) {
    if (lo >= hi || ipa_free_len == 0) return;
    size_t idx = range_lower_bound_hi(ipa_free, ipa_free_len, lo);
    while (idx < ipa_free_len && ipa_free[idx].lo < hi) {
        ipa_range f = ipa_free[idx];
        if (f.lo >= lo && f.hi <= hi) {
            if (idx + 1 < ipa_free_len)
                memmove(&ipa_free[idx], &ipa_free[idx + 1], (ipa_free_len - idx - 1) * sizeof(*ipa_free));
            ipa_free_len--;
        } else if (f.lo < lo && f.hi > hi) {
            ipa_free[idx].hi = lo;
            if (range_reserve(&ipa_free, &ipa_free_cap, ipa_free_len + 1) == 0) {
                if (idx + 1 < ipa_free_len)
                    memmove(&ipa_free[idx + 2], &ipa_free[idx + 1], (ipa_free_len - idx - 1) * sizeof(*ipa_free));
                ipa_free[idx + 1] = (ipa_range){ .lo = hi, .hi = f.hi };
                ipa_free_len++;
            }
            break;
        } else if (f.lo < lo) {
            ipa_free[idx].hi = lo;
            idx++;
        } else {
            ipa_free[idx].lo = hi;
            break;
        }
    }
}

static int ipa_insert_locked(uint64_t lo, uint64_t hi) {
    if (lo >= hi) return 0;
    size_t idx = range_lower_bound_lo(ipa_used, ipa_used_len, lo);
    if (range_reserve(&ipa_used, &ipa_used_cap, ipa_used_len + 1) < 0) return -1;
    if (idx < ipa_used_len)
        memmove(&ipa_used[idx + 1], &ipa_used[idx], (ipa_used_len - idx) * sizeof(*ipa_used));
    ipa_used[idx] = (ipa_range){ .lo = lo, .hi = hi };
    ipa_used_len++;
    ipa_free_subtract_locked(lo, hi);
    return 0;
}
#endif

static void ipa_remove_locked(uint64_t lo, uint64_t hi) {
    if (lo >= hi || ipa_used_len == 0) return;
    size_t idx = range_lower_bound_lo(ipa_used, ipa_used_len, lo);
    while (idx < ipa_used_len && ipa_used[idx].lo == lo && ipa_used[idx].hi != hi) idx++;
    if (idx < ipa_used_len && ipa_used[idx].lo == lo && ipa_used[idx].hi == hi) {
        if (idx + 1 < ipa_used_len)
            memmove(&ipa_used[idx], &ipa_used[idx + 1], (ipa_used_len - idx - 1) * sizeof(*ipa_used));
        ipa_used_len--;
    }
    if (ipa_win_lo >= ipa_win_hi || lo < ipa_win_lo || hi > ipa_cursor) return;
        if (hi == ipa_cursor) {
            ipa_cursor = lo;
            while (ipa_free_len > 0 && ipa_free[ipa_free_len - 1].hi == ipa_cursor) {
                ipa_cursor = ipa_free[--ipa_free_len].lo;
            }
            if (ipa_free_len == 0) ipa_free_max = 0;
            return;
        }
        size_t fidx = range_lower_bound_lo(ipa_free, ipa_free_len, lo);
        int merge_left = (fidx > 0 && ipa_free[fidx - 1].hi == lo);
        int merge_right = (fidx < ipa_free_len && ipa_free[fidx].lo == hi);
        uint64_t new_span = hi - lo;
        if (merge_left && merge_right) {
            ipa_free[fidx - 1].hi = ipa_free[fidx].hi;
            new_span = ipa_free[fidx - 1].hi - ipa_free[fidx - 1].lo;
            if (fidx + 1 < ipa_free_len)
                memmove(&ipa_free[fidx], &ipa_free[fidx + 1], (ipa_free_len - fidx - 1) * sizeof(*ipa_free));
            ipa_free_len--;
        } else if (merge_left) {
            ipa_free[fidx - 1].hi = hi;
            new_span = ipa_free[fidx - 1].hi - ipa_free[fidx - 1].lo;
        } else if (merge_right) {
            ipa_free[fidx].lo = lo;
            new_span = ipa_free[fidx].hi - ipa_free[fidx].lo;
        } else if (range_reserve(&ipa_free, &ipa_free_cap, ipa_free_len + 1) == 0) {
            if (fidx < ipa_free_len)
                memmove(&ipa_free[fidx + 1], &ipa_free[fidx], (ipa_free_len - fidx) * sizeof(*ipa_free));
            ipa_free[fidx] = (ipa_range){ .lo = lo, .hi = hi };
            ipa_free_len++;
        }
        if (new_span > ipa_free_max) ipa_free_max = new_span;
}

static int ipa_used_overlaps_locked(uint64_t lo, uint64_t span) {
    if (!span || ipa_used_len == 0) return 0;
    uint64_t hi = (span > UINT64_MAX - lo) ? UINT64_MAX : lo + span;
    size_t idx = range_lower_bound_hi(ipa_used, ipa_used_len, lo);
    return (idx < ipa_used_len && ipa_used[idx].lo < hi) ? 1 : 0;
}

#ifndef HL_WC_SHARED_TEST
/* Search for an IPA congruent to phase modulo align. All candidates
 * are bounded by the guest IPA window (at most 40 bits). */
static uint64_t ipa_align(uint64_t start, uint64_t align, uint64_t phase) {
    return start + ((phase - start) & (align - 1));
}

static uint64_t ipa_find_gap_locked(uint64_t start, uint64_t hi, uint64_t span,
                                    uint64_t align, uint64_t phase) {
    uint64_t cand = ipa_align(start, align, phase);
    if (cand < start || cand > hi || span > hi - cand) return 0;
    size_t idx = range_lower_bound_hi(ipa_used, ipa_used_len, cand);
    while (cand <= hi && span <= hi - cand) {
        if (idx >= ipa_used_len || ipa_used[idx].lo >= cand + span) return cand;
        uint64_t next = ipa_align(ipa_used[idx].hi, align, phase);
        if (next < ipa_used[idx].hi) return 0;
        if (next > cand) cand = next;
        idx++;
    }
    return 0;
}
#endif

static size_t view_lower_bound_end_locked(uint64_t va) {
    size_t l = 0, r = view_len;
    while (l < r) {
        size_t m = l + (r - l) / 2;
        if (view_arr[m]->end <= va) l = m + 1;
        else r = m;
    }
    return l;
}

static size_t view_lower_bound_va_locked(uint64_t va) {
    size_t l = 0, r = view_len;
    while (l < r) {
        size_t m = l + (r - l) / 2;
        if (view_arr[m]->va < va) l = m + 1;
        else r = m;
    }
    return l;
}

static int view_reserve_locked(size_t need) {
    if (need <= view_cap) return 0;
    size_t ncap = view_cap ? view_cap * 2 : 64;
    while (ncap < need) ncap *= 2;
    view **n = realloc(view_arr, ncap * sizeof(*n));
    if (!n) return -1;
    view_arr = n;
    view_cap = ncap;
    return 0;
}

static int view_index_insert_locked(view *v) {
    if (view_reserve_locked(view_len + 1) < 0) return -1;
    size_t idx = view_lower_bound_va_locked(v->va);
    if (idx < view_len)
        memmove(&view_arr[idx + 1], &view_arr[idx], (view_len - idx) * sizeof(*view_arr));
    view_arr[idx] = v;
    view_len++;
    atomic_store_explicit(&view_count_atomic, view_len, memory_order_release);
    if (v->is_cow) atomic_fetch_add_explicit(&cow_view_count, 1, memory_order_release);
    return 0;
}

static void view_index_remove_locked(view *v) {
    size_t idx = view_lower_bound_va_locked(v->va);
    if (idx < view_len && view_arr[idx] == v) {
        if (idx + 1 < view_len)
            memmove(&view_arr[idx], &view_arr[idx + 1], (view_len - idx - 1) * sizeof(*view_arr));
        view_len--;
        atomic_store_explicit(&view_count_atomic, view_len, memory_order_release);
        if (v->is_cow) atomic_fetch_sub_explicit(&cow_view_count, 1, memory_order_release);
    }
}

static view *view_find_locked(uint64_t va) {
    size_t idx = view_lower_bound_end_locked(va);
    if (idx < view_len && va >= view_arr[idx]->va && va < view_arr[idx]->end)
        return view_arr[idx];
#ifdef HL_WC_SHARED_TEST
    if (view_len == 0) {
        for (view *v = views; v; v = v->next)
            if (va >= v->va && va < v->end) return v;
    }
#endif
    return NULL;
}

static int view_overlaps_locked(uint64_t lo, uint64_t hi) {
    size_t idx = view_lower_bound_end_locked(lo);
    if (idx < view_len && view_arr[idx]->va < hi) return 1;
#ifdef HL_WC_SHARED_TEST
    if (view_len == 0) {
        for (view *v = views; v; v = v->next)
            if (overlap(lo, hi, v->va, v->end)) return 1;
    }
#endif
    return 0;
}

static void view_unlink_list_locked(view *target) {
    view **at = &views;
    while (*at) {
        if (*at == target) { *at = target->next; return; }
        at = &(*at)->next;
    }
}

typedef struct access_pin { owner *o; struct access_pin *next; } access_pin;
static _Thread_local hl_wc_access_scope *access_scope;
static void free_owner_locked(owner *o) {
    if (o->ipa_tracked) {
        ipa_remove_locked(o->ipa, o->ipa + o->span);
        o->ipa_tracked = 0;
    }
    hl_wc_seal_untrack(o->seal_fd, o->seal_id);
    if (o->seal_fd >= 0) close(o->seal_fd);
    wc_hl_prime_release(o->prime);
    wc_hl_backing_release(o->backing);
    free(o);
}
static void owner_unpin_locked(owner *o) {
    if (atomic_fetch_sub_explicit(&o->pins, 1, memory_order_acq_rel) == 1 &&
        o->retired && o->stage2_removed) {
        owner **at = &retained;
        while (*at && *at != o) at = &(*at)->retained_next;
        if (*at != o) abort();
        *at = o->retained_next;
        free_owner_locked(o);
    }
}
void hl_wc_access_begin(hl_wc_access_scope *scope) {
    *scope = (hl_wc_access_scope){ .previous = access_scope };
    access_scope = scope;
}
void hl_wc_access_end(hl_wc_access_scope *scope) {
    if (access_scope != scope) abort();
    access_scope = scope->previous;
    access_pin *pin = scope->pins;
    if (!pin) return;
    pthread_rwlock_wrlock(&lock);
    while (pin) {
        access_pin *next = pin->next;
        owner_unpin_locked(pin->o);
        free(pin); pin = next;
    }
    pthread_rwlock_unlock(&lock);
}
void *hl_wc_resolve(uint64_t va, uint64_t *avail, int write, int *found) {
    void *p = NULL;
    if (found) *found = 0;
#ifndef HL_WC_SHARED_TEST
    if (atomic_load_explicit(&view_count_atomic, memory_order_acquire) == 0)
        return NULL;
#endif
    pthread_rwlock_rdlock(&lock);
    view *v = view_find_locked(va);
    if (v) {
        if (found) *found = 1;
        /* No fallback to the primary buffer on access denial. */
        if (access_scope && (v->prot & (write ? LINUX_PROT_WRITE : LINUX_PROT_READ)) &&
            !(write && (v->is_cow || !v->o->writable))) {
            access_pin *pin = access_scope->pins;
            while (pin && pin->o != v->o) pin = pin->next;
            if (!pin) {
                pin = malloc(sizeof(*pin));
                if (pin) {
                    *pin = (access_pin){ .o = v->o, .next = access_scope->pins };
                    access_scope->pins = pin;
                    atomic_fetch_add_explicit(&v->o->pins, 1, memory_order_relaxed);
                }
            }
            if (pin) {
                if (avail) *avail = v->end - va;
                p = (char *)v->o->map.base + v->o->map.data_offset + v->offset + va - v->va;
            }
        }
    }
    pthread_rwlock_unlock(&lock);
    return p;
}
/* Caller holds mmap_lock, so the view cannot be replaced before the
 * permission decision is applied. External mappings never use JIT toggles. */
int hl_wc_contains(uint64_t va) {
#ifndef HL_WC_SHARED_TEST
    if (atomic_load_explicit(&view_count_atomic, memory_order_acquire) == 0)
        return 0;
#endif
    pthread_rwlock_rdlock(&lock);
    int found = view_find_locked(va) != NULL;
    pthread_rwlock_unlock(&lock);
    return found;
}
int hl_wc_overlaps(uint64_t lo, uint64_t len) {
    if (!len || len > UINT64_MAX - lo) return 0;
#ifndef HL_WC_SHARED_TEST
    if (atomic_load_explicit(&view_count_atomic, memory_order_acquire) == 0)
        return 0;
#endif
    uint64_t hi = lo + len;
    pthread_rwlock_rdlock(&lock);
    int found = view_overlaps_locked(lo, hi);
    pthread_rwlock_unlock(&lock);
    return found;
}
int hl_wc_overlaps_non_cow(uint64_t lo, uint64_t len) {
    if (!len || len > UINT64_MAX - lo) return 0;
#ifndef HL_WC_SHARED_TEST
    if (atomic_load_explicit(&view_count_atomic, memory_order_acquire) == 0)
        return 0;
#endif
    uint64_t hi = lo + len;
    int found = 0;
    pthread_rwlock_rdlock(&lock);
    size_t idx = view_lower_bound_end_locked(lo);
    for (size_t i = idx; i < view_len && view_arr[i]->va < hi; i++) {
        if (!view_arr[i]->is_cow) { found = 1; break; }
    }
#ifdef HL_WC_SHARED_TEST
    if (!found && view_len == 0) {
        for (view *v = views; v; v = v->next) {
            if (overlap(lo, hi, v->va, v->end) && !v->is_cow) { found = 1; break; }
        }
    }
#endif
    pthread_rwlock_unlock(&lock);
    return found;
}
int hl_wc_cow_writable(uint64_t va) {
#ifndef HL_WC_SHARED_TEST
    if (atomic_load_explicit(&cow_view_count, memory_order_acquire) == 0)
        return 0;
#endif
    pthread_rwlock_rdlock(&lock);
    view *v = view_find_locked(va);
    int writable = v ? (v->is_cow && (v->prot & LINUX_PROT_WRITE)) : 0;
    pthread_rwlock_unlock(&lock);
    return writable;
}
int hl_wc_fault_matches(uint64_t va, uint64_t ipa) {
#ifndef HL_WC_SHARED_TEST
    if (atomic_load_explicit(&view_count_atomic, memory_order_acquire) == 0)
        return 0;
#endif
    int matched = 0;
    pthread_rwlock_rdlock(&lock);
    view *v = view_find_locked(va);
    if (v) {
        uint64_t expected = v->o->ipa + v->o->map.data_offset +
                            v->offset + va - v->va;
        matched = ipa == expected;
    }
    pthread_rwlock_unlock(&lock);
    return matched;
}
int hl_wc_ipa_busy(uint64_t lo, uint64_t span) {
    if (!span) return 0;
    pthread_rwlock_rdlock(&lock);
    int busy = ipa_used_overlaps_locked(lo, span);
#ifdef HL_WC_SHARED_TEST
    uint64_t hi = (span > UINT64_MAX - lo) ? UINT64_MAX : lo + span;
    for (view *v = views; v && !busy; v = v->next)
        if (overlap(lo, hi, v->o->ipa, v->o->ipa + v->o->span)) busy = 1;
    for (owner *o = retained; o && !busy; o = o->retained_next)
        if (overlap(lo, hi, o->ipa, o->ipa + o->span)) busy = 1;
#endif
    pthread_rwlock_unlock(&lock);
    return busy;
}
#ifndef HL_WC_SHARED_TEST
static uint64_t find_ipa(guest_t *g, uint64_t span, uint64_t align, uint64_t phase) {
    uint64_t gran = ipa_granule();
    if (g->mmap_limit > UINT64_MAX - (0x80000000ULL + BLOCK - 1)) return 0;
    uint64_t lo = (g->mmap_limit + 0x80000000ULL + BLOCK - 1) & ~(BLOCK - 1);
    uint64_t hi = g->interp_base & ~(gran - 1);
    if (lo >= hi || !span || span > hi - lo) return 0;

    /* Ensure window matches this guest layout. Never hold lock across
     * hl_shm_ipa_busy() (lock order is shm_lock -> lock). */
    pthread_rwlock_wrlock(&lock);
    if (ipa_win_lo != lo || ipa_win_hi != hi) {
        ipa_win_lo = lo;
        ipa_win_hi = hi;
        ipa_cursor = lo;
        ipa_free_len = 0;
        ipa_free_max = 0;
    }
    uint64_t cur_cursor = (ipa_cursor >= lo && ipa_cursor <= hi) ? ipa_cursor : lo;
    int try_free = (ipa_free_len > 0 && span <= ipa_free_max);
    pthread_rwlock_unlock(&lock);

    /* 1. Fast path: reuse a coalesced free hole if one fits. */
    uint64_t skip_below = lo;
    while (try_free) {
        uint64_t cand = 0;
        uint64_t seen_max = 0;
        pthread_rwlock_rdlock(&lock);
        size_t start_idx = range_lower_bound_hi(ipa_free, ipa_free_len, skip_below);
        for (size_t i = start_idx; i < ipa_free_len; i++) {
            uint64_t f_orig = ipa_free[i].lo > skip_below ? ipa_free[i].lo : skip_below;
            uint64_t f_lo = ipa_align(f_orig, align, phase);
            if (f_lo >= f_orig && f_lo <= ipa_free[i].hi) {
                uint64_t avail = ipa_free[i].hi - f_lo;
                if (avail > seen_max) seen_max = avail;
                if (span <= avail) {
                    cand = f_lo;
                    break;
                }
            }
        }
        pthread_rwlock_unlock(&lock);
        if (!cand) {
            if (skip_below == lo && align == gran) {
                pthread_rwlock_wrlock(&lock);
                if (ipa_free_max > seen_max) ipa_free_max = seen_max;
                pthread_rwlock_unlock(&lock);
            }
            break;
        }
        if (!hl_shm_ipa_busy(cand, span)) return cand;
        uint64_t next = (cand + BLOCK) & ~(BLOCK - 1);
        if (next <= skip_below || next >= hi) break;
        skip_below = next;
    }

    /* 2. Next-fit bump + O(log M) gap jump from cursor to hi. */
    uint64_t probe = cur_cursor;
    while (probe <= hi && span <= hi - probe) {
        pthread_rwlock_rdlock(&lock);
        uint64_t cand = ipa_find_gap_locked(probe, hi, span, align, phase);
        pthread_rwlock_unlock(&lock);
        if (!cand) break;
        if (!hl_shm_ipa_busy(cand, span)) {
            pthread_rwlock_wrlock(&lock);
            if (ipa_win_lo == lo && ipa_win_hi == hi && cand + span > ipa_cursor)
                ipa_cursor = cand + span;
            pthread_rwlock_unlock(&lock);
            return cand;
        }
        uint64_t next = (cand + BLOCK) & ~(BLOCK - 1);
        if (next <= probe) break;
        probe = next;
    }

    /* 3. Wrap-around O(M) single gap-jumping pass over [lo, cur_cursor). */
    if (cur_cursor > lo) {
        probe = lo;
        while (probe <= hi && span <= hi - probe) {
            pthread_rwlock_rdlock(&lock);
            uint64_t cand = ipa_find_gap_locked(probe, hi, span, align, phase);
            pthread_rwlock_unlock(&lock);
            if (!cand) break;
            if (!hl_shm_ipa_busy(cand, span)) {
                pthread_rwlock_wrlock(&lock);
                if (ipa_win_lo == lo && ipa_win_hi == hi && cand + span > ipa_cursor)
                    ipa_cursor = cand + span;
                pthread_rwlock_unlock(&lock);
                return cand;
            }
            uint64_t next = (cand + BLOCK) & ~(BLOCK - 1);
            if (next <= probe) break;
            probe = next;
        }
    }
    return 0;
}
#endif
static int tracker_room(guest_t *g, uint64_t lo, uint64_t hi, int protect) {
    int needed = 0;
    for (int i = 0; i < g->nregions; i++) {
        guest_region_t *r = &g->regions[i];
        if (!overlap(lo, hi, r->start, r->end)) continue;
        if (protect) {
            if (r->start < lo) needed++;
            if (r->end > hi) needed++;
        } else if (r->start < lo && r->end > hi) needed++;
    }
    return g->nregions <= GUEST_MAX_REGIONS - needed;
}
static void release_owner(guest_t *g, owner *o) {
    if (--o->refs) return;
    /* Remove Stage-2 before dropping the Rust-owned host view. Restore only
     * the private primary reservation, never memset an external allocation. */
    o->stage2_removed = hv_vm_unmap(o->ipa, o->map.mapped_len) == HV_SUCCESS;
#ifndef HL_WC_SHARED_TEST
    if (o->stage2_removed &&
        o->ipa >= g->ipa_base &&
        o->ipa - g->ipa_base <= g->guest_size &&
        o->span <= g->guest_size - (o->ipa - g->ipa_base))
        hl_hv_map_guest_ram((char *)g->host_base + o->ipa - g->ipa_base,
            o->ipa, o->span, HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC);
#else
    if (o->stage2_removed)
        hl_hv_map_guest_ram((char *)g->host_base + o->ipa - g->ipa_base,
            o->ipa, o->span, HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC);
#endif
    if (!o->stage2_removed || atomic_load_explicit(&o->pins, memory_order_acquire)) {
        /* A pin covers the complete native pointer use, including blocking IO.
         * Stage-2 removal precedes retirement. Failed removal remains held
         * until VM destruction. Neither case permits IPA or backing reuse. */
        o->retired = 1;
        o->retained_next = retained;
        retained = o;
        return;
    }
    free_owner_locked(o);
}
/* Split before mutation. Allocation failure leaves the original view intact. */
static int split_at(uint64_t at) {
    view *v = view_find_locked(at);
    if (!v || at <= v->va || at >= v->end) return 0;
    view *right = malloc(sizeof(*right));
    if (!right) return -LINUX_ENOMEM;
    *right = *v;
    right->va = at;
    right->offset += at - v->va;
    if (view_reserve_locked(view_len + 1) < 0) {
        free(right);
        return -LINUX_ENOMEM;
    }
    right->o->refs++;
    v->end = at;
    right->next = v->next;
    v->next = right;
    if (view_index_insert_locked(right) < 0) abort();
    return 0;
}
int hl_wc_unmap(guest_t *g, uint64_t lo, uint64_t len) {
    if (len > UINT64_MAX - lo) return -LINUX_EINVAL;
    if (!len) return 0;
    uint64_t hi = lo + len;
#ifndef HL_WC_SHARED_TEST
    if (atomic_load_explicit(&view_count_atomic, memory_order_acquire) == 0)
        return 0;
#endif
    pthread_rwlock_wrlock(&lock);
    if (!view_overlaps_locked(lo, hi)) {
        pthread_rwlock_unlock(&lock);
        return 0;
    }
    if (!tracker_room(g, lo, hi, 0)) {
        pthread_rwlock_unlock(&lock);
        return -LINUX_ENOMEM;
    }
    int rc = split_at(lo);
    if (!rc) rc = split_at(hi);
    if (rc) { pthread_rwlock_unlock(&lock); return rc; }
    size_t idx = view_lower_bound_end_locked(lo);
    while (idx < view_len && view_arr[idx]->va < hi) {
        view *v = view_arr[idx];
        /* Invalidation retains IPA bits for mprotect, but unmapped VMAs are
         * removed from our resolver before any backing is released. */
        if (guest_map_shared_pages(g, v->va, v->end - v->va, g->ipa_base + v->va, 0) < 0) {
            pthread_rwlock_unlock(&lock); return -LINUX_ENOMEM;
        }
        guest_region_remove(g, v->va, v->end);
        view_index_remove_locked(v);
        view_unlink_list_locked(v);
        release_owner(g, v->o);
        free(v);
    }
#ifdef HL_WC_SHARED_TEST
    view **at = &views;
    while (*at) {
        view *v = *at;
        if (!overlap(v->va, v->end, lo, hi)) { at = &v->next; continue; }
        if (guest_map_shared_pages(g, v->va, v->end - v->va, g->ipa_base + v->va, 0) < 0) {
            pthread_rwlock_unlock(&lock); return -LINUX_ENOMEM;
        }
        guest_region_remove(g, v->va, v->end);
        *at = v->next;
        release_owner(g, v->o);
        free(v);
    }
#endif
    pthread_rwlock_unlock(&lock);
    g->need_tlbi = 1;
    return 0;
}
#ifndef HL_WC_SHARED_TEST
static int cow_materialize_page_locked(guest_t *g, uint64_t page_va, int require_write, int target_prot);
static int cow_page_needs_exec_materialize(uint64_t page_va, int prot) {
    if (!(prot & LINUX_PROT_EXEC)) return 0;
    int need = 0;
    pthread_rwlock_rdlock(&lock);
    view *v = view_find_locked(page_va);
    if (v && v->is_cow && ((prot & LINUX_PROT_WRITE) || !v->o->exec_stage2))
        need = 1;
    pthread_rwlock_unlock(&lock);
    return need;
}
#endif
int hl_wc_protect(guest_t *g, uint64_t lo, uint64_t len, int prot) {
    if (len > UINT64_MAX - lo) return -LINUX_EINVAL;
    uint64_t hi = lo + len;
    if (hi > UINT64_MAX - 4095ULL) return -LINUX_EINVAL;
    if (!len) return 0;
#ifndef HL_WC_SHARED_TEST
    if (atomic_load_explicit(&view_count_atomic, memory_order_acquire) == 0)
        return 0;
#endif
    pthread_rwlock_wrlock(&lock);
    if (!view_overlaps_locked(lo, hi)) {
        pthread_rwlock_unlock(&lock);
        return 0;
    }
    int need_cow_materialize = 0;
#ifndef HL_WC_SHARED_TEST
    size_t first = view_lower_bound_end_locked(lo);
    for (size_t i = first; i < view_len && view_arr[i]->va < hi; i++) {
        view *v = view_arr[i];
#else
    for (view *v = views; v; v = v->next) {
        if (!overlap(lo, hi, v->va, v->end)) continue;
#endif
        if (v->is_cow) {
#ifndef HL_WC_SHARED_TEST
            if (prot & ~(LINUX_PROT_READ | LINUX_PROT_WRITE | LINUX_PROT_EXEC)) {
                pthread_rwlock_unlock(&lock); return -LINUX_EACCES;
            }
            if ((prot & LINUX_PROT_EXEC) &&
                ((prot & LINUX_PROT_WRITE) || !v->o->exec_stage2))
                need_cow_materialize = 1;
#else
            if (prot & ~(LINUX_PROT_READ | LINUX_PROT_WRITE)) {
                pthread_rwlock_unlock(&lock); return -LINUX_EACCES;
            }
#endif
        } else if ((prot & ~(LINUX_PROT_READ | LINUX_PROT_WRITE)) ||
                   ((prot & LINUX_PROT_WRITE) && !v->o->writable)) {
            pthread_rwlock_unlock(&lock); return -LINUX_EACCES;
        }
    }
    if (!tracker_room(g, lo, hi, 1)) {
        pthread_rwlock_unlock(&lock); return -LINUX_ENOMEM;
    }
    int rc = split_at(lo);
    if (!rc) rc = split_at(hi);
    if (!rc) {
#ifndef HL_WC_SHARED_TEST
        size_t s = view_lower_bound_end_locked(lo);
        for (size_t i = s; i < view_len && view_arr[i]->va < hi; i++) {
            view *v = view_arr[i];
#else
        for (view *v = views; v; v = v->next) {
            if (!overlap(lo, hi, v->va, v->end)) continue;
#endif
            if (v->is_cow) {
#ifndef HL_WC_SHARED_TEST
                int view_needs_mat = (prot & LINUX_PROT_EXEC) &&
                    ((prot & LINUX_PROT_WRITE) || !v->o->exec_stage2);
                if (view_needs_mat) continue; /* Materialized to private RAM below. */
                /* Lazy-COW views keep Stage-1 PTEs RO (or RX when Stage-2 has
                 * HV_MEMORY_EXEC and PROT_WRITE is absent, or invalid for
                 * PROT_NONE) so EL0 writes always trap to HVC #9 for COW break. */
                int cperms = 0;
                if (prot != 0) {
                    cperms = MEM_PERM_R;
                    if ((prot & LINUX_PROT_EXEC) && !(prot & LINUX_PROT_WRITE))
                        cperms |= MEM_PERM_X;
                }
#else
                int cperms = prot ? MEM_PERM_R : 0;
#endif
                if (guest_map_shared_pages(g, v->va, v->end - v->va,
                    v->o->ipa + v->o->map.data_offset + v->offset, cperms) < 0) {
                    rc = -LINUX_ENOMEM; break;
                }
                v->prot = prot;
                guest_region_set_prot(g, v->va, v->end, prot);
                continue;
            }
            int perms = MEM_PERM_R | ((prot & LINUX_PROT_WRITE) ? MEM_PERM_W : 0);
            if (guest_map_shared_pages(g, v->va, v->end - v->va,
                v->o->ipa + v->o->map.data_offset + v->offset, prot ? perms : 0) < 0) {
                rc = -LINUX_ENOMEM; break;
            }
            v->prot = prot;
            guest_region_set_prot(g, v->va, v->end, prot);
        }
    }
    pthread_rwlock_unlock(&lock);
#ifndef HL_WC_SHARED_TEST
    if (!rc && need_cow_materialize) {
        /* Eagerly materialize only COW pages that require private guest RAM
         * (RWX or PROT_EXEC on a non-exec Stage-2 owner). */
        for (uint64_t pva = lo & ~4095ULL; pva < hi; pva += 4096) {
            if (!cow_page_needs_exec_materialize(pva, prot)) continue;
            if (cow_materialize_page_locked(g, pva, 0, prot) < 0) {
                rc = -LINUX_ENOMEM;
                break;
            }
        }
    }
#else
    (void)need_cow_materialize;
#endif
    if (!rc) g->need_tlbi = 1;
    return rc;
}

uint64_t hl_wc_shared_file_min_bytes(void) {
    static _Atomic uint64_t cached;
    static _Atomic int initialized;
    if (!atomic_load_explicit(&initialized, memory_order_acquire)) {
        uint64_t val = 16384ULL;
        const char *env = getenv("HL_SHARED_FILE_MIN_BYTES");
        if (env && env[0]) {
            char *endp = NULL;
            unsigned long long parsed = strtoull(env, &endp, 0);
            if (endp && endp != env && *endp == '\0')
                val = (uint64_t)parsed;
        }
        atomic_store_explicit(&cached, val, memory_order_relaxed);
        atomic_store_explicit(&initialized, 1, memory_order_release);
    }
    return atomic_load_explicit(&cached, memory_order_relaxed);
}

/* Bounded direct-mapped negative cache for read-only inodes whose O_RDWR
 * admission reopen failed with EACCES/EROFS/EPERM and had no O_RDWR holder
 * or RO mirror cache entry. Keyed on (dev, ino, ctime) so any chmod/chown/ACL
 * change invalidates the entry automatically across all processes. */
#define ADM_NEG_CACHE_SIZE 256U
typedef struct {
    dev_t dev;
    ino_t ino;
    time_t ctime_sec;
    long ctime_nsec;
    uint8_t valid;
} adm_neg_entry;

static pthread_mutex_t adm_neg_lock = PTHREAD_MUTEX_INITIALIZER;
static adm_neg_entry adm_neg_cache[ADM_NEG_CACHE_SIZE];

static unsigned adm_neg_slot(dev_t dev, ino_t ino) {
    uint64_t h = ((uint64_t)ino * 0x9e3779b97f4a7c15ULL) ^ ((uint64_t)dev << 16);
    return (unsigned)(h & (ADM_NEG_CACHE_SIZE - 1U));
}

static int adm_neg_lookup(const struct stat *st) {
    if (st->st_nlink == 0 || (st->st_dev == 0 && st->st_ino == 0)) return 0;
    unsigned slot = adm_neg_slot(st->st_dev, st->st_ino);
    pthread_mutex_lock(&adm_neg_lock);
    const adm_neg_entry *e = &adm_neg_cache[slot];
    int hit = e->valid &&
              e->dev == st->st_dev &&
              e->ino == st->st_ino &&
              e->ctime_sec == HL_STAT_CTIME_SEC(st) &&
              e->ctime_nsec == HL_STAT_CTIME_NSEC(st);
    pthread_mutex_unlock(&adm_neg_lock);
    return hit;
}

static void adm_neg_record(const struct stat *st) {
    if (st->st_nlink == 0 || (st->st_dev == 0 && st->st_ino == 0)) return;
    unsigned slot = adm_neg_slot(st->st_dev, st->st_ino);
    pthread_mutex_lock(&adm_neg_lock);
    adm_neg_cache[slot] = (adm_neg_entry){
        .dev = st->st_dev,
        .ino = st->st_ino,
        .ctime_sec = HL_STAT_CTIME_SEC(st),
        .ctime_nsec = HL_STAT_CTIME_NSEC(st),
        .valid = 1,
    };
    pthread_mutex_unlock(&adm_neg_lock);
}

/* Shared read-only mirror cache for immutable read-only files (e.g. /nix/store
 * shared libraries and resource bundles) whose O_RDWR reopen fails with
 * EACCES/EPERM/EROFS. Populates a user-owned 0600 regular file in a private
 * 0700 cache directory via fclonefileat() (APFS zero-copy clone on same volume)
 * or bounded pread()/write() fallback, then publishes it with linkat()+unlinkat()
 * so concurrent processes never replace an already-published canonical inode.
 * Callers always map the returned O_RDWR fd with MAP_SHARED PROT_READ and
 * Stage-2 HV_MEMORY_READ [| HV_MEMORY_EXEC] (never HV_MEMORY_WRITE, never host
 * COW), preserving SPTM safety and sharing clean file pages across all hl VMs. */
static pthread_mutex_t ro_cache_dir_lock = PTHREAD_MUTEX_INITIALIZER;
static int ro_cache_dir_state; /* 0 = uninit, 1 = ready, -1 = disabled/unavailable */
static char ro_cache_dir_path[PATH_MAX];
static _Atomic uint64_t ro_cache_tmp_seq;
static pthread_mutex_t ro_cache_prune_lock = PTHREAD_MUTEX_INITIALIZER;
static _Atomic int64_t ro_cache_last_prune_sec;

#ifdef HL_WC_SHARED_TEST
static const char *ro_cache_test_same_vol_parent;
static uint64_t ro_cache_test_budget_bytes = HL_RO_CACHE_DEFAULT_BUDGET_BYTES;
static int64_t ro_cache_test_max_age_sec = HL_RO_CACHE_DEFAULT_MAX_AGE_SEC;
static int64_t ro_cache_test_prune_interval_sec = HL_RO_CACHE_DEFAULT_PRUNE_INTERVAL_SEC;

static void ro_cache_set_same_vol_parent_for_test(const char *path) {
    pthread_mutex_lock(&ro_cache_dir_lock);
    ro_cache_test_same_vol_parent = path;
    pthread_mutex_unlock(&ro_cache_dir_lock);
}

static void ro_cache_set_limits_for_test(uint64_t budget_bytes,
                                         int64_t max_age_sec,
                                         int64_t prune_interval_sec) {
    pthread_mutex_lock(&ro_cache_prune_lock);
    ro_cache_test_budget_bytes = budget_bytes;
    ro_cache_test_max_age_sec = max_age_sec;
    ro_cache_test_prune_interval_sec = prune_interval_sec;
    atomic_store_explicit(&ro_cache_last_prune_sec, 0, memory_order_relaxed);
    pthread_mutex_unlock(&ro_cache_prune_lock);
}

static const char *ro_cache_resolved_dir_for_test(void) {
    return ro_cache_dir_path;
}

static void ro_cache_reset_for_test(void) {
    pthread_mutex_lock(&ro_cache_dir_lock);
    ro_cache_dir_state = 0;
    ro_cache_dir_path[0] = '\0';
    pthread_mutex_unlock(&ro_cache_dir_lock);
    pthread_mutex_lock(&ro_cache_prune_lock);
    atomic_store_explicit(&ro_cache_last_prune_sec, 0, memory_order_relaxed);
    pthread_mutex_unlock(&ro_cache_prune_lock);
    pthread_mutex_lock(&adm_neg_lock);
    memset(adm_neg_cache, 0, sizeof(adm_neg_cache));
    pthread_mutex_unlock(&adm_neg_lock);
}
#endif

static int ro_cache_mkdir_p(const char *path, mode_t mode) {
    char buf[PATH_MAX];
    size_t len = strlen(path);
    if (len == 0 || len >= sizeof(buf)) { errno = ENAMETOOLONG; return -1; }
    memcpy(buf, path, len + 1);
    while (len > 1 && buf[len - 1] == '/') buf[--len] = '\0';
    for (char *p = buf + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            struct stat st;
            if (stat(buf, &st) != 0) {
                if (mkdir(buf, mode) != 0 && errno != EEXIST) return -1;
            } else if (!S_ISDIR(st.st_mode)) {
                errno = ENOTDIR;
                return -1;
            }
            *p = '/';
        }
    }
    struct stat st;
    if (stat(buf, &st) != 0) {
        if (mkdir(buf, mode) != 0 && errno != EEXIST) return -1;
    } else if (!S_ISDIR(st.st_mode)) {
        errno = ENOTDIR;
        return -1;
    }
    return 0;
}

static int ro_cache_try_same_vol_locked(void) {
    const char *parent = HL_RO_CACHE_SAME_VOL_PARENT;
#ifdef HL_WC_SHARED_TEST
    if (ro_cache_test_same_vol_parent)
        parent = ro_cache_test_same_vol_parent;
#endif
    if (!parent || !parent[0]) return -1;
    struct stat pst;
    if (stat(parent, &pst) != 0 || !S_ISDIR(pst.st_mode))
        return -1;
    if (access(parent, W_OK | X_OK) != 0)
        return -1;

    char candidate[PATH_MAX];
    int n = snprintf(candidate, sizeof(candidate), "%s/hl-ro-cache-%lu",
                     parent, (unsigned long)geteuid());
    if (n <= 0 || (size_t)n >= sizeof(candidate))
        return -1;
    if (ro_cache_mkdir_p(candidate, 0700) != 0)
        return -1;

    struct stat cst;
    if (stat(candidate, &cst) != 0 || !S_ISDIR(cst.st_mode) || cst.st_uid != geteuid())
        return -1;
    if ((cst.st_mode & 0022) != 0 && chmod(candidate, 0700) != 0)
        return -1;

    memcpy(ro_cache_dir_path, candidate, (size_t)n + 1);
    ro_cache_dir_state = 1;
    return 0;
}

static int ro_cache_resolve_dir_locked(void) {
    if (ro_cache_dir_state != 0)
        return ro_cache_dir_state > 0 ? 0 : -1;

    const char *disable = getenv("HL_RO_CACHE_DISABLE");
    if (disable && disable[0] && strcmp(disable, "0") != 0) {
        ro_cache_dir_state = -1;
        return -1;
    }

    const char *env_dir = getenv("HL_RO_CACHE_DIR");
    int n = -1;
    if (env_dir && env_dir[0]) {
        if (strcmp(env_dir, "0") == 0 || strcmp(env_dir, "off") == 0) {
            ro_cache_dir_state = -1;
            return -1;
        }
        n = snprintf(ro_cache_dir_path, sizeof(ro_cache_dir_path), "%s", env_dir);
    } else {
        /* Prefer a pre-existing user-writable directory on the /nix APFS volume
         * so fclonefileat() is 0-block same-volume CoW rather than copying across
         * volumes into ~/Library/Caches. */
        if (ro_cache_try_same_vol_locked() == 0)
            return 0;
        const char *home = getenv("HOME");
        if (home && home[0]) {
            n = snprintf(ro_cache_dir_path, sizeof(ro_cache_dir_path),
                         "%s/Library/Caches/waycompose/hl-ro-cache", home);
        } else {
            n = snprintf(ro_cache_dir_path, sizeof(ro_cache_dir_path),
                         "/tmp/hl-ro-cache-%lu", (unsigned long)geteuid());
        }
    }
    if (n <= 0 || (size_t)n >= sizeof(ro_cache_dir_path)) {
        ro_cache_dir_state = -1;
        return -1;
    }
    if (ro_cache_mkdir_p(ro_cache_dir_path, 0700) != 0) {
        ro_cache_dir_state = -1;
        return -1;
    }
    ro_cache_dir_state = 1;
    return 0;
}

typedef struct {
    char name[128];
    uint64_t size;
    int64_t last_use;
    int64_t mtime;
} ro_cache_entry_t;

static int ro_cache_entry_cmp_oldest(const void *a, const void *b) {
    const ro_cache_entry_t *ea = a;
    const ro_cache_entry_t *eb = b;
    if (ea->last_use < eb->last_use) return -1;
    if (ea->last_use > eb->last_use) return 1;
    if (ea->mtime < eb->mtime) return -1;
    if (ea->mtime > eb->mtime) return 1;
    return strcmp(ea->name, eb->name);
}

static int ro_cache_try_unlink(int dirfd, const char *name) {
#ifndef HL_WC_SHARED_TEST
    /* Never unlink a private .ro cache file while any live hl process holds
     * a shared Backing on it: on macOS APFS + HVF, unlinking a live MAP_SHARED
     * + hv_vm_map'd file triggers vnode_inactive/ubc_destroy_named on close()
     * and can deadlock in XNU kernel U-state. */
    int cfd = openat(dirfd, name,
                     O_RDONLY | HL_RO_CACHE_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (cfd < 0)
        return (errno == ENOENT) ? 0 : -1;
    if (flock(cfd, LOCK_EX | LOCK_NB) != 0) {
        close(cfd);
        return -1;
    }
    struct stat st, now_st;
    if (fstat(cfd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != geteuid() ||
        fstatat(dirfd, name, &now_st, AT_SYMLINK_NOFOLLOW) != 0 ||
        now_st.st_dev != st.st_dev || now_st.st_ino != st.st_ino) {
        int saved = errno;
        close(cfd);
        if (saved == ENOENT) return 0;
        errno = saved ? saved : EAGAIN;
        return -1;
    }
    int urc = unlinkat(dirfd, name, 0);
    int saved = errno;
    close(cfd);
    if (urc == 0 || saved == ENOENT)
        return 0;
    errno = saved;
    return -1;
#else
    return (unlinkat(dirfd, name, 0) == 0 || errno == ENOENT) ? 0 : -1;
#endif
}

static void ro_cache_maybe_prune(int dirfd, const char *keep_name) {
    uint64_t budget_bytes = HL_RO_CACHE_DEFAULT_BUDGET_BYTES;
    int64_t max_age_sec = HL_RO_CACHE_DEFAULT_MAX_AGE_SEC;
    int64_t prune_interval_sec = HL_RO_CACHE_DEFAULT_PRUNE_INTERVAL_SEC;
#ifdef HL_WC_SHARED_TEST
    budget_bytes = ro_cache_test_budget_bytes;
    max_age_sec = ro_cache_test_max_age_sec;
    prune_interval_sec = ro_cache_test_prune_interval_sec;
#else
    const char *budget_mb_env = getenv("HL_RO_CACHE_BUDGET_MB");
    if (budget_mb_env && budget_mb_env[0]) {
        char *end = NULL;
        unsigned long long mb = strtoull(budget_mb_env, &end, 10);
        if (end && *end == '\0' && mb > 0 && mb <= (UINT64_MAX >> 20))
            budget_bytes = (uint64_t)mb << 20;
    }
#endif
    int64_t now = (int64_t)time(NULL);
    if (prune_interval_sec > 0) {
        int64_t last = atomic_load_explicit(&ro_cache_last_prune_sec, memory_order_relaxed);
        if (last > 0 && now >= last && (now - last) < prune_interval_sec)
            return;
    }

    /* Non-blocking trylock: concurrent cache misses never wait on pruning. */
    if (pthread_mutex_trylock(&ro_cache_prune_lock) != 0)
        return;

    if (prune_interval_sec > 0) {
        int64_t last = atomic_load_explicit(&ro_cache_last_prune_sec, memory_order_relaxed);
        if (last > 0 && now >= last && (now - last) < prune_interval_sec) {
            pthread_mutex_unlock(&ro_cache_prune_lock);
            return;
        }
    }
    atomic_store_explicit(&ro_cache_last_prune_sec, now, memory_order_relaxed);

    int scan_fd = openat(dirfd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (scan_fd < 0) {
        pthread_mutex_unlock(&ro_cache_prune_lock);
        return;
    }
    DIR *dir = fdopendir(scan_fd);
    if (!dir) {
        close(scan_fd);
        pthread_mutex_unlock(&ro_cache_prune_lock);
        return;
    }

    uid_t uid = geteuid();
    size_t cap = 0, count = 0;
    ro_cache_entry_t *entries = NULL;
    uint64_t total_bytes = 0;

    struct dirent *de;
    while ((de = readdir(dir)) != NULL) {
        const char *name = de->d_name;
        if (name[0] == '.') {
            if (strncmp(name, ".tmp-", 5) == 0) {
                struct stat tst;
                if (fstatat(dirfd, name, &tst, AT_SYMLINK_NOFOLLOW) == 0 &&
                    S_ISREG(tst.st_mode) && tst.st_uid == uid) {
                    int64_t tm = (int64_t)HL_STAT_MTIME_SEC(&tst);
                    if (now > tm && (now - tm) > HL_RO_CACHE_TMP_STALE_SEC)
                        (void)unlinkat(dirfd, name, 0);
                }
            }
            continue;
        }
        size_t len = strlen(name);
        if (len < 4 || len >= sizeof(entries[0].name) ||
            strcmp(name + len - 3, ".ro") != 0)
            continue;

        struct stat st;
        if (fstatat(dirfd, name, &st, AT_SYMLINK_NOFOLLOW) != 0 ||
            !S_ISREG(st.st_mode) || st.st_uid != uid || st.st_size < 0)
            continue;

        int64_t atime = (int64_t)HL_STAT_ATIME_SEC(&st);
        int64_t mtime = (int64_t)HL_STAT_MTIME_SEC(&st);
        int64_t last_use = (atime > mtime) ? atime : mtime;
        int is_keep = (keep_name && strcmp(name, keep_name) == 0);

        if (!is_keep && max_age_sec > 0 && now > last_use &&
            (now - last_use) > max_age_sec) {
            if (ro_cache_try_unlink(dirfd, name) == 0)
                continue;
        }

        if (count < 65536) {
            if (count == cap) {
                size_t ncap = cap ? cap * 2 : 64;
                if (ncap > 65536) ncap = 65536;
                ro_cache_entry_t *ne = realloc(entries, ncap * sizeof(*ne));
                if (!ne) break;
                entries = ne;
                cap = ncap;
            }
            memcpy(entries[count].name, name, len + 1);
            entries[count].size = (uint64_t)st.st_size;
            entries[count].last_use = last_use;
            entries[count].mtime = mtime;
            count++;
        }
        if ((uint64_t)st.st_size <= UINT64_MAX - total_bytes)
            total_bytes += (uint64_t)st.st_size;
        else
            total_bytes = UINT64_MAX;
    }
    closedir(dir);

    if (budget_bytes > 0 && total_bytes > budget_bytes && count > 0) {
        qsort(entries, count, sizeof(*entries), ro_cache_entry_cmp_oldest);
        for (size_t i = 0; i < count && total_bytes > budget_bytes; i++) {
            if (keep_name && strcmp(entries[i].name, keep_name) == 0)
                continue;
            if (ro_cache_try_unlink(dirfd, entries[i].name) == 0) {
                if (total_bytes >= entries[i].size)
                    total_bytes -= entries[i].size;
                else
                    total_bytes = 0;
            }
        }
    }

    free(entries);
    pthread_mutex_unlock(&ro_cache_prune_lock);
}

static int ro_cache_open_dir(void) {
    char dir_path[PATH_MAX];
    pthread_mutex_lock(&ro_cache_dir_lock);
    int rc = ro_cache_resolve_dir_locked();
    if (rc == 0)
        memcpy(dir_path, ro_cache_dir_path, sizeof(dir_path));
    pthread_mutex_unlock(&ro_cache_dir_lock);
    if (rc != 0) return -1;

    int dirfd = open(dir_path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dirfd < 0 && errno == ENOENT) {
        if (ro_cache_mkdir_p(dir_path, 0700) == 0)
            dirfd = open(dir_path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    }
    if (dirfd < 0) return -1;

    struct stat dst;
    if (fstat(dirfd, &dst) != 0 || !S_ISDIR(dst.st_mode) || dst.st_uid != geteuid()) {
        close(dirfd);
        return -1;
    }
    if ((dst.st_mode & 0022) != 0 && fchmod(dirfd, 0700) != 0) {
        close(dirfd);
        return -1;
    }
    return dirfd;
}

static int ro_cache_open_existing(int dirfd, const char *cache_name, off_t expected_size) {
    int fd = openat(dirfd, cache_name,
                    O_RDWR | HL_RO_CACHE_NOFOLLOW | O_NONBLOCK | O_NOCTTY | O_CLOEXEC);
    if (fd < 0) return -1;
    struct stat cst;
    if (fstat(fd, &cst) != 0 || !S_ISREG(cst.st_mode) ||
        cst.st_uid != geteuid() || cst.st_size != expected_size) {
        close(fd);
        errno = EIO;
        return -1;
    }
#ifndef HL_WC_SHARED_TEST
    /* Pin this private cache file with a non-blocking shared flock for the
     * lifetime of the open file description (retained by Backing's OwnedFd and
     * fork SCM_RIGHTS) so ro_cache_maybe_prune cannot unlink a live mapped .ro
     * file. Re-verify st_nlink > 0 after acquiring LOCK_SH to close any race
     * against a concurrent pruner. */
    if (flock(fd, LOCK_SH | LOCK_NB) != 0) {
        close(fd);
        errno = ENOENT;
        return -1;
    }
    if (fstat(fd, &cst) != 0 || cst.st_nlink == 0 || !S_ISREG(cst.st_mode) ||
        cst.st_uid != geteuid() || cst.st_size != expected_size) {
        close(fd);
        errno = ENOENT;
        return -1;
    }
    int64_t now = (int64_t)time(NULL);
    int64_t mtime = (int64_t)HL_STAT_MTIME_SEC(&cst);
    if (now > mtime && (now - mtime) > 60)
        (void)futimens(fd, NULL);
#endif
    return fd;
}

static int ro_cache_copy_to_tmp(int hfd, int dirfd, const char *tmp_name, uint64_t size) {
    int tfd = openat(dirfd, tmp_name,
                     O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (tfd < 0) return -1;

    uint8_t sbuf[4096];
    size_t buf_sz = 65536;
    uint8_t *hbuf = malloc(buf_sz);
    uint8_t *buf = hbuf ? hbuf : sbuf;
    if (!hbuf) buf_sz = sizeof(sbuf);

    uint64_t off = 0;
    int ok = 1;
    while (off < size) {
        size_t want = (size - off < buf_sz) ? (size - off) : buf_sz;
        ssize_t nr;
        do {
            nr = pread(hfd, buf, want, (off_t)off);
        } while (nr < 0 && errno == EINTR);
        if (nr <= 0) { ok = 0; break; }
        size_t woff = 0;
        while (woff < (size_t)nr) {
            ssize_t nw;
            do {
                nw = write(tfd, buf + woff, (size_t)nr - woff);
            } while (nw < 0 && errno == EINTR);
            if (nw <= 0) { ok = 0; break; }
            woff += (size_t)nw;
        }
        if (!ok) break;
        off += (uint64_t)nr;
    }
    free(hbuf);
    if (!ok || fchmod(tfd, 0600) != 0) {
        int saved = errno;
        close(tfd);
        (void)unlinkat(dirfd, tmp_name, 0);
        errno = saved;
        return -1;
    }
    (void)lseek(tfd, 0, SEEK_SET);
    return tfd;
}

static int ro_cache_open(int hfd, const struct stat *identity) {
    if (!identity || !S_ISREG(identity->st_mode) ||
        identity->st_nlink == 0 || identity->st_size <= 0)
        return -1;

    uint64_t fsize = (uint64_t)identity->st_size;
    uint64_t min_bytes = hl_wc_shared_file_min_bytes();
    if (fsize < min_bytes || fsize > HL_RO_CACHE_MAX_BYTES)
        return -1;

    char cache_name[128];
    int cn = snprintf(cache_name, sizeof(cache_name), "%llu-%llu-%llu-%lld-%ld.ro",
                      (unsigned long long)identity->st_dev,
                      (unsigned long long)identity->st_ino,
                      (unsigned long long)fsize,
                      (long long)HL_STAT_MTIME_SEC(identity),
                      (long)HL_STAT_MTIME_NSEC(identity));
    if (cn <= 0 || (size_t)cn >= sizeof(cache_name))
        return -1;

    int dirfd = ro_cache_open_dir();
    if (dirfd < 0)
        return -1;

    /* Fast path: canonical cache file already exists. */
    int fd = ro_cache_open_existing(dirfd, cache_name, identity->st_size);
    if (fd >= 0) {
        close(dirfd);
        return fd;
    }
    if (errno != ENOENT) {
        close(dirfd);
        return -1;
    }

    /* Slow path: populate a unique temp file in the same directory, chmod 0600,
     * then publish with linkat() + unlinkat(). */
    char tmp_name[64];
    int tfd = -1;
    int populated = 0;
    for (int attempt = 0; attempt < 4; attempt++) {
        uint64_t seq = atomic_fetch_add_explicit(&ro_cache_tmp_seq, 1, memory_order_relaxed);
        int tn = snprintf(tmp_name, sizeof(tmp_name), ".tmp-%ld-%llu.ro",
                          (long)getpid(), (unsigned long long)seq);
        if (tn <= 0 || (size_t)tn >= sizeof(tmp_name)) {
            close(dirfd);
            return -1;
        }
#ifdef __APPLE__
        if (fclonefileat(hfd, dirfd, tmp_name, CLONE_NOOWNERCOPY) == 0) {
            struct stat tst;
            if (fchmodat(dirfd, tmp_name, 0600, 0) == 0 &&
                fstatat(dirfd, tmp_name, &tst, AT_SYMLINK_NOFOLLOW) == 0 &&
                S_ISREG(tst.st_mode) && tst.st_size == identity->st_size) {
                populated = 1;
                break;
            }
            (void)unlinkat(dirfd, tmp_name, 0);
        } else if (errno == EEXIST) {
            continue;
        }
#endif
        tfd = ro_cache_copy_to_tmp(hfd, dirfd, tmp_name, fsize);
        if (tfd >= 0) {
            populated = 1;
            break;
        }
        if (errno != EEXIST)
            break;
    }

    if (!populated) {
        close(dirfd);
        return -1;
    }

    /* Acquire LOCK_SH before publishing via linkat() so a concurrent pruner
     * can never unlink a newly created entry while this caller holds tfd. */
#ifndef HL_WC_SHARED_TEST
    if (tfd >= 0 && flock(tfd, LOCK_SH | LOCK_NB) != 0) {
        close(tfd);
        tfd = -1;
    }
#endif

    /* Publish without replacing an existing canonical inode: if linkat() fails
     * with EEXIST, another process won the race and we open its canonical inode. */
    int linked = (linkat(dirfd, tmp_name, dirfd, cache_name, 0) == 0);
    int link_err = linked ? 0 : errno;
    (void)unlinkat(dirfd, tmp_name, 0);

    if (linked) {
        /* Bound total disk usage lazily on cache-miss creation without blocking
         * concurrent threads or disturbing live open/mapped descriptors. */
        ro_cache_maybe_prune(dirfd, cache_name);
        if (tfd >= 0) {
            struct stat cst;
            if (fstat(tfd, &cst) == 0 && cst.st_nlink > 0 && S_ISREG(cst.st_mode) &&
                cst.st_uid == geteuid() && cst.st_size == identity->st_size) {
                close(dirfd);
                return tfd;
            }
            close(tfd);
            tfd = -1;
        }
        fd = ro_cache_open_existing(dirfd, cache_name, identity->st_size);
        close(dirfd);
        return fd;
    }

    if (tfd >= 0) close(tfd);
    if (link_err == EEXIST) {
        fd = ro_cache_open_existing(dirfd, cache_name, identity->st_size);
        close(dirfd);
        return fd;
    }
    close(dirfd);
    return -1;
}

static int fd_get_path(int hfd, char *path, size_t path_sz) {
#ifdef __APPLE__
    if (path_sz < MAXPATHLEN) return -1;
    return fcntl(hfd, F_GETPATH, path) == 0 ? 0 : -1;
#else
    char proc_fd[64];
    snprintf(proc_fd, sizeof(proc_fd), "/proc/self/fd/%d", hfd);
    ssize_t n = readlink(proc_fd, path, path_sz - 1);
    if (n <= 0 || (size_t)n >= path_sz) return -1;
    path[n] = '\0';
    return 0;
#endif
}

#ifdef HL_WC_SHARED_TEST
static int reuse_active_backing_fd(const struct stat *identity) {
    (void)identity;
    return -1;
}
static int find_holder_fd(const struct stat *identity) {
    (void)identity;
    return -1;
}
#else
static void map_error(const char *stage, int64_t code) {
    if (getenv("HL_WC_MAP_TRACE"))
        fprintf(stderr, "hl: shared mmap stage=%s code=0x%llx\n",stage,(unsigned long long)code);
}

/* Reuse an existing O_RDWR Backing fd if this process already maps the same
 * (st_dev, st_ino). Avoids F_GETPATH + lstat + open + fstat on multi-segment
 * APK/ODEX/SO/DB maps. */
static int reuse_active_backing_fd(const struct stat *identity) {
    if (identity->st_dev == 0 && identity->st_ino == 0) return -1;
    int reused = -1;
    pthread_rwlock_rdlock(&lock);
    for (size_t i = 0; i < view_len; i++) {
        owner *o = view_arr[i]->o;
        if (o && o->backing && o->dev == identity->st_dev && o->ino == identity->st_ino) {
            if (wc_hl_backing_export_fd(o->backing, &reused) == 0 && reused >= 0) {
                break;
            }
            reused = -1;
        }
    }
    pthread_rwlock_unlock(&lock);
    return reused;
}

/* Lazy fallback: scan fd_table for an O_RDWR descriptor to the same inode only
 * when path reopen failed or the inode is unlinked (st_nlink == 0). Skips
 * known non-O_RDWR descriptors without issuing fcntl() under fd_lock. */
static int find_holder_fd(const struct stat *identity) {
    if (identity->st_dev == 0 && identity->st_ino == 0) return -1;
    int holder = -1;
    struct stat st;
    pthread_mutex_lock(&fd_lock);
    for (int i = 0; i < FD_TABLE_SIZE && holder < 0; i++) {
        if (fd_table[i].type != FD_REGULAR) continue;
        int h = fd_table[i].host_fd;
        if (h < 0) continue;
        if (fd_table[i].of) {
            uint32_t sf = atomic_load_explicit(&fd_table[i].of->status_flags, memory_order_relaxed);
            if ((sf & 3U) != LINUX_O_RDWR) continue;
        } else {
            int lf = fd_table[i].linux_flags;
            /* Legacy openat records full access flags; legacy dup3 only keeps
             * O_CLOEXEC. Only probe fcntl(F_GETFL) when access bits are
             * LINUX_O_RDWR or ambiguous (0 / O_CLOEXEC only). */
            if ((lf & ~LINUX_O_CLOEXEC) != 0 && (lf & 3) != LINUX_O_RDWR) continue;
        }
        int mode = fcntl(h, F_GETFL);
        if (mode >= 0 && (mode & O_ACCMODE) == O_RDWR &&
            fstat(h, &st) == 0 &&
            st.st_dev == identity->st_dev && st.st_ino == identity->st_ino) {
            holder = fcntl(h, F_DUPFD_CLOEXEC, 0);
        }
    }
    pthread_mutex_unlock(&fd_lock);
    return holder;
}
#endif

/* HVF admits a host view only when its maximum protection includes write; a
 * read-only MAP_SHARED view fails with HV_ERROR. A read-only guest mapping
 * therefore needs a descriptor with write access to the same inode: the guest
 * descriptor itself, an active mapping's backing, the same path reopened by
 * this user, an O_RDWR descriptor this process already holds, or (for eligible
 * immutable read-only files when allow_ro_cache is set) a canonical shared RO
 * mirror file in our private cache directory. Only host authority changes. The
 * host view, guest PTEs and Stage-2 stay read-only. Private or copied host
 * views are never admitted: Stage-2 mapping of a COW file page panics the host
 * (SPTM). Sets *close_out=1 iff caller must close fd. */
static int hl_stat_is_reg_or_psxshm(const struct stat *st) {
    if (!st) return 0;
    if (S_ISREG(st->st_mode)) return 1;
#ifdef __APPLE__
    if ((st->st_mode & S_IFMT) == 0 && st->st_dev == 0 && st->st_ino == 0)
        return 1;
#endif
    return 0;
}

static int admission_fd(int hfd, int access, const struct stat *identity,
                        int allow_ro_cache, int *close_out) {
    *close_out = 0;
    if ((access & O_ACCMODE) == O_RDWR) return hfd;
    if (!hl_stat_is_reg_or_psxshm(identity)) { errno = ENODEV; return -1; }
    int reused = reuse_active_backing_fd(identity);
    if (reused >= 0) { *close_out = 1; return reused; }
    if (identity->st_nlink == 0) {
        int holder = find_holder_fd(identity);
        if (holder >= 0) { *close_out = 1; return holder; }
        errno = ENODEV;
        return -1;
    }
    if (adm_neg_lookup(identity)) { errno = ENODEV; return -1; }
    char path[MAXPATHLEN];
    struct stat st;
    int open_err = 0;
    /* The lstat narrows, but cannot close, the window in which a renamed
     * path could make this open reach a FIFO or device; fstat decides. */
    if (fd_get_path(hfd, path, sizeof(path)) == 0 && lstat(path, &st) == 0 && S_ISREG(st.st_mode) &&
        st.st_dev == identity->st_dev && st.st_ino == identity->st_ino) {
        int fd = open(path, O_RDWR | HL_RO_CACHE_NOFOLLOW | O_NONBLOCK | O_NOCTTY | O_CLOEXEC);
        if (fd >= 0) {
            if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
                st.st_dev == identity->st_dev && st.st_ino == identity->st_ino) {
                *close_out = 1;
                return fd;
            }
            close(fd);
        } else {
            open_err = errno;
        }
    }
    int holder = find_holder_fd(identity);
    if (holder >= 0) { *close_out = 1; return holder; }
    if (allow_ro_cache &&
        (open_err == EACCES || open_err == EROFS || open_err == EPERM)) {
        int cached = ro_cache_open(hfd, identity);
        if (cached >= 0) {
            *close_out = 1;
            return cached;
        }
    }
    if (open_err == EACCES || open_err == EROFS || open_err == EPERM) {
        if (allow_ro_cache)
            adm_neg_record(identity);
    }
    errno = ENODEV;
    return -1;
}

#ifndef HL_WC_SHARED_TEST
static int cow_materialize_page_locked(guest_t *g, uint64_t page_va, int require_write, int target_prot) {
    page_va &= ~4095ULL;
    pthread_rwlock_rdlock(&lock);
    view *v = view_find_locked(page_va);
    if (!v) {
        pthread_rwlock_unlock(&lock);
        return 0;
    }
    if (!v->is_cow || (require_write && !(v->prot & LINUX_PROT_WRITE))) {
        pthread_rwlock_unlock(&lock);
        return 0;
    }
    int effective_prot = (target_prot >= 0) ? target_prot : v->prot;
    owner *o = v->o;
    uint64_t page_file_off = o->map.file_offset + v->offset + (page_va - v->va);
    char saved_path[sizeof(o->guest_path)];
    memcpy(saved_path, o->guest_path, sizeof(saved_path));
    const void *src = (const char *)o->map.base + o->map.data_offset +
                      v->offset + (page_va - v->va);
    int is_low = (page_va >= g->ipa_base &&
                  (page_va - g->ipa_base) <= g->guest_size &&
                  4096ULL <= g->guest_size - (page_va - g->ipa_base));
    if (!tracker_room(g, page_va, page_va + 4096, 1)) {
        pthread_rwlock_unlock(&lock);
        return -1;
    }
    atomic_fetch_add_explicit(&o->pins, 1, memory_order_relaxed);
    pthread_rwlock_unlock(&lock);

    uint64_t page_gpa = 0;
    void *dst = NULL;
    if (is_low) {
        page_gpa = page_va - g->ipa_base;
        dst = (uint8_t *)g->host_base + page_gpa;
    } else {
        uint64_t bva = page_va & ~(BLOCK - 1);
        uint64_t bgpa = guest_high_va_backing_gpa(g, bva);
        if (bgpa == UINT64_MAX)
            bgpa = hl_alloc_high_va_backing(g, bva);
        if (bgpa != UINT64_MAX) {
            page_gpa = bgpa + (page_va - bva);
            uint64_t avail = 4096;
            dst = guest_backing_gpa_ptr(g, page_gpa, &avail);
            if (avail < 4096) dst = NULL;
        }
    }
    if (!dst) {
        pthread_rwlock_wrlock(&lock);
        owner_unpin_locked(o);
        pthread_rwlock_unlock(&lock);
        return -1;
    }

    int copy_rc = hl_wc_copy(dst, src, 4096);
    if (copy_rc == 0 && (effective_prot & LINUX_PROT_EXEC))
        sys_icache_invalidate(dst, 4096);

    pthread_rwlock_wrlock(&lock);
    owner_unpin_locked(o);
    if (copy_rc < 0) {
        pthread_rwlock_unlock(&lock);
        return -1;
    }
    int rc = split_at(page_va);
    if (!rc) rc = split_at(page_va + 4096);
    if (rc) {
        pthread_rwlock_unlock(&lock);
        return -1;
    }
    int perms = 0;
    if (effective_prot != 0) {
        perms = MEM_PERM_R;
        if (require_write || (effective_prot & LINUX_PROT_WRITE))
            perms |= MEM_PERM_W;
        else if (effective_prot & LINUX_PROT_EXEC)
            perms |= MEM_PERM_X;
    }
    if (guest_map_shared_pages(g, page_va, 4096, g->ipa_base + page_gpa, perms) < 0) {
        pthread_rwlock_unlock(&lock);
        return -1;
    }
    view *cur = view_find_locked(page_va);
    if (cur && cur->va == page_va && cur->end == page_va + 4096) {
        view_index_remove_locked(cur);
        view_unlink_list_locked(cur);
        release_owner(g, cur->o);
        free(cur);
    }
    pthread_rwlock_unlock(&lock);

    if (is_low) {
        char final_name[64];
        const guest_region_t *prev = guest_region_find(g, page_gpa);
        const char *rname = (prev && prev->name[0]) ? prev->name
                          : (saved_path[0] ? saved_path : "[waycompose-shared]");
        snprintf(final_name, sizeof(final_name), "%s", rname);
        guest_region_remove(g, page_gpa, page_gpa + 4096);
        guest_region_add(g, page_gpa, page_gpa + 4096, effective_prot,
                         LINUX_MAP_PRIVATE | HL_REGION_EVER_MAPPED,
                         page_file_off, final_name);
    } else {
        guest_region_remove(g, page_va, page_va + 4096);
        guest_high_va_mark_mapped(g, page_va & ~(BLOCK - 1), effective_prot);
        guest_sparse_va_add(g, page_va, page_va + 4096, effective_prot,
                            LINUX_MAP_PRIVATE | HL_REGION_EVER_MAPPED,
                            saved_path[0] ? saved_path : NULL);
    }
    g->need_tlbi = 1;
    return 1;
}

int hl_wc_cow_fault(guest_t *g, uint64_t va) {
    return cow_materialize_page_locked(g, va, 1, -1);
}

int hl_wc_materialize_cow_range(guest_t *g, uint64_t lo, uint64_t len) {
    if (!len || len > UINT64_MAX - lo || lo + len > UINT64_MAX - 4095ULL) return -1;
    if (atomic_load_explicit(&view_count_atomic, memory_order_acquire) == 0)
        return 0;
    uint64_t hi = lo + len;
    int has_any = 0;
    int has_non_cow = 0;
    pthread_rwlock_rdlock(&lock);
    size_t idx = view_lower_bound_end_locked(lo);
    for (size_t i = idx; i < view_len && view_arr[i]->va < hi; i++) {
        has_any = 1;
        if (!view_arr[i]->is_cow) { has_non_cow = 1; break; }
    }
    pthread_rwlock_unlock(&lock);
    if (!has_any) return 0;
    if (has_non_cow) return -1;
    uint64_t start = lo & ~4095ULL;
    uint64_t end = (hi + 4095ULL) & ~4095ULL;
    for (uint64_t pva = start; pva < end; pva += 4096) {
        if (cow_materialize_page_locked(g, pva, 0, -1) < 0)
            return -1;
    }
    return 0;
}

int hl_wc_copy_cow_range(guest_t *g, uint64_t src_va, uint64_t len, void *dst) {
    if (!len) return 0;
    if (!dst || len > UINT64_MAX - src_va) return -1;
    uint8_t *out = (uint8_t *)dst;
    uint64_t cur = src_va;
    uint64_t end = src_va + len;
    while (cur < end) {
        owner *o = NULL;
        const void *src = NULL;
        uint64_t chunk = end - cur;
        int is_non_cow = 0;

        pthread_rwlock_rdlock(&lock);
        view *v = view_find_locked(cur);
        if (v) {
            if (!v->is_cow) {
                is_non_cow = 1;
            } else {
                o = v->o;
                uint64_t avail = v->end - cur;
                if (avail < chunk) chunk = avail;
                src = (const char *)o->map.base + o->map.data_offset +
                      v->offset + (cur - v->va);
                atomic_fetch_add_explicit(&o->pins, 1, memory_order_relaxed);
            }
        } else {
            size_t idx = view_lower_bound_end_locked(cur);
            if (idx < view_len && view_arr[idx]->va < end) {
                uint64_t gap = view_arr[idx]->va - cur;
                if (gap < chunk) chunk = gap;
            }
        }
        pthread_rwlock_unlock(&lock);

        if (is_non_cow) return -1;
        if (o) {
            int copy_rc = hl_wc_copy(out, src, (size_t)chunk);
            pthread_rwlock_wrlock(&lock);
            owner_unpin_locked(o);
            pthread_rwlock_unlock(&lock);
            if (copy_rc < 0) return -1;
        } else {
            uint64_t rem = chunk;
            uint64_t pva = cur;
            uint8_t *pout = out;
            while (rem > 0) {
                if (pva >= g->ipa_base && (pva - g->ipa_base) < g->guest_size) {
                    uint64_t poff = pva - g->ipa_base;
                    uint64_t step = g->guest_size - poff;
                    if (step > rem) step = rem;
                    memcpy(pout, (const uint8_t *)g->host_base + poff, (size_t)step);
                    pva += step;
                    pout += step;
                    rem -= step;
                } else {
                    uint64_t avail = 0;
                    void *sp = guest_private_backing_ptr(g, pva, &avail);
                    if (!sp || avail == 0) {
                        uint64_t step = 4096 - (pva & 4095ULL);
                        if (step > rem) step = rem;
                        memset(pout, 0, (size_t)step);
                        pva += step;
                        pout += step;
                        rem -= step;
                    } else {
                        uint64_t step = avail < rem ? avail : rem;
                        memcpy(pout, sp, (size_t)step);
                        pva += step;
                        pout += step;
                        rem -= step;
                    }
                }
            }
        }
        cur += chunk;
        out += chunk;
    }
    return 0;
}

int hl_wc_cow_prepare_write(guest_t *g, uint64_t va, uint64_t len) {
    if (!len || len > UINT64_MAX - va) return -1;
    uint64_t hi = va + len;
    if (hi > UINT64_MAX - 4095ULL) return -1;
    uint64_t start = va & ~4095ULL;
    uint64_t end = (hi + 4095ULL) & ~4095ULL;
    pthread_mutex_lock(&mmap_lock);
    int rc = 0;
    for (uint64_t pva = start; pva < end; pva += 4096) {
        if (hl_wc_cow_writable(pva)) {
            if (cow_materialize_page_locked(g, pva, 1, -1) < 0) {
                rc = -1;
                break;
            }
        }
    }
    pthread_mutex_unlock(&mmap_lock);
    return rc;
}

static void resolve_guest_path(int hfd, const char *override, char *out, size_t out_sz) {
    if (override && override[0] != '\0') {
        snprintf(out, out_sz, "%s", override);
        return;
    }
    char hpath[MAXPATHLEN];
    char gpath[HL_VFS_PATH_MAX];
    if (hfd >= 0 && fcntl(hfd, F_GETPATH, hpath) == 0 && hpath[0] != '\0') {
        if (hl_vfs_host_to_guest(hpath, gpath, sizeof(gpath)) == 0 && gpath[0] != '\0') {
            snprintf(out, out_sz, "%s", gpath);
            return;
        }
    }
    snprintf(out, out_sz, "%s", "[waycompose-shared]");
}

static int cow_owner_covers_locked(const owner *o, const struct stat *identity,
                                   uint64_t offset, uint64_t len, int exec_view) {
    if (!o || !o->is_cow_owner || o->writable || o->retired) return 0;
    if (identity->st_dev == 0 && identity->st_ino == 0) return 0;
    if (o->dev != identity->st_dev || o->ino != identity->st_ino) return 0;
    if (exec_view && !o->exec_stage2) return 0;
    if (o->map.file_offset > offset) return 0;
    uint64_t rel = offset - o->map.file_offset;
    if (rel > o->map.len || len > o->map.len - rel) return 0;
    return 1;
}

static owner *find_covering_cow_owner_locked(const struct stat *identity,
                                             uint64_t offset, uint64_t len,
                                             int exec_view) {
    for (size_t i = 0; i < view_len; i++) {
        owner *cand = view_arr[i]->o;
        if (cow_owner_covers_locked(cand, identity, offset, len, exec_view))
            return cand;
    }
    return NULL;
}

static int64_t map_host(guest_t *g, uint64_t addr, uint64_t len, int prot,
    int flags, int hfd, uint64_t offset, int inherited, void *prime,
    const struct stat *pre_identity, int pre_access,
    const hl_wc_fork_record *parent, int is_cow, const char *guest_path_override) {
    uint64_t fixed_ipa = parent ? parent->ipa : 0;
    if (g->is_rosetta) { wc_hl_prime_release(prime); return -LINUX_EOPNOTSUPP; }
    int exec_view = (prot & LINUX_PROT_EXEC) != 0;
    if (is_cow && exec_view && (prot & LINUX_PROT_WRITE)) {
        wc_hl_prime_release(prime); return -LINUX_ENODEV;
    }
    if ((prot & ~(LINUX_PROT_READ | LINUX_PROT_WRITE | LINUX_PROT_EXEC)) ||
        (exec_view && (prot & LINUX_PROT_WRITE))) {
        wc_hl_prime_release(prime); return -LINUX_EACCES;
    }
    int shared_vm_import = (g->vm_shared != 0 && fixed_ipa != 0);
    uint64_t view_offset = shared_vm_import ? parent->view_offset : 0;
    uint64_t owner_len = shared_vm_import ? parent->owner_len : len;
    if (view_offset > offset || view_offset > owner_len || len > owner_len - view_offset) {
        wc_hl_prime_release(prime);
        return -LINUX_EINVAL;
    }
    int fixed = flags & (LINUX_MAP_FIXED | LINUX_MAP_FIXED_NOREPLACE);
    int region_flags = is_cow ? LINUX_MAP_PRIVATE : LINUX_MAP_SHARED;
    if (shared_vm_import) {
        if (!len || addr == UINT64_MAX || !addr || addr > GUEST_USER_VA_MAX ||
            len > GUEST_USER_VA_MAX - addr) {
            wc_hl_prime_release(prime);
            return -LINUX_EINVAL;
        }
        /* If an earlier split view already imported this parent owner at
         * fixed_ipa, share the same Stage-2 owner without remapping it or
         * touching the parent's shared Stage-1 page tables. */
        pthread_rwlock_wrlock(&lock);
        owner *existing = NULL;
        for (view *ev = views; ev; ev = ev->next) {
            if (ev->o && ev->o->ipa == fixed_ipa) { existing = ev->o; break; }
        }
        if (existing) {
            if (existing->map.len != owner_len ||
                existing->map.file_offset != offset - view_offset ||
                view_overlaps_locked(addr, addr + len)) {
                pthread_rwlock_unlock(&lock);
                wc_hl_prime_release(prime);
                return -LINUX_EINVAL;
            }
            view *v = calloc(1, sizeof(*v));
            if (!v || view_reserve_locked(view_len + 1) < 0) {
                free(v); pthread_rwlock_unlock(&lock); wc_hl_prime_release(prime); return -LINUX_ENOMEM;
            }
            char rpath[64];
            snprintf(rpath, sizeof(rpath), "%s",
                     existing->guest_path[0] ? existing->guest_path : "[waycompose-shared]");
            guest_region_remove(g, addr, addr + len);
            if (guest_region_add(g, addr, addr + len, prot, region_flags, offset, rpath) < 0) {
                free(v); pthread_rwlock_unlock(&lock); wc_hl_prime_release(prime); return -LINUX_ENOMEM;
            }
            existing->refs++;
            *v = (view){ .va = addr, .end = addr + len, .offset = view_offset,
                         .prot = prot, .is_cow = is_cow, .o = existing };
            v->next = views; views = v;
            if (view_index_insert_locked(v) < 0) abort();
            pthread_rwlock_unlock(&lock);
            wc_hl_prime_release(prime);
            return (int64_t)addr;
        }
        pthread_rwlock_unlock(&lock);
    }

    struct stat identity;
    if (pre_identity) {
        identity = *pre_identity;
    } else if (fstat(hfd, &identity) != 0) {
        wc_hl_prime_release(prime); return linux_errno();
    }
    int access = (pre_access >= 0) ? pre_access : fcntl(hfd, F_GETFL);
    if (access < 0) { wc_hl_prime_release(prime); return linux_errno(); }
    /* Borrowed write authority must not make a write-only descriptor readable. */
    if ((access & O_ACCMODE) == O_WRONLY) { wc_hl_prime_release(prime); return -LINUX_EACCES; }

    /* Per-inode owner coalescing for is_cow mappings: reuse an existing
     * read-only is_cow owner covering [offset, offset + len) with compatible
     * Stage-2 exec permission so multi-segment .so/.oat/.apk files consume at
     * most one HVF Stage-2 slot per process. */
    if (is_cow && !shared_vm_import) {
        pthread_rwlock_wrlock(&lock);
        owner *existing = find_covering_cow_owner_locked(&identity, offset, len, exec_view);
        if (existing) {
            existing->refs++;
            uint64_t reuse_voff = offset - existing->map.file_offset;
            uint64_t reuse_data_off = existing->map.data_offset + reuse_voff;
            char rpath[64];
            if (guest_path_override && guest_path_override[0])
                snprintf(rpath, sizeof(rpath), "%s", guest_path_override);
            else if (existing->guest_path[0])
                snprintf(rpath, sizeof(rpath), "%s", existing->guest_path);
            else
                snprintf(rpath, sizeof(rpath), "%s", "[waycompose-shared]");
            pthread_rwlock_unlock(&lock);
            wc_hl_prime_release(prime);

            if (!fixed) {
                uint64_t hint = addr;
                addr = UINT64_MAX;
                if (!hint && len >= BLOCK && len <= g->mmap_limit &&
                    BLOCK - 4096 <= g->mmap_limit - len) {
                    uint64_t gap = hl_wc_find_va(g, len + BLOCK - 4096);
                    if (gap != UINT64_MAX)
                        addr = ipa_align(gap, BLOCK, (existing->ipa + reuse_data_off) & (BLOCK - 1));
                }
                if (addr == UINT64_MAX) addr = hl_wc_find_va_hint(g, hint, len);
            }
            if (addr == UINT64_MAX || !addr || addr > GUEST_USER_VA_MAX ||
                len > GUEST_USER_VA_MAX - addr) {
                pthread_rwlock_wrlock(&lock);
                release_owner(g, existing);
                pthread_rwlock_unlock(&lock);
                return -LINUX_ENOMEM;
            }
            if ((flags & LINUX_MAP_FIXED_NOREPLACE) && guest_region_overlaps(g, addr, addr + len)) {
                pthread_rwlock_wrlock(&lock);
                release_owner(g, existing);
                pthread_rwlock_unlock(&lock);
                return -LINUX_EEXIST;
            }
            if (fixed && hl_wc_unmap(g, addr, len) < 0) {
                pthread_rwlock_wrlock(&lock);
                release_owner(g, existing);
                pthread_rwlock_unlock(&lock);
                return -LINUX_ENOMEM;
            }
            int perms = prot ? (MEM_PERM_R | (exec_view ? MEM_PERM_X : 0)) : 0;
            if (guest_map_shared_pages(g, addr, len, existing->ipa + reuse_data_off, perms) < 0) {
                pthread_rwlock_wrlock(&lock);
                release_owner(g, existing);
                pthread_rwlock_unlock(&lock);
                return -LINUX_ENOMEM;
            }
            guest_region_remove(g, addr, addr + len);
            if (guest_region_add(g, addr, addr + len, prot, region_flags, offset, rpath) < 0) {
                if (guest_map_shared_pages(g, addr, len, g->ipa_base + addr, 0) < 0) abort();
                pthread_rwlock_wrlock(&lock);
                release_owner(g, existing);
                pthread_rwlock_unlock(&lock);
                return -LINUX_ENOMEM;
            }
            view *v = calloc(1, sizeof(*v));
            pthread_rwlock_wrlock(&lock);
            if (!v || view_reserve_locked(view_len + 1) < 0) {
                pthread_rwlock_unlock(&lock);
                free(v);
                if (guest_map_shared_pages(g, addr, len, g->ipa_base + addr, 0) < 0) abort();
                guest_region_remove(g, addr, addr + len);
                pthread_rwlock_wrlock(&lock);
                release_owner(g, existing);
                pthread_rwlock_unlock(&lock);
                return -LINUX_ENOMEM;
            }
            *v = (view){ .va = addr, .end = addr + len, .offset = reuse_voff,
                         .prot = prot, .is_cow = 1, .o = existing };
            v->next = views; views = v;
            if (view_index_insert_locked(v) < 0) abort();
            pthread_rwlock_unlock(&lock);
            g->need_tlbi = 1;
            return (int64_t)addr;
        }
        pthread_rwlock_unlock(&lock);
    }

    owner *o = calloc(1, sizeof(*o));
    view *v = calloc(1, sizeof(*v));
    if (!o || !v) { wc_hl_prime_release(prime); free(o); free(v); return -LINUX_ENOMEM; }
    o->seal_fd = -1;
    o->fork_idx = -1;
    o->prime = prime;
    o->dev = identity.st_dev; o->ino = identity.st_ino;
    o->is_cow_owner = is_cow ? 1 : 0;
    o->writable = !is_cow && (access & O_ACCMODE) == O_RDWR && inherited != 1 && !exec_view;
    if (!is_cow && (prot & LINUX_PROT_WRITE) && !o->writable) {
        wc_hl_prime_release(prime); free(o); free(v); return -LINUX_EACCES;
    }
    resolve_guest_path(hfd, guest_path_override, o->guest_path, sizeof(o->guest_path));

    uint64_t gran = ipa_granule();
    uint64_t owner_file_offset = offset - view_offset;
    if (is_cow && !shared_vm_import && identity.st_size > 0) {
        uint64_t fsize = (uint64_t)identity.st_size;
        uint64_t host_eof = (fsize <= UINT64_MAX - (gran - 1))
            ? ((fsize + gran - 1) & ~(gran - 1)) : fsize;
        if (host_eof <= HL_COW_COALESCE_MAX &&
            offset <= host_eof && len <= host_eof - offset) {
            owner_file_offset = 0;
            owner_len = host_eof;
            view_offset = offset;
        }
    }

    int seal_write = (!is_cow && !inherited && (prot & LINUX_PROT_WRITE)) ? 1 : 0;
    /* Only MAP_SHARED mappings that may write (now or via later mprotect) need
     * file-seal checking and writable-map tracking. Skipping MAP_PRIVATE and
     * immutable read-only views avoids fgetxattr/flock on every Android file map. */
    if (!is_cow && (seal_write || o->writable)) {
        hl_wc_seal_guard guard = { .lockfd = -1 };
        if (hl_wc_seal_begin(hfd, HL_WC_SEAL_MAP, seal_write, &guard) < 0) {
            int e = errno; hl_wc_seal_end(&guard); wc_hl_prime_release(o->prime); free(o); free(v); errno = e; return linux_errno();
        }
        if (!inherited && !hl_wc_seal_writable(&guard)) o->writable = 0;
        if (hl_wc_seal_track(&guard, owner_file_offset, owner_len, o->writable, &o->seal_id) < 0) {
            int e = errno; hl_wc_seal_end(&guard); wc_hl_prime_release(o->prime); free(o); free(v); errno = e; return linux_errno();
        }
        if (o->seal_id) o->seal_fd = fcntl(hfd, F_DUPFD_CLOEXEC, 0);
        hl_wc_seal_end(&guard);
        if (o->seal_id && o->seal_fd < 0) { hl_wc_seal_untrack(hfd, o->seal_id); wc_hl_prime_release(o->prime); free(o); free(v); return linux_errno(); }
    }
    int close_afd = 0;
    int allow_ro_cache = (is_cow || (!(prot & LINUX_PROT_WRITE) && !o->writable)) ? 1 : 0;
    int afd = admission_fd(hfd, access, &identity, allow_ro_cache, &close_afd);
    /* Shared page tables still address the entire original owner, even
     * when the first surviving view starts in its middle. */
    int rc = afd < 0 ? -errno : wc_hl_backing_map(afd, owner_file_offset,
        owner_len, o->writable, &o->backing, &o->map);
    if (close_afd && afd >= 0) close(afd);
    if (rc) { map_error(afd < 0 ? "admission-descriptor" : "native-shared-view", rc); hl_wc_seal_untrack(o->seal_fd, o->seal_id); if (o->seal_fd >= 0) close(o->seal_fd);
        wc_hl_prime_release(o->prime); free(o); free(v); errno = -rc; return linux_errno(); }
    if (o->map.mapped_len > UINT64_MAX - gran + 1) goto no_memory;
    o->span = (o->map.mapped_len + gran - 1) & ~(gran - 1);
    uint64_t data_off = o->map.data_offset + view_offset;
    /* HVF requires host-page alignment only. Rust owns the exact host
     * mapping. Match the low bits of the guest VA and the data IPA so
     * even a fixed, unaligned mapping can have a block-sized interior. */
    if (!fixed) {
        uint64_t hint = addr;
        addr = UINT64_MAX;
        if (!hint && len >= BLOCK && len <= g->mmap_limit &&
            BLOCK - 4096 <= g->mmap_limit - len) {
            uint64_t gap = hl_wc_find_va(g, len + BLOCK - 4096);
            if (gap != UINT64_MAX)
                addr = ipa_align(gap, BLOCK, data_off & (BLOCK - 1));
        }
        if (addr == UINT64_MAX) addr = hl_wc_find_va_hint(g, hint, len);
    }
    if (addr == UINT64_MAX || !addr || addr > GUEST_USER_VA_MAX ||
        len > GUEST_USER_VA_MAX - addr) goto no_memory;
    uint64_t phase = (addr - data_off) & (BLOCK - 1);
    uint64_t head = (-addr) & (BLOCK - 1);
    if (shared_vm_import) {
        if (!fixed_ipa || (fixed_ipa & (gran - 1)) ||
            fixed_ipa < g->ipa_base ||
            fixed_ipa - g->ipa_base > g->guest_size ||
            o->span > g->guest_size - (fixed_ipa - g->ipa_base))
            goto no_memory;
        o->ipa = fixed_ipa;
    } else {
        if (len >= head + BLOCK && !(phase & (gran - 1)))
            o->ipa = find_ipa(g, o->span, BLOCK, phase);
        if (!o->ipa) o->ipa = find_ipa(g, o->span, gran, 0);
    }
    if (!o->ipa || o->span > UINT64_MAX - o->ipa) goto no_memory;
    pthread_rwlock_wrlock(&lock);
    if ((shared_vm_import && ipa_used_overlaps_locked(o->ipa, o->span)) ||
        ipa_insert_locked(o->ipa, o->ipa + o->span) < 0) {
        pthread_rwlock_unlock(&lock);
        goto no_memory;
    }
    o->ipa_tracked = 1;
    pthread_rwlock_unlock(&lock);
    if ((flags & LINUX_MAP_FIXED_NOREPLACE) && guest_region_overlaps(g, addr, addr + len)) {
        pthread_rwlock_wrlock(&lock);
        if (o->ipa_tracked) { ipa_remove_locked(o->ipa, o->ipa + o->span); o->ipa_tracked = 0; }
        pthread_rwlock_unlock(&lock);
        hl_wc_seal_untrack(o->seal_fd, o->seal_id); if (o->seal_fd >= 0) close(o->seal_fd);
        wc_hl_prime_release(o->prime); wc_hl_backing_release(o->backing); free(o); free(v); return -LINUX_EEXIST;
    }
    int want_exec = exec_view;
    if (is_cow && !want_exec && ((identity.st_mode & 0111) != 0 || owner_file_offset == 0)) {
        if (hl_hv_map_dry_run(o->map.base, o->map.mapped_len,
                              HV_MEMORY_READ | HV_MEMORY_EXEC,
                              HL_HVMAP_EXTERNAL, NULL) == HL_HVMAP_ALLOW) {
            want_exec = 1;
        }
    }
    o->exec_stage2 = want_exec ? 1 : 0;
    /* Reserve Stage-2 first. If this fails the old guest mapping is intact. */
    hv_return_t result = hv_vm_unmap(o->ipa, o->span);
    if (result != HV_SUCCESS) { map_error("hv-unmap-primary-reservation", result); goto no_memory; }
    result = hv_vm_map(o->map.base, o->ipa, o->map.mapped_len,
        HV_MEMORY_READ | (o->writable ? HV_MEMORY_WRITE : 0) | (o->exec_stage2 ? HV_MEMORY_EXEC : 0));
    if (result != HV_SUCCESS && is_cow && o->exec_stage2 && !exec_view) {
        /* Speculative exec failed (e.g. MNT_NOEXEC); retry read-only Stage-2. */
        o->exec_stage2 = 0;
        result = hv_vm_map(o->map.base, o->ipa, o->map.mapped_len, HV_MEMORY_READ);
    }
    if (result != HV_SUCCESS) {
        map_error("hv-map-native-shared-view", result);
        hl_hv_map_guest_ram((char *)g->host_base + o->ipa - g->ipa_base,
            o->ipa, o->span, HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC);
        if (exec_view) {
            pthread_rwlock_wrlock(&lock);
            if (o->ipa_tracked) { ipa_remove_locked(o->ipa, o->ipa + o->span); o->ipa_tracked = 0; }
            pthread_rwlock_unlock(&lock);
            hl_wc_seal_untrack(o->seal_fd, o->seal_id); if (o->seal_fd >= 0) close(o->seal_fd);
            wc_hl_prime_release(o->prime); wc_hl_backing_release(o->backing); free(o); free(v);
            return is_cow ? -LINUX_ENODEV : -LINUX_EACCES;
        }
        goto no_memory;
    }
    o->refs = 1;
    if (!shared_vm_import) {
        if (fixed && hl_wc_unmap(g, addr, len) < 0) { pthread_rwlock_wrlock(&lock); release_owner(g, o); pthread_rwlock_unlock(&lock); free(v); return -LINUX_ENOMEM; }
        int perms = is_cow
            ? (prot ? (MEM_PERM_R | (exec_view ? MEM_PERM_X : 0)) : 0)
            : (MEM_PERM_R | ((prot & LINUX_PROT_WRITE) ? MEM_PERM_W : 0) | (exec_view ? MEM_PERM_X : 0));
        if (guest_map_shared_pages(g, addr, len, o->ipa + data_off,
            prot ? perms : 0) < 0) {
            pthread_rwlock_wrlock(&lock); release_owner(g, o); pthread_rwlock_unlock(&lock); free(v); return -LINUX_ENOMEM;
        }
    }
    guest_region_remove(g, addr, addr + len);
    if (guest_region_add(g, addr, addr + len, prot, region_flags, offset, o->guest_path) < 0) {
        if (!shared_vm_import && guest_map_shared_pages(g, addr, len, g->ipa_base + addr, 0) < 0) abort();
        pthread_rwlock_wrlock(&lock); release_owner(g, o); pthread_rwlock_unlock(&lock); free(v); return -LINUX_ENOMEM;
    }
    *v = (view){ .va = addr, .end = addr + len, .offset = view_offset,
                 .prot = prot, .is_cow = is_cow, .o = o };
    pthread_rwlock_wrlock(&lock);
    if (view_reserve_locked(view_len + 1) < 0) {
        pthread_rwlock_unlock(&lock);
        if (!shared_vm_import && guest_map_shared_pages(g, addr, len, g->ipa_base + addr, 0) < 0) abort();
        guest_region_remove(g, addr, addr + len);
        pthread_rwlock_wrlock(&lock); release_owner(g, o); pthread_rwlock_unlock(&lock); free(v); return -LINUX_ENOMEM;
    }
    v->next = views; views = v;
    if (view_index_insert_locked(v) < 0) abort();
    pthread_rwlock_unlock(&lock);
    if (getenv("HL_WC_MAP_TRACE"))
        fprintf(stderr, "HL_WC_SHARED_MAP dev=%llu ino=%llu offset=%llu len=%llu native_base=%p native_delta=%llu native_len=%llu guest_va=0x%llx ipa=0x%llx prot=%d writable=%d exec_s2=%d inherited=%d\n",
            (unsigned long long)o->dev, (unsigned long long)o->ino,
            (unsigned long long)offset, (unsigned long long)len, o->map.base,
            (unsigned long long)o->map.data_offset, (unsigned long long)o->map.mapped_len,
            (unsigned long long)addr, (unsigned long long)o->ipa, prot, o->writable, o->exec_stage2, inherited);
    g->need_tlbi = 1;
    return (int64_t)addr;
no_memory:
    if (o->ipa_tracked) {
        pthread_rwlock_wrlock(&lock);
        ipa_remove_locked(o->ipa, o->ipa + o->span);
        o->ipa_tracked = 0;
        pthread_rwlock_unlock(&lock);
    }
    hl_wc_seal_untrack(o->seal_fd, o->seal_id); if (o->seal_fd >= 0) close(o->seal_fd);
    wc_hl_prime_release(o->prime); wc_hl_backing_release(o->backing); free(o); free(v); return -LINUX_ENOMEM;
}
int64_t hl_wc_mmap(guest_t *g, uint64_t addr, uint64_t len, int prot,
    int flags, int fd, int64_t offset) {
    if (!len || offset < 0 || (offset & 4095) || len > UINT64_MAX - 4095) return -LINUX_EINVAL;
    len = (len + 4095) & ~4095ULL;
    if (len > (uint64_t)INT64_MAX - (uint64_t)offset) return -LINUX_EINVAL;
    if ((flags & (LINUX_MAP_FIXED | LINUX_MAP_FIXED_NOREPLACE)) &&
        ((addr & 4095) || len > UINT64_MAX - addr)) return -LINUX_EINVAL;
    /* Pin via hl_fd_get_pinned so refcounted hl_descriptor_t entries (e.g.
     * writable files / POSIX fcntl(F_SETLK) holders like SQLite WAL -shm) are
     * retained without F_DUPFD_CLOEXEC+close(), while legacy unpromoted slots
     * still pin safely against concurrent close/dup2. */
    hl_fd_ref_t fdref __attribute__((cleanup(hl_fd_put))) = {0};
    if (hl_fd_get_pinned(fd, &fdref) < 0 || fdref.host_fd < 0) return -LINUX_EBADF;
    void *prime = (fdref.of && fdref.of->state && hl_wc_is_memfd(fdref.of))
        ? wc_hl_prime_clone(fdref.of->state) : NULL;
    const char *path_hint = (fdref.of && fdref.of->guest_path_hint &&
                             fdref.of->guest_path_hint[0] == '/')
        ? fdref.of->guest_path_hint : NULL;
    return map_host(g, addr, len, prot, flags, fdref.host_fd, (uint64_t)offset, 0, prime, NULL, -1, NULL, 0, path_hint);
}

static int64_t mmap_cow_common(guest_t *g, uint64_t addr, uint64_t len, int prot,
    int flags, int hfd, int64_t offset, int is_memfd, void *prime,
    const char *guest_path_override) {
    if (!len || offset < 0 || (offset & 4095) || len > UINT64_MAX - 4095) {
        wc_hl_prime_release(prime); return -LINUX_EINVAL;
    }
    if (prot == LINUX_PROT_NONE ||
        ((prot & LINUX_PROT_WRITE) && (prot & LINUX_PROT_EXEC))) {
        wc_hl_prime_release(prime); return -LINUX_ENODEV;
    }
    len = (len + 4095) & ~4095ULL;
    if (len > (uint64_t)INT64_MAX - (uint64_t)offset) {
        wc_hl_prime_release(prime); return -LINUX_EINVAL;
    }
    int fixed = (flags & (LINUX_MAP_FIXED | LINUX_MAP_FIXED_NOREPLACE)) != 0;
    if (fixed && ((addr & 4095) || len > UINT64_MAX - addr)) {
        wc_hl_prime_release(prime); return -LINUX_EINVAL;
    }
    if (fixed && addr > GUEST_USER_VA_MAX) {
        wc_hl_prime_release(prime); return -LINUX_ENODEV;
    }
    if (hfd < 0) {
        wc_hl_prime_release(prime); return -LINUX_ENODEV;
    }
    int mode = fcntl(hfd, F_GETFL);
    if (mode < 0 || (mode & O_ACCMODE) == O_WRONLY) {
        wc_hl_prime_release(prime); return -LINUX_ENODEV;
    }
    struct stat st;
    if (fstat(hfd, &st) != 0 || !hl_stat_is_reg_or_psxshm(&st) || st.st_size <= 0) {
        wc_hl_prime_release(prime); return -LINUX_ENODEV;
    }
    uint64_t fsize = (uint64_t)st.st_size;
    uint64_t uoff = (uint64_t)offset;
    if (uoff >= fsize) {
        wc_hl_prime_release(prime); return -LINUX_ENODEV;
    }
    int is_rdonly_regular = (!is_memfd && (mode & O_ACCMODE) != O_RDWR);
    uint64_t min_bytes = is_rdonly_regular ? hl_wc_shared_file_min_bytes() : 0;
    if (min_bytes > 0 && fsize < min_bytes) {
        wc_hl_prime_release(prime); return -LINUX_ENODEV;
    }
    int exec_view = (prot & LINUX_PROT_EXEC) != 0;
    uint64_t gran = ipa_granule();
    uint64_t host_eof = (fsize <= UINT64_MAX - (gran - 1))
        ? ((fsize + gran - 1) & ~(gran - 1)) : fsize;
    if (min_bytes > 0 && host_eof > HL_COW_COALESCE_MAX && len < min_bytes) {
        pthread_rwlock_rdlock(&lock);
        int covered = find_covering_cow_owner_locked(&st, uoff, len, exec_view) != NULL;
        pthread_rwlock_unlock(&lock);
        if (!covered) {
            wc_hl_prime_release(prime); return -LINUX_ENODEV;
        }
    }

    int fits_file = (len <= fsize - uoff);
    int fits_host_eof_ro = (!(prot & LINUX_PROT_WRITE) && uoff <= host_eof && len <= host_eof - uoff);
    if (fits_file || fits_host_eof_ro) {
        return map_host(g, addr, len, prot, flags, hfd, uoff, 0, prime, &st, mode,
                        NULL, 1, guest_path_override);
    }

    /* Tail past EOF for writable MAP_PRIVATE or RO/RX beyond XNU's zero-padded
     * host page: map the in-file 4 KiB-aligned prefix via hl_wc_mmap_cow and
     * materialize the tail in private guest RAM without risking SIGBUS. */
    uint64_t in_file_4k = (fsize - uoff) & ~4095ULL;
    uint64_t tail_len = len - in_file_4k;
    if (in_file_4k == 0 || tail_len > 16ULL * 1024 * 1024 ||
        (min_bytes > 0 && in_file_4k < min_bytes)) {
        wc_hl_prime_release(prime); return -LINUX_ENODEV;
    }
    uint64_t base_va;
    if (fixed) {
        if (addr < g->ipa_base || len > GUEST_USER_VA_MAX - addr ||
            (addr - g->ipa_base) > g->guest_size ||
            len > g->guest_size - (addr - g->ipa_base)) {
            wc_hl_prime_release(prime); return -LINUX_ENODEV;
        }
        if ((flags & LINUX_MAP_FIXED_NOREPLACE) &&
            guest_region_overlaps(g, addr - g->ipa_base, (addr - g->ipa_base) + len)) {
            wc_hl_prime_release(prime); return -LINUX_EEXIST;
        }
        base_va = addr;
    } else {
        base_va = hl_wc_find_va_hint(g, addr, len);
        if (base_va == UINT64_MAX || !base_va ||
            base_va < g->ipa_base ||
            (base_va - g->ipa_base) > g->guest_size ||
            len > g->guest_size - (base_va - g->ipa_base)) {
            wc_hl_prime_release(prime); return -LINUX_ENODEV;
        }
    }

    int prefix_flags = (flags & ~LINUX_MAP_FIXED_NOREPLACE) | LINUX_MAP_FIXED;
    int64_t pr = map_host(g, base_va, in_file_4k, prot, prefix_flags, hfd, uoff,
                          0, prime, &st, mode, NULL, 1, guest_path_override);
    if (pr < 0) return pr;

    uint64_t tail_va = base_va + in_file_4k;
    uint64_t tail_off = tail_va - g->ipa_base;
    if (fixed && hl_wc_unmap(g, tail_va, tail_len) < 0) {
        (void)hl_wc_unmap(g, base_va, in_file_4k);
        return -LINUX_ENOMEM;
    }
    memset((uint8_t *)g->host_base + tail_off, 0, tail_len);
    uint64_t rem_file = fsize - (uoff + in_file_4k);
    if (rem_file > tail_len) rem_file = tail_len;
    uint64_t got = 0;
    while (got < rem_file) {
        ssize_t nr = pread(hfd, (uint8_t *)g->host_base + tail_off + got,
                           rem_file - got, (off_t)(uoff + in_file_4k + got));
        if (nr < 0 && errno == EINTR) continue;
        if (nr <= 0) break;
        got += (uint64_t)nr;
    }
    if (exec_view)
        sys_icache_invalidate((uint8_t *)g->host_base + tail_off, tail_len);
    int page_perms = MEM_PERM_R;
    if (prot & LINUX_PROT_WRITE) page_perms |= MEM_PERM_W;
    if (prot & LINUX_PROT_EXEC)  page_perms |= MEM_PERM_X;
    if (guest_extend_page_tables(g, tail_off, tail_off + tail_len, page_perms) < 0) {
        (void)hl_wc_unmap(g, base_va, in_file_4k);
        return -LINUX_ENOMEM;
    }
    guest_update_perms(g, tail_off, tail_off + tail_len, page_perms);
    char tail_name[64];
    resolve_guest_path(hfd, guest_path_override, tail_name, sizeof(tail_name));
    guest_region_remove(g, tail_off, tail_off + tail_len);
    if (guest_region_add(g, tail_off, tail_off + tail_len, prot,
                         LINUX_MAP_PRIVATE | HL_REGION_EVER_MAPPED,
                         uoff + in_file_4k, tail_name) < 0) {
        (void)hl_wc_unmap(g, base_va, in_file_4k);
        return -LINUX_ENOMEM;
    }
    if (tail_off >= MMAP_BASE && tail_off + tail_len > g->mmap_next)
        g->mmap_next = tail_off + tail_len;
    g->need_tlbi = 1;
    return (int64_t)base_va;
}

int64_t hl_wc_mmap_cow_host_fd(guest_t *g, uint64_t addr, uint64_t len, int prot,
    int flags, int hfd, int64_t offset, const char *guest_path_override) {
    return mmap_cow_common(g, addr, len, prot, flags, hfd, offset, 0, NULL, guest_path_override);
}

int64_t hl_wc_mmap_cow(guest_t *g, uint64_t addr, uint64_t len, int prot,
    int flags, int fd, int64_t offset) {
    if (!len || offset < 0 || (offset & 4095) || len > UINT64_MAX - 4095) return -LINUX_EINVAL;
    if (prot == LINUX_PROT_NONE ||
        ((prot & LINUX_PROT_WRITE) && (prot & LINUX_PROT_EXEC))) return -LINUX_ENODEV;
    hl_fd_ref_t fdref __attribute__((cleanup(hl_fd_put))) = {0};
    if (hl_fd_get_pinned(fd, &fdref) < 0) return -LINUX_EBADF;
    if ((fdref.kind != FD_REGULAR && fdref.kind != FD_FUSE_FILE) || fdref.host_fd < 0)
        return -LINUX_ENODEV;
    int is_memfd = (fdref.of && hl_wc_is_memfd(fdref.of));
    void *prime = (is_memfd && fdref.of->state) ? wc_hl_prime_clone(fdref.of->state) : NULL;
    const char *path_hint = (fdref.of && fdref.of->guest_path_hint &&
                             fdref.of->guest_path_hint[0] == '/')
        ? fdref.of->guest_path_hint : NULL;
    return mmap_cow_common(g, addr, len, prot, flags, fdref.host_fd, offset, is_memfd, prime, path_hint);
}
void hl_wc_reset(guest_t *g) {
    if (g->vm_shared) {
        /* Detaching from a vfork parent's shared address space: release our
         * own HVF Stage-2 mappings and view records without mutating the
         * parent's shared Stage-1 page tables. */
        pthread_rwlock_wrlock(&lock);
        while (views) {
            view *v = views;
            views = v->next;
            guest_region_remove(g, v->va, v->end);
            release_owner(g, v->o);
            free(v);
        }
        view_len = 0;
        atomic_store_explicit(&view_count_atomic, 0, memory_order_release);
        atomic_store_explicit(&cow_view_count, 0, memory_order_release);
        ipa_free_len = 0;
        ipa_free_max = 0;
        ipa_win_lo = 0;
        ipa_win_hi = 0;
        ipa_cursor = 0;
        pthread_rwlock_unlock(&lock);
        return;
    }
    while (views) {
        uint64_t va = views->va, len = views->end - va;
        if (hl_wc_unmap(g, va, len) < 0) abort();
    }
}

void hl_wc_detach_vm(guest_t *g) {
    /* Called only from guest_destroy() immediately before hv_vm_destroy(),
     * after all vCPUs are destroyed and no worker threads remain.
     * Unmap Stage-2 ranges while the VM still exists without remapping guest
     * RAM or mutating Stage-1 page tables, and defer munmap()+close() of all
     * Rust Backings to hl_wc_vm_destroyed() AFTER hv_vm_destroy() completes. */
    pthread_rwlock_wrlock(&lock);
    while (views) {
        view *v = views;
        views = v->next;
        guest_region_remove(g, v->va, v->end);
        owner *o = v->o;
        if (--o->refs == 0) {
            if (o->ipa_tracked) {
                ipa_remove_locked(o->ipa, o->ipa + o->span);
                o->ipa_tracked = 0;
            }
            o->stage2_removed = hv_vm_unmap(o->ipa, o->map.mapped_len) == HV_SUCCESS;
            o->retired = 1;
            o->retained_next = retained;
            retained = o;
        }
        free(v);
    }
    view_len = 0;
    atomic_store_explicit(&view_count_atomic, 0, memory_order_release);
    atomic_store_explicit(&cow_view_count, 0, memory_order_release);
    ipa_used_len = 0;
    ipa_free_len = 0;
    ipa_free_max = 0;
    ipa_win_lo = 0;
    ipa_win_hi = 0;
    ipa_cursor = 0;
    pthread_rwlock_unlock(&lock);
}
struct hl_wc_fork_plan {
    owner **owners;
    hl_wc_fork_record *views;
    int32_t n_owners;
    int32_t n_views;
};

struct hl_wc_fork_import_ctx {
    owner **owners;
    int32_t n_owners;
};

hl_wc_fork_plan *hl_wc_fork_begin(int32_t *out_owners, int32_t *out_views) {
    if (!out_owners || !out_views) { errno = EINVAL; return NULL; }
    *out_owners = 0;
    *out_views = 0;
    size_t vcount = 0;
    for (view *v = views; v; v = v->next) {
        if (vcount >= (size_t)INT_MAX) { errno = EOVERFLOW; return NULL; }
        v->o->fork_idx = -1;
        vcount++;
    }
    if (vcount == 0) return NULL;
    hl_wc_fork_plan *plan = calloc(1, sizeof(*plan));
    if (!plan) { errno = ENOMEM; return NULL; }
    plan->owners = calloc(vcount, sizeof(*plan->owners));
    plan->views = calloc(vcount, sizeof(*plan->views));
    if (!plan->owners || !plan->views) {
        free(plan->owners);
        free(plan->views);
        free(plan);
        errno = ENOMEM;
        return NULL;
    }
    int32_t no = 0;
    int32_t nv = 0;
    for (view *v = views; v; v = v->next) {
        owner *o = v->o;
        if (o->fork_idx < 0) {
            o->fork_idx = no;
            plan->owners[no++] = o;
        }
        plan->views[nv++] = (hl_wc_fork_record){
            .va = v->va,
            .len = v->end - v->va,
            .offset = o->map.file_offset + v->offset,
            .ipa = o->ipa,
            .view_offset = v->offset,
            .owner_len = o->map.len,
            .prot = v->prot,
            .writable = o->writable,
            .is_cow = v->is_cow,
            .owner_idx = o->fork_idx,
        };
    }
    for (int32_t i = 0; i < no; i++) plan->owners[i]->fork_idx = -1;
    plan->n_owners = no;
    plan->n_views = nv;
    *out_owners = no;
    *out_views = nv;
    return plan;
}

int hl_wc_fork_export_owner(hl_wc_fork_plan *plan, int32_t owner_idx,
                            hl_wc_fork_owner *out, int *fd_out) {
    if (!plan || !out || !fd_out || owner_idx < 0 || owner_idx >= plan->n_owners) {
        errno = EINVAL;
        return -1;
    }
    owner *o = plan->owners[owner_idx];
    memset(out, 0, sizeof(*out));
    out->ipa = o->ipa;
    out->file_offset = o->map.file_offset;
    out->owner_len = o->map.len;
    out->writable = o->writable ? 1 : 0;
    out->is_cow = o->is_cow_owner ? 1 : 0;
    out->exec_stage2 = o->exec_stage2 ? 1 : 0;
    snprintf(out->guest_path, sizeof(out->guest_path), "%s",
             o->guest_path[0] ? o->guest_path : "[waycompose-shared]");
    int rc = wc_hl_backing_export_fd(o->backing, fd_out);
    if (rc < 0) { errno = -rc; return -1; }
    return 0;
}

int hl_wc_fork_export_view(const hl_wc_fork_plan *plan, int32_t view_idx,
                           hl_wc_fork_record *out) {
    if (!plan || !out || view_idx < 0 || view_idx >= plan->n_views) {
        errno = EINVAL;
        return -1;
    }
    *out = plan->views[view_idx];
    return 0;
}

void hl_wc_fork_end(hl_wc_fork_plan *plan) {
    if (!plan) return;
    free(plan->owners);
    free(plan->views);
    free(plan);
}

hl_wc_fork_import_ctx *hl_wc_fork_import_begin(int32_t n_owners) {
    if (n_owners < 0 || n_owners > 1048576) { errno = EINVAL; return NULL; }
    hl_wc_fork_import_ctx *ctx = calloc(1, sizeof(*ctx));
    if (!ctx) { errno = ENOMEM; return NULL; }
    if (n_owners > 0) {
        ctx->owners = calloc((size_t)n_owners, sizeof(*ctx->owners));
        if (!ctx->owners) { free(ctx); errno = ENOMEM; return NULL; }
    }
    ctx->n_owners = n_owners;
    return ctx;
}

int hl_wc_fork_import_owner(guest_t *g, hl_wc_fork_import_ctx *ctx,
                            int32_t owner_idx, const hl_wc_fork_owner *in, int fd) {
    if (!g || !ctx || !in || fd < 0 ||
        owner_idx < 0 || owner_idx >= ctx->n_owners || ctx->owners[owner_idx] != NULL) {
        errno = EINVAL;
        return -1;
    }
    if (g->is_rosetta) { errno = EOPNOTSUPP; return -1; }
    if (!in->owner_len || (in->file_offset & 4095ULL) ||
        in->file_offset > (uint64_t)INT64_MAX ||
        in->owner_len > (uint64_t)INT64_MAX - in->file_offset) { errno = EINVAL; return -1; }
    if ((in->is_cow && in->writable) || (in->writable && in->exec_stage2)) {
        errno = EACCES;
        return -1;
    }
    void *prime = NULL;
    uint8_t token[448];
    int ntok = hl_wc_token_snapshot(fd, token, sizeof(token));
    if (ntok > 0 && wc_hl_prime_register(fd, token, (uint64_t)ntok, &prime) < 0)
        return -1;

    struct stat identity;
    if (fstat(fd, &identity) != 0) {
        int e = errno; wc_hl_prime_release(prime); errno = e; return -1;
    }
    int access = fcntl(fd, F_GETFL);
    if (access < 0 || (access & O_ACCMODE) == O_WRONLY) {
        int e = access < 0 ? errno : EACCES;
        wc_hl_prime_release(prime); errno = e; return -1;
    }

    owner *o = calloc(1, sizeof(*o));
    if (!o) { wc_hl_prime_release(prime); errno = ENOMEM; return -1; }
    o->seal_fd = -1;
    o->fork_idx = -1;
    o->prime = prime;
    o->dev = identity.st_dev;
    o->ino = identity.st_ino;
    o->is_cow_owner = in->is_cow ? 1 : 0;
    o->writable = (!o->is_cow_owner && in->writable && (access & O_ACCMODE) == O_RDWR) ? 1 : 0;
    o->exec_stage2 = (!o->writable && in->exec_stage2) ? 1 : 0;
    if (in->guest_path[0]) {
        snprintf(o->guest_path, sizeof(o->guest_path), "%.*s",
                 (int)(sizeof(in->guest_path) - 1), in->guest_path);
    } else {
        resolve_guest_path(fd, NULL, o->guest_path, sizeof(o->guest_path));
    }

    if (!o->is_cow_owner && o->writable) {
        hl_wc_seal_guard guard = { .lockfd = -1 };
        if (hl_wc_seal_begin(fd, HL_WC_SEAL_MAP, 0, &guard) < 0) {
            int e = errno; hl_wc_seal_end(&guard); wc_hl_prime_release(o->prime); free(o); errno = e; return -1;
        }
        if (hl_wc_seal_track(&guard, in->file_offset, in->owner_len, o->writable, &o->seal_id) < 0) {
            int e = errno; hl_wc_seal_end(&guard); wc_hl_prime_release(o->prime); free(o); errno = e; return -1;
        }
        if (o->seal_id) o->seal_fd = fcntl(fd, F_DUPFD_CLOEXEC, 0);
        hl_wc_seal_end(&guard);
        if (o->seal_id && o->seal_fd < 0) {
            int e = errno; hl_wc_seal_untrack(fd, o->seal_id); wc_hl_prime_release(o->prime); free(o); errno = e; return -1;
        }
    }

    int close_afd = 0;
    int allow_ro_cache = (o->is_cow_owner || !o->writable) ? 1 : 0;
    int afd = admission_fd(fd, access, &identity, allow_ro_cache, &close_afd);
    int rc = afd < 0 ? -errno : wc_hl_backing_map(afd, in->file_offset,
        in->owner_len, o->writable, &o->backing, &o->map);
    if (close_afd && afd >= 0) close(afd);
    if (rc) {
        map_error(afd < 0 ? "fork-admission-descriptor" : "fork-native-shared-view", rc);
        hl_wc_seal_untrack(o->seal_fd, o->seal_id);
        if (o->seal_fd >= 0) close(o->seal_fd);
        wc_hl_prime_release(o->prime);
        free(o);
        errno = -rc;
        return -1;
    }

    uint64_t gran = ipa_granule();
    if (o->map.mapped_len > UINT64_MAX - gran + 1) goto fail;
    o->span = (o->map.mapped_len + gran - 1) & ~(gran - 1);

    if (g->vm_shared) {
        if (!in->ipa || (in->ipa & (gran - 1)) ||
            in->ipa < g->ipa_base ||
            in->ipa - g->ipa_base > g->guest_size ||
            o->span > g->guest_size - (in->ipa - g->ipa_base)) goto fail;
        o->ipa = in->ipa;
        pthread_rwlock_wrlock(&lock);
        if (ipa_used_overlaps_locked(o->ipa, o->span) ||
            ipa_insert_locked(o->ipa, o->ipa + o->span) < 0) {
            pthread_rwlock_unlock(&lock);
            goto fail;
        }
        o->ipa_tracked = 1;
        pthread_rwlock_unlock(&lock);
    } else {
        uint64_t win_lo = (g->mmap_limit + 0x80000000ULL + BLOCK - 1) & ~(BLOCK - 1);
        uint64_t win_hi = g->interp_base & ~(gran - 1);
        int can_reuse = (in->ipa >= win_lo && in->ipa <= win_hi &&
                         o->span <= win_hi - in->ipa &&
                         (in->ipa & (gran - 1)) == 0 &&
                         !hl_shm_ipa_busy(in->ipa, o->span));
        if (can_reuse) {
            pthread_rwlock_wrlock(&lock);
            if (!ipa_used_overlaps_locked(in->ipa, o->span) &&
                ipa_insert_locked(in->ipa, in->ipa + o->span) == 0) {
                o->ipa = in->ipa;
                o->ipa_tracked = 1;
            }
            pthread_rwlock_unlock(&lock);
        }
        if (!o->ipa) {
            o->ipa = find_ipa(g, o->span, gran, 0);
            if (!o->ipa) goto fail;
            pthread_rwlock_wrlock(&lock);
            if (ipa_insert_locked(o->ipa, o->ipa + o->span) < 0) {
                pthread_rwlock_unlock(&lock);
                goto fail;
            }
            o->ipa_tracked = 1;
            pthread_rwlock_unlock(&lock);
        }
    }

    hv_return_t result = hv_vm_unmap(o->ipa, o->span);
    if (result != HV_SUCCESS) { map_error("fork-hv-unmap-primary", result); goto fail; }
    hv_memory_flags_t s2_flags = HV_MEMORY_READ |
        (o->writable ? HV_MEMORY_WRITE : 0) |
        (o->exec_stage2 ? HV_MEMORY_EXEC : 0);
    result = hv_vm_map(o->map.base, o->ipa, o->map.mapped_len, s2_flags);
    if (result != HV_SUCCESS) {
        map_error("fork-hv-map-native", result);
        hl_hv_map_guest_ram((char *)g->host_base + o->ipa - g->ipa_base,
            o->ipa, o->span, HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC);
        goto fail;
    }

    /* Hold 1 reference owned by ctx until hl_wc_fork_import_end(). */
    o->refs = 1;
    ctx->owners[owner_idx] = o;
    return 0;

fail:
    if (o->ipa_tracked) {
        pthread_rwlock_wrlock(&lock);
        ipa_remove_locked(o->ipa, o->ipa + o->span);
        o->ipa_tracked = 0;
        pthread_rwlock_unlock(&lock);
    }
    hl_wc_seal_untrack(o->seal_fd, o->seal_id);
    if (o->seal_fd >= 0) close(o->seal_fd);
    wc_hl_prime_release(o->prime);
    wc_hl_backing_release(o->backing);
    free(o);
    errno = ENOMEM;
    return -1;
}

int hl_wc_fork_import_view(guest_t *g, hl_wc_fork_import_ctx *ctx,
                           const hl_wc_fork_record *in) {
    if (!g || !ctx || !in || in->owner_idx < 0 || in->owner_idx >= ctx->n_owners) {
        errno = EINVAL;
        return -1;
    }
    owner *o = ctx->owners[in->owner_idx];
    if (!o) { errno = EINVAL; return -1; }
    if (!in->len || (in->va & 4095ULL) || (in->len & 4095ULL) ||
        in->va > GUEST_USER_VA_MAX || in->len > GUEST_USER_VA_MAX - in->va) {
        errno = EINVAL;
        return -1;
    }
    if (in->view_offset > o->map.len || in->len > o->map.len - in->view_offset) {
        errno = EINVAL;
        return -1;
    }
    if ((in->is_cow && !o->is_cow_owner) || (!in->is_cow && o->is_cow_owner)) {
        errno = EINVAL;
        return -1;
    }
    if ((in->prot & ~(LINUX_PROT_READ | LINUX_PROT_WRITE | LINUX_PROT_EXEC)) ||
        ((in->prot & LINUX_PROT_WRITE) && (in->prot & LINUX_PROT_EXEC)) ||
        (!in->is_cow && !o->writable && (in->prot & LINUX_PROT_WRITE)) ||
        (!in->is_cow && (in->prot & LINUX_PROT_EXEC) && !o->exec_stage2)) {
        errno = EACCES;
        return -1;
    }
    pthread_rwlock_rdlock(&lock);
    int dup_overlap = view_overlaps_locked(in->va, in->va + in->len);
    pthread_rwlock_unlock(&lock);
    if (dup_overlap) {
        errno = EEXIST;
        return -1;
    }

    view *v = calloc(1, sizeof(*v));
    if (!v) { errno = ENOMEM; return -1; }

    if (!g->vm_shared) {
        int perms = 0;
        if (in->prot != 0) {
            if (in->is_cow) {
                perms = MEM_PERM_R;
                if ((in->prot & LINUX_PROT_EXEC) && !(in->prot & LINUX_PROT_WRITE) && o->exec_stage2)
                    perms |= MEM_PERM_X;
            } else {
                perms = MEM_PERM_R |
                    ((in->prot & LINUX_PROT_WRITE) ? MEM_PERM_W : 0) |
                    ((in->prot & LINUX_PROT_EXEC) ? MEM_PERM_X : 0);
            }
        }
        if (guest_map_shared_pages(g, in->va, in->len,
            o->ipa + o->map.data_offset + in->view_offset, perms) < 0) {
            free(v);
            errno = ENOMEM;
            return -1;
        }
    }

    int region_flags = in->is_cow ? LINUX_MAP_PRIVATE : LINUX_MAP_SHARED;
    guest_region_remove(g, in->va, in->va + in->len);
    if (guest_region_add(g, in->va, in->va + in->len, in->prot, region_flags,
                         o->map.file_offset + in->view_offset, o->guest_path) < 0) {
        if (!g->vm_shared && guest_map_shared_pages(g, in->va, in->len, g->ipa_base + in->va, 0) < 0)
            abort();
        free(v);
        errno = ENOMEM;
        return -1;
    }

    pthread_rwlock_wrlock(&lock);
    if (view_overlaps_locked(in->va, in->va + in->len) ||
        view_reserve_locked(view_len + 1) < 0) {
        int overlap_err = view_overlaps_locked(in->va, in->va + in->len);
        pthread_rwlock_unlock(&lock);
        if (!g->vm_shared && guest_map_shared_pages(g, in->va, in->len, g->ipa_base + in->va, 0) < 0)
            abort();
        guest_region_remove(g, in->va, in->va + in->len);
        free(v);
        errno = overlap_err ? EEXIST : ENOMEM;
        return -1;
    }
    o->refs++;
    *v = (view){ .va = in->va, .end = in->va + in->len, .offset = in->view_offset,
                 .prot = in->prot, .is_cow = in->is_cow, .o = o };
    v->next = views; views = v;
    if (view_index_insert_locked(v) < 0) abort();
    pthread_rwlock_unlock(&lock);
    g->need_tlbi = 1;
    return 0;
}

void hl_wc_fork_import_end(guest_t *g, hl_wc_fork_import_ctx *ctx) {
    if (!ctx) return;
    if (ctx->owners) {
        pthread_rwlock_wrlock(&lock);
        for (int32_t i = 0; i < ctx->n_owners; i++) {
            if (ctx->owners[i]) {
                release_owner(g, ctx->owners[i]);
                ctx->owners[i] = NULL;
            }
        }
        pthread_rwlock_unlock(&lock);
        free(ctx->owners);
    }
    free(ctx);
}

int hl_wc_fork_count(void) {
    int n = 0;
    for (view *v = views; v; v = v->next) { if (n == INT_MAX) return -1; n++; }
    return n;
}
int hl_wc_fork_export(int index, hl_wc_fork_record *out, int *fd) {
    if (index < 0 || !out || !fd) return -1;
    view *v = views;
    while (v && index-- > 0) v = v->next;
    if (!v) return -1;
    *out = (hl_wc_fork_record){ .va = v->va, .len = v->end - v->va,
        .offset = v->o->map.file_offset + v->offset, .ipa = v->o->ipa,
        .view_offset = v->offset, .owner_len = v->o->map.len,
        .prot = v->prot, .writable = v->o->writable, .is_cow = v->is_cow,
        .owner_idx = -1 };
    return wc_hl_backing_export_fd(v->o->backing, fd);
}
int hl_wc_fork_import(guest_t *g, const hl_wc_fork_record *in, int fd) {
    void *prime = NULL;
    uint8_t token[448];
    int n = hl_wc_token_snapshot(fd, token, sizeof(token));
    if (n > 0 && wc_hl_prime_register(fd, token, (uint64_t)n, &prime) < 0) return -1;
    int map_flags = LINUX_MAP_FIXED | (in->is_cow ? LINUX_MAP_PRIVATE : LINUX_MAP_SHARED);
    int inherited = in->is_cow ? 1 : (in->writable ? 2 : 1);
    int64_t rc = map_host(g, in->va, in->len, in->prot, map_flags, fd, in->offset,
        inherited, prime, NULL, -1, g->vm_shared ? in : NULL, in->is_cow, NULL);
    return rc == (int64_t)in->va ? 0 : -1;
}

/* PulseAudio's upstream POSIX SHM names are not filesystem files on Darwin.
 * A strict name adapter makes Linux shm_open/shm_unlink use the same kernel
 * objects as native libpulse. Native permissions and ownership remain decisive. */
#include <sys/mman.h>
#include <sys/stat.h>
#include <string.h>
static const char *pulse_name(const char *path) {
    if (!path) return NULL;
    const char *prefix = "/dev/shm/pulse-shm-";
    size_t n = strlen(prefix);
    if (strncmp(path, prefix, n) != 0 || !path[n]) return NULL;
    for (const char *p = path + n; *p; p++) if (*p < '0' || *p > '9') return NULL;
    return path + 8; /* /pulse-shm-N */
}
int64_t hl_wc_shm_open(const char *path, int flags, int mode) {
    const char *name = pulse_name(path);
    if (!name) return INT64_MIN;
    int hfd = shm_open(name, translate_open_flags(flags), (mode_t)mode);
    if (hfd < 0) return linux_errno();
    (void)fcntl(hfd, F_SETFD, FD_CLOEXEC);
    struct stat st;
    if (fstat(hfd, &st) != 0 || st.st_uid != geteuid()) {
        close(hfd); return -LINUX_EACCES;
    }
    hl_open_file_t *of = hl_open_file_create(FD_REGULAR, &hl_fd_ops_host_file, (uint32_t)flags, NULL);
    if (!of) { close(hfd); return -LINUX_ENOMEM; }
    int fd = hl_fd_install(of, hfd, flags & LINUX_O_CLOEXEC);
    return fd < 0 ? -LINUX_EMFILE : fd;
}
int64_t hl_wc_shm_unlink(const char *path, int flags) {
    const char *name = pulse_name(path);
    if (!name) return INT64_MIN;
    if (flags) return -LINUX_EINVAL;
    int fd = shm_open(name, O_RDONLY, 0);
    if (fd < 0) return linux_errno();
    struct stat st;
    int rc = fstat(fd, &st);
    close(fd);
    if (rc != 0) return linux_errno();
    if (st.st_uid != geteuid()) return -LINUX_EACCES;
    return shm_unlink(name) == 0 ? 0 : linux_errno();
}

int64_t hl_wc_msync(uint64_t addr, uint64_t len, int flags) {
    if ((addr & 4095) || len > UINT64_MAX - addr || (flags & ~7) || (flags & 5) == 5)
        return -LINUX_EINVAL;
    int native = (flags & 4) ? MS_SYNC : MS_ASYNC;
    if (flags & 2) native |= MS_INVALIDATE;
    /* Caller holds mmap_lock. The list cannot change while msync operates;
     * the resolver's separate mutex is not held during blocking filesystem IO. */
    for (view *v = views; v; v = v->next) {
        if (!overlap(addr, addr + len, v->va, v->end)) continue;
        if (msync(v->o->map.base, v->o->map.mapped_len, native) < 0) return linux_errno();
    }
    return 0;
}

void hl_wc_vm_destroyed(void) {
    /* Only called after successful hv_vm_destroy, with no active workers. */
    while (retained) {
        owner *o = retained;
        retained = o->retained_next;
        hl_wc_seal_untrack(o->seal_fd, o->seal_id);
        if (o->seal_fd >= 0) close(o->seal_fd);
        wc_hl_prime_release(o->prime);
        wc_hl_backing_release(o->backing);
        free(o);
    }
    free(view_arr); view_arr = NULL; view_len = 0; view_cap = 0;
    atomic_store_explicit(&view_count_atomic, 0, memory_order_release);
    atomic_store_explicit(&cow_view_count, 0, memory_order_release);
    free(ipa_used); ipa_used = NULL; ipa_used_len = 0; ipa_used_cap = 0;
    free(ipa_free); ipa_free = NULL; ipa_free_len = 0; ipa_free_cap = 0;
    ipa_free_max = 0;
    ipa_win_lo = 0; ipa_win_hi = 0; ipa_cursor = 0;
}

void hl_wc_prime_attach(int fd, const void *prime) {
    if (fd < 0 || !prime) return;
    struct stat st;
    if (fstat(fd, &st) != 0) return;
    if (st.st_dev == 0 && st.st_ino == 0) return;
    pthread_mutex_lock(&mmap_lock);
    pthread_rwlock_wrlock(&lock);
    for (view *v = views; v; v = v->next) {
        owner *o = v->o;
        if (!o->prime && o->dev == st.st_dev && o->ino == st.st_ino)
            o->prime = wc_hl_prime_clone(prime);
    }
    pthread_rwlock_unlock(&lock);
    pthread_mutex_unlock(&mmap_lock);
}

#endif /* !HL_WC_SHARED_TEST */
