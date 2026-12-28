#ifndef HL_WC_SHARED_H
#define HL_WC_SHARED_H
#include "guest.h"
#include <stdint.h>
/* All mutating calls require mmap_lock, never fd_lock. */
int64_t hl_wc_mmap(guest_t *, uint64_t, uint64_t, int, int, int, int64_t);
int64_t hl_wc_mmap_cow(guest_t *, uint64_t, uint64_t, int, int, int, int64_t);
int64_t hl_wc_mmap_cow_host_fd(guest_t *, uint64_t, uint64_t, int, int, int, int64_t, const char *);
uint64_t hl_wc_shared_file_min_bytes(void);
int hl_wc_unmap(guest_t *, uint64_t, uint64_t);
int hl_wc_protect(guest_t *, uint64_t, uint64_t, int);
int hl_wc_materialize_cow_range(guest_t *, uint64_t, uint64_t);
int hl_wc_copy_cow_range(guest_t *, uint64_t, uint64_t, void *);
int hl_wc_overlaps_non_cow(uint64_t lo, uint64_t len);
void hl_wc_reset(guest_t *);
void hl_wc_detach_vm(guest_t *);
void hl_wc_vm_destroyed(void);
uint64_t hl_wc_find_va(guest_t *, uint64_t);
uint64_t hl_wc_find_va_hint(guest_t *, uint64_t, uint64_t);
/* Requires mmap_lock across query and permission change. */
int hl_wc_contains(uint64_t);
int hl_wc_overlaps(uint64_t lo, uint64_t len);
/* Lazy-COW support for MAP_PRIVATE on writable/memfd files:
 * Stage-2 maps host MAP_SHARED read-only (SPTM-safe), Stage-1 maps RO,
 * first EL0 or host-syscall write copies into private guest RAM. */
int hl_wc_cow_fault(guest_t *, uint64_t va);
int hl_wc_cow_writable(uint64_t va);
int hl_wc_cow_prepare_write(guest_t *, uint64_t va, uint64_t len);
uint64_t hl_alloc_high_va_backing(guest_t *, uint64_t block_va);
/* Recheck a translation fault after a concurrent break-before-make. */
int hl_wc_translation_restored(const guest_t *, uint64_t);
/* Match a live external view without dereferencing its backing. */
int hl_wc_fault_matches(uint64_t va, uint64_t ipa);
int hl_wc_ipa_busy(uint64_t, uint64_t);
int hl_shm_ipa_busy(uint64_t, uint64_t);
/* Raw external pointers are valid only until their enclosing scope ends.
 * Scopes are thread-local and nest; blocking native I/O retains its scope. */
typedef struct hl_wc_access_scope {
    struct hl_wc_access_scope *previous;
    void *pins;
} hl_wc_access_scope;
void hl_wc_access_begin(hl_wc_access_scope *);
void hl_wc_access_end(hl_wc_access_scope *);
#define HL_WC_ACCESS_SCOPE hl_wc_access_scope wc_access_scope \
    __attribute__((cleanup(hl_wc_access_end))); hl_wc_access_begin(&wc_access_scope)
void *hl_wc_resolve(uint64_t, uint64_t *, int write, int *found);
/* Numeric records only. Unique owner backing fds travel in batches via SCM_RIGHTS. */
typedef struct {
    uint64_t ipa, file_offset, owner_len;
    int32_t writable, is_cow, exec_stage2, _pad;
    char guest_path[64];
} hl_wc_fork_owner;
typedef struct {
    uint64_t va, len, offset, ipa, view_offset, owner_len;
    int32_t prot, writable, is_cow, owner_idx;
} hl_wc_fork_record;
typedef struct hl_wc_fork_plan hl_wc_fork_plan;
typedef struct hl_wc_fork_import_ctx hl_wc_fork_import_ctx;
hl_wc_fork_plan *hl_wc_fork_begin(int32_t *out_owners, int32_t *out_views);
int hl_wc_fork_export_owner(hl_wc_fork_plan *plan, int32_t owner_idx,
                            hl_wc_fork_owner *out, int *fd_out);
int hl_wc_fork_export_view(const hl_wc_fork_plan *plan, int32_t view_idx,
                           hl_wc_fork_record *out);
void hl_wc_fork_end(hl_wc_fork_plan *plan);
hl_wc_fork_import_ctx *hl_wc_fork_import_begin(int32_t n_owners);
int hl_wc_fork_import_owner(guest_t *g, hl_wc_fork_import_ctx *ctx,
                            int32_t owner_idx, const hl_wc_fork_owner *in, int fd);
int hl_wc_fork_import_view(guest_t *g, hl_wc_fork_import_ctx *ctx,
                           const hl_wc_fork_record *in);
void hl_wc_fork_import_end(guest_t *g, hl_wc_fork_import_ctx *ctx);
int hl_wc_fork_count(void);
int hl_wc_fork_export(int, hl_wc_fork_record *, int *);
int hl_wc_fork_import(guest_t *, const hl_wc_fork_record *, int);
int64_t hl_wc_shm_open(const char *, int, int);
int64_t hl_wc_shm_unlink(const char *, int);
int64_t hl_wc_msync(uint64_t, uint64_t, int);
void hl_wc_prime_attach(int, const void *);
#endif
