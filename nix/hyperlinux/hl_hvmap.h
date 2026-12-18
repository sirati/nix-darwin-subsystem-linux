/* Stage-2 admission guard. hv_vm_map of a copy-on-write or private
 * file-backed host view panicked macOS 26 (SPTM, sptm_map_page), so every
 * host range is classified before HVF sees it. The build force-includes this
 * header into every hl translation unit; hv_vm_map and hv_vm_protect below are
 * the checked versions. The classifier is pure and builds on any platform. */
#ifndef HL_HVMAP_H
#define HL_HVMAP_H
#include <stddef.h>
#include <stdint.h>

/* Mach and HVF values, restated so the classifier also builds on Linux.
 * hl_hvmap.c asserts them against the SDK on Darwin. */
enum {
    HL_SM_COW = 1, HL_SM_PRIVATE = 2, HL_SM_EMPTY = 3, HL_SM_SHARED = 4,
    HL_SM_TRUESHARED = 5, HL_SM_PRIVATE_ALIASED = 6, HL_SM_SHARED_ALIASED = 7,
    HL_SM_LARGE_PAGE = 8,
};
enum { HL_VM_PROT_READ = 1, HL_VM_PROT_WRITE = 2, HL_VM_PROT_EXECUTE = 4 };
enum { HL_VM_INHERIT_SHARE = 0, HL_VM_INHERIT_COPY = 1, HL_VM_INHERIT_NONE = 2 };
enum { HL_HV_MEMORY_READ = 1, HL_HV_MEMORY_WRITE = 2, HL_HV_MEMORY_EXEC = 4 };

/* GUEST_RAM: the caller's host address lies, by construction, in hl's own
 * MAP_ANON, MAP_MEM_VM_COPY COW, or MAP_SHARED guest-RAM reservation (primary
 * or overflow). Only there may an entry without a VM object (SM_EMPTY:
 * untouched anonymous memory) or an anonymous COW entry (!external_pager,
 * SM_COW / shadow_depth) be admitted; elsewhere SM_EMPTY can also be
 * physically contiguous device memory and COW is refused. File-backed
 * (external_pager) COW is always refused. EXTERNAL: everything else. */
typedef enum { HL_HVMAP_EXTERNAL, HL_HVMAP_GUEST_RAM } hl_hvmap_origin;

typedef enum {
    HL_HVMAP_ALLOW,
    HL_HVMAP_BAD_FLAGS,          /* no permission, or bits beyond R/W/X */
    HL_HVMAP_UNMAPPED,           /* (d) hole, empty or wrapping range */
    HL_HVMAP_SUBMAP,             /* (d) submap entry */
    HL_HVMAP_MAX_NO_WRITE,       /* (c) max protection lacks read or write */
    HL_HVMAP_FLAGS_EXCEED_MAX,   /* (e) Stage-2 flags exceed max protection */
    HL_HVMAP_COW,                /* (a) SM_COW, needs-copy or shadow chain */
    HL_HVMAP_FILE_PRIVATE,       /* (b) external pager not mapped shared */
    HL_HVMAP_UNCLASSIFIED,       /* (d) share mode not admitted for origin */
    HL_HVMAP_QUERY_FAILED,       /* (d) mach_vm_region_recurse failed */
} hl_hvmap_verdict;

/* One VM map entry as reported by VM_REGION_SUBMAP_SHORT_INFO_64. */
typedef struct {
    int is_submap;
    unsigned share_mode;
    int external_pager;
    unsigned shadow_depth;
    unsigned max_protection;
    unsigned inheritance;
} hl_hvmap_entry;

hl_hvmap_verdict hl_hvmap_classify(const hl_hvmap_entry *, uint64_t flags,
                                   hl_hvmap_origin);
const char *hl_hvmap_reason(hl_hvmap_verdict);

#ifdef __APPLE__
#include <Hypervisor/Hypervisor.h>
/* Walk every VM entry of [addr, addr+size) and classify it. Maps nothing.
 * On refusal, *refused (if given) receives the first refused entry. */
hl_hvmap_verdict hl_hv_map_dry_run(const void *addr, size_t size,
                                   uint64_t flags, hl_hvmap_origin,
                                   hl_hvmap_entry *refused);
/* hv_vm_map after hl_hv_map_dry_run allows it; otherwise one stderr line and
 * HV_BAD_ARGUMENT without calling HVF. */
hv_return_t hl_hv_map_checked(void *addr, hv_ipa_t ipa, size_t size,
                              hv_memory_flags_t flags, hl_hvmap_origin);
/* hv_vm_protect needs the host range behind the IPA range; without it the
 * call is refused. No hl path changes Stage-2 permissions today. */
hv_return_t hl_hv_protect_host_checked(void *host, hv_ipa_t ipa, size_t size,
                                       hv_memory_flags_t flags,
                                       hl_hvmap_origin);
hv_return_t hl_hv_protect_unchecked_refused(hv_ipa_t ipa, size_t size,
                                            hv_memory_flags_t flags);
#define hl_hv_map_guest_ram(addr, ipa, size, flags) \
    hl_hv_map_checked((addr), (ipa), (size), (flags), HL_HVMAP_GUEST_RAM)
#ifndef HL_HVMAP_IMPL
#define hv_vm_map(addr, ipa, size, flags) \
    hl_hv_map_checked((addr), (ipa), (size), (flags), HL_HVMAP_EXTERNAL)
#define hv_vm_protect(ipa, size, flags) \
    hl_hv_protect_unchecked_refused((ipa), (size), (flags))
#endif
#endif
#endif
