/* Stage-2 admission guard; see hl_hvmap.h. The rules follow
 * evidence/hl-memory/hvmap-guard/AUDIT.md. */
#define HL_HVMAP_IMPL
#include "hl_hvmap.h"
/* The build force-includes hl_hvmap.h before the define above. */
#undef hv_vm_map
#undef hv_vm_protect

hl_hvmap_verdict hl_hvmap_classify(const hl_hvmap_entry *e, uint64_t flags,
                                   hl_hvmap_origin origin) {
    const uint64_t rwx = HL_HV_MEMORY_READ | HL_HV_MEMORY_WRITE | HL_HV_MEMORY_EXEC;
    if (!flags || (flags & ~rwx)) return HL_HVMAP_BAD_FLAGS;
    if (!e) return HL_HVMAP_QUERY_FAILED;
    if (e->is_submap) return HL_HVMAP_SUBMAP;
    /* HVF itself rejects views without write in max protection. */
    if ((e->max_protection & (HL_VM_PROT_READ | HL_VM_PROT_WRITE)) !=
        (HL_VM_PROT_READ | HL_VM_PROT_WRITE)) return HL_HVMAP_MAX_NO_WRITE;
    unsigned need = ((flags & HL_HV_MEMORY_READ) ? HL_VM_PROT_READ : 0) |
                    ((flags & HL_HV_MEMORY_WRITE) ? HL_VM_PROT_WRITE : 0) |
                    ((flags & HL_HV_MEMORY_EXEC) ? HL_VM_PROT_EXECUTE : 0);
    if (need & ~e->max_protection) return HL_HVMAP_FLAGS_EXCEED_MAX;
    /* File-backed (external_pager) copy-on-write or shadowed views panicked
     * macOS 26 (SPTM, sptm_map_page) and are always refused. Anonymous
     * HL_HVMAP_GUEST_RAM COW views created via MAP_MEM_VM_COPY +
     * mach_vm_map(copy=TRUE) have no external pager and are admitted safely
     * (proven on Apple A18 Pro / macOS 27.2.1); external/non-guest-RAM COW
     * remains strictly refused. */
    if (e->external_pager) {
        if (e->share_mode == HL_SM_COW || e->shadow_depth) return HL_HVMAP_COW;
        switch (e->share_mode) {
        case HL_SM_SHARED: case HL_SM_TRUESHARED: case HL_SM_SHARED_ALIASED:
            return HL_HVMAP_ALLOW;
        /* Without needs-copy or a shadow the entry maps the vnode object
         * itself. The kernel still reports a singly mapped MAP_SHARED file
         * as SM_PRIVATE (and a doubly mapped one as SM_PRIVATE_ALIASED), so
         * these pass only with mmap's MAP_SHARED inheritance as well. */
        case HL_SM_PRIVATE: case HL_SM_PRIVATE_ALIASED:
            return e->inheritance == HL_VM_INHERIT_SHARE ? HL_HVMAP_ALLOW
                                                         : HL_HVMAP_FILE_PRIVATE;
        default:
            return HL_HVMAP_FILE_PRIVATE;
        }
    }
    if (origin != HL_HVMAP_GUEST_RAM &&
        (e->share_mode == HL_SM_COW || e->shadow_depth))
        return HL_HVMAP_COW;
    switch (e->share_mode) {
    case HL_SM_PRIVATE: case HL_SM_PRIVATE_ALIASED: case HL_SM_SHARED:
    case HL_SM_TRUESHARED: case HL_SM_SHARED_ALIASED: case HL_SM_LARGE_PAGE:
        return HL_HVMAP_ALLOW;
    case HL_SM_COW:
    case HL_SM_EMPTY:
        return origin == HL_HVMAP_GUEST_RAM ? HL_HVMAP_ALLOW : HL_HVMAP_UNCLASSIFIED;
    default:
        return HL_HVMAP_UNCLASSIFIED;
    }
}

const char *hl_hvmap_reason(hl_hvmap_verdict v) {
    switch (v) {
    case HL_HVMAP_ALLOW: return "allow";
    case HL_HVMAP_BAD_FLAGS: return "bad-flags";
    case HL_HVMAP_UNMAPPED: return "hole";
    case HL_HVMAP_SUBMAP: return "submap";
    case HL_HVMAP_MAX_NO_WRITE: return "max-protection-without-write";
    case HL_HVMAP_FLAGS_EXCEED_MAX: return "flags-exceed-max-protection";
    case HL_HVMAP_COW: return "copy-on-write";
    case HL_HVMAP_FILE_PRIVATE: return "file-backed-not-shared";
    case HL_HVMAP_UNCLASSIFIED: return "unclassified-share-mode";
    case HL_HVMAP_QUERY_FAILED: return "region-query-failed";
    }
    return "unknown";
}

#ifdef __APPLE__
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <stdio.h>

_Static_assert(SM_COW == HL_SM_COW && SM_PRIVATE == HL_SM_PRIVATE &&
               SM_EMPTY == HL_SM_EMPTY && SM_SHARED == HL_SM_SHARED &&
               SM_TRUESHARED == HL_SM_TRUESHARED &&
               SM_PRIVATE_ALIASED == HL_SM_PRIVATE_ALIASED &&
               SM_SHARED_ALIASED == HL_SM_SHARED_ALIASED &&
               SM_LARGE_PAGE == HL_SM_LARGE_PAGE, "share modes");
_Static_assert(VM_PROT_READ == HL_VM_PROT_READ && VM_PROT_WRITE == HL_VM_PROT_WRITE &&
               VM_PROT_EXECUTE == HL_VM_PROT_EXECUTE, "protections");
_Static_assert(VM_INHERIT_SHARE == HL_VM_INHERIT_SHARE &&
               VM_INHERIT_COPY == HL_VM_INHERIT_COPY &&
               VM_INHERIT_NONE == HL_VM_INHERIT_NONE, "inheritance");
_Static_assert(HV_MEMORY_READ == HL_HV_MEMORY_READ &&
               HV_MEMORY_WRITE == HL_HV_MEMORY_WRITE &&
               HV_MEMORY_EXEC == HL_HV_MEMORY_EXEC, "Stage-2 flags");

/* Short info reports share mode, pager, shadow depth and protections from the
 * same kernel walk as VM_REGION_EXTENDED_INFO, without its per-page loop
 * (a 1 TB entry would cost seconds), and names submaps instead of
 * describing what they contain. One trap per entry. */
hl_hvmap_verdict hl_hv_map_dry_run(const void *addr, size_t size, uint64_t flags,
                                   hl_hvmap_origin origin, hl_hvmap_entry *refused) {
    const uint64_t rwx = HL_HV_MEMORY_READ | HL_HV_MEMORY_WRITE | HL_HV_MEMORY_EXEC;
    mach_vm_address_t at = (mach_vm_address_t)(uintptr_t)addr;
    if (!size || size > UINT64_MAX - at) return HL_HVMAP_UNMAPPED;
    if (!flags || (flags & ~rwx)) return HL_HVMAP_BAD_FLAGS;
    const mach_vm_address_t end = at + size;
    while (at < end) {
        mach_vm_address_t base = at;
        mach_vm_size_t len = 0;
        natural_t depth = 0;
        vm_region_submap_short_info_data_64_t info = {0};
        mach_msg_type_number_t count = VM_REGION_SUBMAP_SHORT_INFO_COUNT_64;
        kern_return_t kr = mach_vm_region_recurse(mach_task_self(), &base, &len, &depth,
                                                  (vm_region_recurse_info_t)&info, &count);
        if (kr == KERN_INVALID_ADDRESS) return HL_HVMAP_UNMAPPED;
        if (kr != KERN_SUCCESS || count < VM_REGION_SUBMAP_SHORT_INFO_COUNT_64)
            return HL_HVMAP_QUERY_FAILED;
        if (base > at) return HL_HVMAP_UNMAPPED;
        if (len == 0 || len > UINT64_MAX - base || base + len <= at)
            return HL_HVMAP_QUERY_FAILED;
        hl_hvmap_entry e = {
            .is_submap = info.is_submap, .share_mode = info.share_mode,
            .external_pager = info.external_pager, .shadow_depth = info.shadow_depth,
            .max_protection = (unsigned)info.max_protection,
            .inheritance = (unsigned)info.inheritance,
        };
        hl_hvmap_verdict v = hl_hvmap_classify(&e, flags, origin);
        if (v != HL_HVMAP_ALLOW) {
            if (refused) *refused = e;
            return v;
        }
        at = base + len;
    }
    return HL_HVMAP_ALLOW;
}

static void refuse(const char *call, hl_hvmap_verdict v, const hl_hvmap_entry *e,
                   const void *host, uint64_t ipa, size_t size, uint64_t flags) {
    fprintf(stderr, "hl: %s refused (%s): host=%p ipa=0x%llx size=0x%zx flags=0x%llx "
            "share_mode=%u external_pager=%d shadow_depth=%u max_protection=0x%x "
            "inheritance=%u\n", call, hl_hvmap_reason(v), host, (unsigned long long)ipa,
            size, (unsigned long long)flags, e->share_mode, e->external_pager,
            e->shadow_depth, e->max_protection, e->inheritance);
}

hv_return_t hl_hv_map_checked(void *addr, hv_ipa_t ipa, size_t size,
                              hv_memory_flags_t flags, hl_hvmap_origin origin) {
    hl_hvmap_entry e = {0};
    if (!size || size > UINT64_MAX - (uint64_t)ipa) {
        refuse("hv_vm_map", HL_HVMAP_UNMAPPED, &e, addr, ipa, size, flags);
        return HV_BAD_ARGUMENT;
    }
    hl_hvmap_verdict v = hl_hv_map_dry_run(addr, size, flags, origin, &e);
    if (v != HL_HVMAP_ALLOW) {
        refuse("hv_vm_map", v, &e, addr, ipa, size, flags);
        return HV_BAD_ARGUMENT;
    }
    return hv_vm_map(addr, ipa, size, flags);
}

hv_return_t hl_hv_protect_host_checked(void *host, hv_ipa_t ipa, size_t size,
                                       hv_memory_flags_t flags, hl_hvmap_origin origin) {
    hl_hvmap_entry e = {0};
    if (!size || size > UINT64_MAX - (uint64_t)ipa) {
        refuse("hv_vm_protect", HL_HVMAP_UNMAPPED, &e, host, ipa, size, flags);
        return HV_BAD_ARGUMENT;
    }
    hl_hvmap_verdict v = hl_hv_map_dry_run(host, size, flags, origin, &e);
    if (v != HL_HVMAP_ALLOW) {
        refuse("hv_vm_protect", v, &e, host, ipa, size, flags);
        return HV_BAD_ARGUMENT;
    }
    return hv_vm_protect(ipa, size, flags);
}

hv_return_t hl_hv_protect_unchecked_refused(hv_ipa_t ipa, size_t size,
                                            hv_memory_flags_t flags) {
    fprintf(stderr, "hl: hv_vm_protect refused (no-host-range): ipa=0x%llx size=0x%zx "
            "flags=0x%llx; use hl_hv_protect_host_checked\n", (unsigned long long)ipa,
            size, (unsigned long long)flags);
    return HV_BAD_ARGUMENT;
}
#endif
