#define _GNU_SOURCE
#include "hl_fork_copy.h"
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#if defined(__APPLE__)
#include <mach/mach.h>
#include <mach/mach_vm.h>
#endif

/* Skip zero pages so large sparse reservations stay sparse at the destination.
 * memcpy reads ordinary host memory; it never creates a Mach COW object. */
static void copy_pages(uint8_t *dst, const uint8_t *src, uint64_t at,
                       uint64_t end, size_t page) {
    while (at < end) {
        size_t n = end - at < page ? (size_t)(end - at) : page;
        const uint8_t *p = src + at;
        size_t i = 0;
        int nonzero = 0;
        while (i + 8 <= n) {
            uint64_t v;
            memcpy(&v, p + i, 8);
            if (v) { nonzero = 1; break; }
            i += 8;
        }
        if (!nonzero) {
            while (i < n) {
                if (p[i]) { nonzero = 1; break; }
                i++;
            }
        }
        if (nonzero) memcpy(dst + at, p, n);
        at += n;
    }
}

#if defined(__APPLE__)
#define HL_MINCORE_PRESENT_MASK \
    (MINCORE_INCORE | MINCORE_PAGED_OUT | MINCORE_MODIFIED | MINCORE_MODIFIED_OTHER)

static void copy_pages_mincore_span(uint8_t *dst, const uint8_t *src,
                                    uint64_t first, uint64_t last, size_t page) {
    char vec[256]; /* 256 host pages = 4 MiB on 16 KiB arm64 */
    uint64_t at = first;
    while (at < last) {
        uint64_t bytes = last - at;
        uint64_t max_bytes = (uint64_t)sizeof(vec) * (uint64_t)page;
        if (bytes > max_bytes) bytes = max_bytes;
        if (mincore((const void *)(src + at), (size_t)bytes, vec) < 0) {
            copy_pages(dst, src, at, at + bytes, page);
        } else {
            size_t count = (size_t)((bytes + page - 1) / page);
            for (size_t i = 0; i < count; i++) {
                if (((unsigned char)vec[i] & HL_MINCORE_PRESENT_MASK) == 0)
                    continue;
                uint64_t begin = at + (uint64_t)i * (uint64_t)page;
                uint64_t stop = begin + (uint64_t)page;
                if (stop > last) stop = last;
                copy_pages(dst, src, begin, stop, page);
            }
        }
        at += bytes;
    }
}
#endif

static int copy_pages_mincore(uint8_t *dst, const uint8_t *src, uint64_t first,
                              uint64_t last, size_t page) {
#if defined(__APPLE__)
    /* For large sparse anonymous ranges (> 16 MiB), XNU partitions large
     * mmap(MAP_ANON) slabs into 128 MiB VM regions. Walking them via
     * mach_vm_region_recurse() skips empty sub-regions in O(1) instead of
     * issuing thousands of HVF-contended mincore() calls. */
    if (last - first > (16ULL * 1024 * 1024)) {
        uintptr_t base_addr = (uintptr_t)src;
        if (last > UINTPTR_MAX - base_addr) {
            errno = EINVAL;
            return -1;
        }
        mach_vm_address_t cur = (mach_vm_address_t)(base_addr + first);
        mach_vm_address_t end = (mach_vm_address_t)(base_addr + last);
        natural_t depth = 0;
        while (cur < end) {
            mach_vm_address_t qaddr = cur;
            mach_vm_size_t qsize = 0;
            vm_region_submap_info_data_64_t info;
            mach_msg_type_number_t count = VM_REGION_SUBMAP_INFO_COUNT_64;
            kern_return_t kr = mach_vm_region_recurse(
                mach_task_self(), &qaddr, &qsize, &depth,
                (vm_region_recurse_info_t)&info, &count);
            if (kr != KERN_SUCCESS || qsize == 0) {
                copy_pages_mincore_span(dst, src, (uint64_t)(cur - base_addr),
                                        last, page);
                return 0;
            }
            if (qaddr >= end) break;
            if (info.is_submap && depth < 64) {
                depth++;
                continue;
            }
            mach_vm_address_t sub_start = qaddr < cur ? cur : qaddr;
            mach_vm_address_t sub_end = (qsize > UINT64_MAX - qaddr)
                ? end : (qaddr + qsize);
            if (sub_end > end) sub_end = end;
            int is_empty = (!info.is_submap &&
                            info.external_pager == 0 &&
                            info.shadow_depth == 0 &&
                            info.share_mode != SM_COW &&
                            info.pages_resident == 0 &&
                            info.pages_swapped_out == 0 &&
                            info.pages_dirtied == 0 &&
                            info.pages_shared_now_private == 0 &&
                            info.pages_reusable == 0);
            if (!is_empty && sub_end > sub_start) {
                copy_pages_mincore_span(dst, src,
                                        (uint64_t)(sub_start - base_addr),
                                        (uint64_t)(sub_end - base_addr), page);
            }
            if (sub_end <= cur) break;
            cur = sub_end;
            depth = 0;
        }
        return 0;
    }
    copy_pages_mincore_span(dst, src, first, last, page);
    return 0;
#else
    copy_pages(dst, src, first, last, page);
    return 0;
#endif
}

int hl_fork_copy_range(void *destination, const void *source, int fd,
                       uint64_t offset, uint64_t size, uint64_t capacity) {
    if (offset > capacity || size > capacity - offset || capacity > SIZE_MAX ||
        (size && (!destination || !source))) {
        errno = EINVAL;
        return -1;
    }
    if (!size) return 0;
    const uint8_t *src = source;
    uint8_t *dst = destination;
    long host_page = sysconf(_SC_PAGESIZE);
    if (host_page <= 0) return -1;
    size_t page = (size_t)host_page;
    uint64_t end = offset + size;
    /* Round to host pages, bounded by the complete backing allocation. */
    uint64_t first = offset - offset % page;
    uint64_t last = end;
    if (end % page && page - end % page <= capacity - end)
        last += page - end % page;
    if (fd < 0) {
        /* On Darwin, mincore() reports both resident (MINCORE_INCORE) and
         * compressed/swapped (MINCORE_PAGED_OUT) anonymous pages while leaving
         * virgin zero-fill pages 0, so we never fault sparse reservations.
         * On Linux, mincore() only reports bit 0 (in-RAM), so scan directly. */
        return copy_pages_mincore(dst, src, first, last, page);
    }

#if defined(__APPLE__)
    /* On macOS APFS, F_LOG2PHYS_EXT fails on sparse holes / unlinked files and
     * mincore() omits dirty pages evicted to APFS or compressed in the macOS VM
     * compressor, silently zeroing pages across fork(). Always scan semantic
     * ranges directly via copy_pages() so zero pages stay sparse at dst while
     * every non-zero page is preserved losslessly. */
    copy_pages(dst, src, first, last, page);
    return 0;
#elif defined(SEEK_DATA) && defined(SEEK_HOLE)
    /* File extents cover evicted data, including pages no longer resident.
     * SEEK_DATA may conservatively report holes as data; that is safe. */
    uint64_t at = first;
    while (at < last) {
        if (at > (uint64_t)INT64_MAX) {
            copy_pages(dst, src, first, last, page);
            return 0;
        }
        off_t data = lseek(fd, (off_t)at, SEEK_DATA);
        if (data < 0) {
            if (errno == ENXIO) break;
            /* Unsupported filesystem: preserve correctness by scanning. */
            copy_pages(dst, src, first, last, page);
            return 0;
        }
        if ((uint64_t)data >= last) break;
        off_t hole = lseek(fd, data, SEEK_HOLE);
        if (hole <= data || (uint64_t)data < at) {
            copy_pages(dst, src, first, last, page);
            return 0;
        }
        uint64_t stop = (uint64_t)hole < last ? (uint64_t)hole : last;
        copy_pages(dst, src, (uint64_t)data, stop, page);
        at = stop;
    }
    /* Dirty mmap pages can still be holes in the on-disk extent map.
     * Copy resident pages too, in bounded batches without touching holes. */
    unsigned char resident[4096];
    at = first;
    while (at < last) {
        uint64_t bytes = last - at;
        if (bytes > sizeof(resident) * page) bytes = sizeof(resident) * page;
        if (mincore((void *)(src + at), (size_t)bytes, (void *)resident) < 0) {
            copy_pages(dst, src, at, at + bytes, page);
            at += bytes;
            continue;
        }
        size_t count = (size_t)((bytes + page - 1) / page);
        for (size_t i = 0; i < count; i++) {
            if (resident[i] & 1) {
                uint64_t begin = at + i * page;
                uint64_t stop = begin + page < last ? begin + page : last;
                copy_pages(dst, src, begin, stop, page);
            }
        }
        at += bytes;
    }
#else
    copy_pages(dst, src, first, last, page);
#endif
    return 0;
}

/* Counted wire copies support both the original 256-entry guest array and a
 * whole-pool free list after composition. Never read or write unused slots. */
int hl_fork_free_list_copy(uint64_t *dst, size_t dst_capacity,
                           const uint64_t *src, size_t src_capacity,
                           size_t count, uint64_t pool_base, uint64_t pool_next) {
    if (count > dst_capacity || count > src_capacity ||
        count > SIZE_MAX / sizeof(*src) ||
        (count && (!dst || !src)) ||
        pool_next < pool_base ||
        ((pool_base | pool_next) & 4095)) return -1;
    for (size_t i = 0; i < count; i++) {
        if ((src[i] & 4095) || src[i] < pool_base || src[i] >= pool_next)
            return -1;
        for (size_t j = 0; j < i; j++) if (src[j] == src[i]) return -1;
    }
    if (count) memmove(dst, src, count * sizeof(*src));
    return 0;
}

/* Consume a runtime-private fd without allowing syscall_init's stdio seeds
 * to mistake it for a guest descriptor when native fd 0/1/2 was closed. */
int hl_fork_private_fd(int fd) {
    if (fd < 0) return -1;
    if (fd < 3) {
        int moved = fcntl(fd, F_DUPFD_CLOEXEC, 3);
        int saved = errno;
        close(fd);
        if (moved < 0) errno = saved;
        return moved;
    }
    if (fcntl(fd, F_SETFD, FD_CLOEXEC) < 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }
    return fd;
}
