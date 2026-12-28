#define _GNU_SOURCE
#include "hl_fork_copy.h"
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#define GUEST_MAX_REGIONS 16
#define LINUX_PROT_NONE 0
#define SHIM_BASE 0x100000ULL
#define SHIM_DATA_BASE 0x200000ULL
#define SHIM_DATA_BASE_FOR(gs) ((void)(gs), SHIM_DATA_BASE)
#define HL_REGION_EVER_MAPPED (1u << 0)
#define ELF_DEFAULT_BASE 0x400000ULL
#define MMAP_BASE 0x200000000ULL
#define MMAP_RX_BASE 0x10000000ULL
#define BLOCK_2MB 0x200000ULL
#define KBUF_SIZE 0x10000000ULL
typedef struct { uint64_t offset, size; } used_region_t;
typedef struct { uint64_t start, end; int prot; uint32_t flags; } guest_region_t;
typedef struct {
    void *host_base; int shm_fd; int is_rosetta;
    uint64_t guest_size, pt_pool_next, brk_base, brk_current, stack_base, stack_top;
    uint64_t mmap_next, mmap_rx_next, rosetta_guest_base, rosetta_size, kbuf_gpa;
    guest_region_t regions[GUEST_MAX_REGIONS]; int nregions;
} guest_t;
static uint64_t guest_page_table_pool_base(const guest_t *g) { return g->guest_size-0x100000; }
/* Actual product enumeration and snapshot, extracted after all patches. */
#include "fork-state.inc"
int main(void) {
    const uint64_t size = 16ULL << 30, page = (uint64_t)sysconf(_SC_PAGESIZE);
    char path[] = "fork-state-XXXXXX";
    int fd = mkstemp(path); assert(fd >= 0 && !unlink(path));
    assert(!ftruncate(fd, (off_t)size));
    uint8_t *src = mmap(NULL, size, PROT_READ|PROT_WRITE, MAP_SHARED, fd, 0);
    assert(src != MAP_FAILED);
    guest_t g = { .host_base=src, .shm_fd=fd, .guest_size=size,
      .pt_pool_next=size-0x100000+2*page, .brk_current=ELF_DEFAULT_BASE+page,
      .stack_base=0x8000000, .stack_top=0x8000000+page,
      .mmap_next=MMAP_BASE+page, .mmap_rx_next=MMAP_RX_BASE+page,
      .nregions=2,
      .regions={{size-0x100000000, size-0x100000000+page, 3, HL_REGION_EVER_MAPPED},
                {MMAP_BASE+0x80000000, MMAP_BASE+0x80000000+page, 0, HL_REGION_EVER_MAPPED}} };
    uint64_t offsets[] = {0x1000, SHIM_BASE, SHIM_DATA_BASE, ELF_DEFAULT_BASE,
      g.stack_base, MMAP_BASE, MMAP_RX_BASE, size-0x100000,
      g.regions[0].start, g.regions[1].start};
    for (size_t i=0; i<sizeof(offsets)/sizeof(offsets[0]); i++) src[offsets[i]]=(uint8_t)(i+1);
    int childfd=guest_fork_snapshot(&g); assert(childfd>=0);
    struct stat parent, child; assert(!fstat(fd,&parent) && !fstat(childfd,&child));
    assert(parent.st_dev!=child.st_dev || parent.st_ino!=child.st_ino);
    uint8_t *dst=mmap(NULL,size,PROT_READ|PROT_WRITE,MAP_SHARED,childfd,0); assert(dst!=MAP_FAILED);
    for (size_t i=0; i<sizeof(offsets)/sizeof(offsets[0]); i++) assert(dst[offsets[i]]==i+1);
    src[g.regions[0].start]=90; assert(dst[g.regions[0].start]==9);
    dst[g.regions[0].start]=91; assert(src[g.regions[0].start]==90);
    g.host_base=dst; g.shm_fd=childfd;
    int grandfd=guest_fork_snapshot(&g); assert(grandfd>=0);
    uint8_t *grand=mmap(NULL,size,PROT_READ|PROT_WRITE,MAP_SHARED,grandfd,0); assert(grand!=MAP_FAILED);
    assert(grand[g.regions[0].start]==91 && grand[g.regions[1].start]==10);
    dst[g.regions[0].start]=92; assert(grand[g.regions[0].start]==91);
    munmap(src,size); munmap(dst,size); munmap(grand,size); close(fd);close(childfd);close(grandfd);
    puts("PASS actual snapshot controls + shim + heap + stack + RW/RX + pool + dynamic linker + PROT_NONE + nested independent inodes");
}
