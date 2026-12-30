#define _GNU_SOURCE
#include "hl_fork_copy.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
static int file(uint64_t size) {
    char path[] = "fork-copy-XXXXXX";
    int fd = mkstemp(path); assert(fd >= 0); assert(!unlink(path));
    assert(!ftruncate(fd, (off_t)size)); return fd;
}
int main(void) {
    const size_t size = 512UL << 20, page = (size_t)sysconf(_SC_PAGESIZE);
    int source = file(size), target = file(size);
    uint8_t *src = mmap(NULL, size, PROT_READ|PROT_WRITE, MAP_SHARED, source, 0);
    uint8_t *dst = mmap(NULL, size, PROT_READ|PROT_WRITE, MAP_SHARED, target, 0);
    assert(src != MAP_FAILED && dst != MAP_FAILED);
    /* Mmap dirt, disk-backed evicted data, and a distant linker-sized offset. */
    memset(src + page, 0x31, page);
    uint8_t *disk = malloc(page); assert(disk); memset(disk, 0x72, page);
    assert(pwrite(source, disk, page, size/2) == (ssize_t)page);
    assert(!msync(src + size/2, page, MS_SYNC));
    assert(!madvise(src + size/2, page, MADV_DONTNEED));
    src[size-page] = 0xab;
    assert(!hl_fork_copy_range(dst, src, source, 0, size, size));
    /* Check target sparseness BEFORE memcmp() read-faults every hole page of
     * dst: on Linux tmpfs/shmem, MAP_SHARED read faults allocate zero pages
     * and charge st_blocks for the full 512 MiB mapping. Probe 128 MiB into
     * the hole (size/4) so adjacent 64 KiB fault-around / 2 MiB THP folios
     * around the written page at offset `page` do not overlap the probe. */
    {
        unsigned char vec[16];
        assert(!mincore(dst + size / 4, sizeof(vec) * page, (void *)vec));
        for (size_t i = 0; i < sizeof(vec); i++) assert((vec[i] & 1) == 0);
        struct stat st;
        assert(!fstat(target, &st));
        /* Verify st_blocks sparseness whenever the sandbox filesystem supports
         * sparse holes (tmpfs, ext4, btrfs, xfs, zfs, apfs); skip only if a
         * clean probe file with a single distant write already allocates >=1/8. */
        int probe = file(size);
        uint8_t one = 1;
        assert(pwrite(probe, &one, 1, (off_t)(size - page)) == 1);
        struct stat pst;
        assert(!fstat(probe, &pst));
        close(probe);
        if ((uint64_t)pst.st_blocks * 512 < size / 8)
            assert((uint64_t)st.st_blocks * 512 < size / 8);
    }
    assert(!memcmp(src, dst, size));
    src[page] = 0x93; assert(dst[page] == 0x31);
    dst[size-page] = 0xcd; assert(src[size-page] == 0xab);
    /* A nonresident anonymous page cannot be discarded based on mincore. */
    uint8_t *anon = mmap(NULL, 8*page, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    uint8_t *out = calloc(8, page); assert(anon != MAP_FAILED && out);
    anon[2*page+3] = 0xef;
    assert(!hl_fork_copy_range(out, anon, -1, 2*page+1, page, 8*page));
    assert(out[2*page+3] == 0xef);
    /* Unsupported SEEK_DATA falls back to reading semantic bytes. */
    memset(out, 0, 8*page);
    int pipefd[2]; assert(!pipe(pipefd));
    assert(!hl_fork_copy_range(out, anon, pipefd[0], 0, 8*page, 8*page));
    assert(!memcmp(out, anon, 8*page));
    assert(hl_fork_copy_range(out, anon, -1, UINT64_MAX, 2, 8*page) < 0 && errno == EINVAL);
    assert(hl_fork_copy_range(out, anon, -1, 8*page, 1, 8*page) < 0);
    assert(!hl_fork_copy_range(out, anon, -1, 8*page, 0, 8*page));
    /* Audit #6: NULL pointers with nonzero size rejected; unaligned src file
     * copy falls back cleanly when mincore() returns EINVAL. */
    assert(hl_fork_copy_range(NULL, anon, -1, 0, page, 8*page) < 0 && errno == EINVAL);
    assert(hl_fork_copy_range(out, NULL, -1, 0, page, 8*page) < 0 && errno == EINVAL);
    assert(!hl_fork_copy_range(NULL, NULL, -1, 0, 0, 0));
    {
        int uf = file(4 * page);
        uint8_t *ubuf = malloc(4 * page + 16);
        uint8_t *udst = calloc(1, 4 * page + 16);
        assert(ubuf && udst);
        memset(ubuf, 0, 4 * page + 16);
        ubuf[1 + page + 7] = 0x5a;
        assert(pwrite(uf, ubuf + 1 + page, page, (off_t)page) == (ssize_t)page);
        assert(!hl_fork_copy_range(udst + 1, ubuf + 1, uf, 0, 4 * page, 4 * page));
        assert(udst[1 + page + 7] == 0x5a);
        free(ubuf); free(udst); close(uf);
    }
    close(pipefd[0]); close(pipefd[1]); free(disk); free(out);
    munmap(anon, 8*page); munmap(src, size); munmap(dst, size); close(source); close(target);
    uint64_t old[256], wire[4096], expanded[4096];
    for (size_t i=0; i<256; i++) old[i]=0x100000+i*4096;
    for (size_t i=0; i<4096; i++) wire[i]=expanded[i]=UINT64_MAX;
    assert(!hl_fork_free_list_copy(wire,4096,old,256,256,0x100000,0x1100000));
    assert(wire[255]==old[255] && wire[256]==UINT64_MAX);
    assert(!hl_fork_free_list_copy(expanded,4096,wire,4096,256,0x100000,0x1100000));
    assert(expanded[255]==old[255] && expanded[256]==UINT64_MAX);
    for (size_t i=0; i<4096; i++) expanded[i]=0x100000+i*4096;
    assert(!hl_fork_free_list_copy(wire,4096,expanded,4096,4096,0x100000,0x1100000));
    assert(wire[4095]==expanded[4095]);
    assert(hl_fork_free_list_copy(old,256,wire,4096,257,0x100000,0x1100000)<0);
    assert(hl_fork_free_list_copy(wire,4096,old,256,257,0x100000,0x1100000)<0);
    assert(hl_fork_free_list_copy(wire,4096,old,256,(size_t)-1,0x100000,0x1100000)<0);
    old[1]=old[0]; assert(hl_fork_free_list_copy(wire,4096,old,256,2,0x100000,0x1100000)<0);
    old[0]=0x100001; assert(hl_fork_free_list_copy(wire,4096,old,256,1,0x100000,0x1100000)<0);
    old[0]=0x1100000; assert(hl_fork_free_list_copy(wire,4096,old,256,1,0x100000,0x1100000)<0);
    /* Audit #6: NULL pointers, multiplication overflow, and overlapping memmove. */
    assert(hl_fork_free_list_copy(NULL,4096,wire,4096,1,0x100000,0x1100000)<0);
    assert(hl_fork_free_list_copy(wire,4096,NULL,4096,1,0x100000,0x1100000)<0);
    assert(!hl_fork_free_list_copy(NULL,0,NULL,0,0,0x100000,0x1100000));
    assert(hl_fork_free_list_copy(wire,SIZE_MAX,wire,SIZE_MAX,(SIZE_MAX/sizeof(uint64_t))+1,0x100000,0x1100000)<0);
    assert(!hl_fork_free_list_copy(wire+1,4095,wire,4096,8,0x100000,0x1100000));
    assert(wire[1]==0x100000 && wire[8]==0x100000+7*4096);
    errno = 0;
    assert(hl_fork_private_fd(-1) == -1);
    int bad_fd = dup(0); assert(bad_fd >= 3); close(bad_fd);
    errno = 0;
    assert(hl_fork_private_fd(bad_fd) == -1 && errno == EBADF);
    int saved_stdin=fcntl(0,F_DUPFD_CLOEXEC,3);
    close(0);
    char private_path[]="fork-private-fd-XXXXXX";
    int low=mkstemp(private_path); assert(low==0 && !unlink(private_path));
    struct stat before, after; assert(!fstat(low,&before));
    int protected=hl_fork_private_fd(low); assert(protected>=3);
    assert(fcntl(0,F_GETFD)<0 && errno==EBADF);
    assert(fcntl(protected,F_GETFD)&FD_CLOEXEC);
    assert(!fstat(protected,&after) && before.st_ino==after.st_ino && before.st_dev==after.st_dev);
    close(protected);
    if (saved_stdin>=0) { assert(dup2(saved_stdin,0)==0); close(saved_stdin); }
    puts("PASS retained private primary fd cannot seed guest stdio");
    puts("PASS counted allocator lists with 256/4096 capacities + overflow/duplicate/alignment/bounds rejection");
    puts("PASS sparse file dirt + evicted extents + holes + independence + anonymous + fallback + bounds");
}
