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
    assert(!memcmp(src, dst, size));
    src[page] = 0x93; assert(dst[page] == 0x31);
    dst[size-page] = 0xcd; assert(src[size-page] == 0xab);
    struct stat st; assert(!fstat(target, &st));
    assert((uint64_t)st.st_blocks * 512 < size/8);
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
