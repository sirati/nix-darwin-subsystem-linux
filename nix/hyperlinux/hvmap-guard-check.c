/* Native Darwin dry run of the Stage-2 admission guard on real VM entries.
 * Hypervisor.framework is not linked: hv_vm_map and hv_vm_protect below are
 * local stubs that only count calls, so no case can reach HVF, create a VM
 * or a vCPU. Allowed cases use the dry-run entry point; refused cases also go
 * through hl_hv_map_checked, which must refuse without calling the stub. */
#define HL_HVMAP_IMPL
#include "hl_hvmap.h"
#include <errno.h>
#include <fcntl.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/shm.h>
#include <sys/wait.h>
#include <unistd.h>

static int hv_calls;
hv_return_t hv_vm_map(void *addr, hv_ipa_t ipa, size_t size, hv_memory_flags_t flags) {
    (void)addr; (void)ipa; (void)size; (void)flags;
    hv_calls++;
    return HV_ERROR;
}
hv_return_t hv_vm_protect(hv_ipa_t ipa, size_t size, hv_memory_flags_t flags) {
    (void)ipa; (void)size; (void)flags;
    hv_calls++;
    return HV_ERROR;
}

enum { R = HV_MEMORY_READ, W = HV_MEMORY_WRITE, X = HV_MEMORY_EXEC };
#define G HL_HVMAP_GUEST_RAM
#define E HL_HVMAP_EXTERNAL
#define MiB (1024UL * 1024UL)
static int cases, failed;

static void describe(const void *p) {
    mach_vm_address_t base = (mach_vm_address_t)(uintptr_t)p;
    mach_vm_size_t len = 0;
    natural_t depth = 0;
    vm_region_submap_short_info_data_64_t info;
    mach_msg_type_number_t count = VM_REGION_SUBMAP_SHORT_INFO_COUNT_64;
    kern_return_t kr = mach_vm_region_recurse(mach_task_self(), &base, &len, &depth,
                                              (vm_region_recurse_info_t)&info, &count);
    if (kr != KERN_SUCCESS) { printf("  entry: query failed %d\n", kr); return; }
    printf("  entry: share_mode=%u external_pager=%u shadow_depth=%u ref_count=%u "
           "max_protection=0x%x protection=0x%x inheritance=%u is_submap=%d\n",
           info.share_mode, info.external_pager, info.shadow_depth, info.ref_count,
           info.max_protection, info.protection, info.inheritance, info.is_submap);
}

/* want == HL_HVMAP_ALLOW: dry run only. Otherwise the checked wrapper must
 * also return HV_BAD_ARGUMENT without calling hv_vm_map. */
static void check(const char *name, void *p, size_t size, unsigned flags,
                  hl_hvmap_origin origin, hl_hvmap_verdict want) {
    cases++;
    hl_hvmap_verdict got = hl_hv_map_dry_run(p, size, flags, origin, NULL);
    int ok = got == want;
    char extra[64] = "";
    if (ok && want != HL_HVMAP_ALLOW) {
        int before = hv_calls;
        hv_return_t r = hl_hv_map_checked(p, 0x40000000ULL, size, flags, origin);
        ok = r == HV_BAD_ARGUMENT && hv_calls == before;
        snprintf(extra, sizeof(extra), " checked=%s", ok ? "HV_BAD_ARGUMENT" : "MISMATCH");
    }
    failed += !ok;
    printf("CASE %s want=%s got=%s%s %s\n", name, hl_hvmap_reason(want),
           hl_hvmap_reason(got), extra, ok ? "PASS" : "FAIL");
    if (!ok) describe(p);
}

static void *must_map(size_t len, int prot, int flags, int fd, off_t off) {
    void *p = mmap(NULL, len, prot, flags, fd, off);
    if (p == MAP_FAILED) { perror("mmap"); exit(2); }
    return p;
}

/* A distinct VM tag per anonymous mapping keeps the kernel from coalescing it
 * into a neighbouring anonymous entry, so each case sees exactly its entry. */
static void *anon_map(size_t len, int tag) {
    return must_map(len, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE,
                    VM_MAKE_TAG(VM_MEMORY_APPLICATION_SPECIFIC_1 + tag), 0);
}

/* Returns an O_RDWR fd of a len-byte unlinked file; *ro gets an O_RDONLY fd. */
static int temp_file(size_t len, int *ro) {
    char path[] = "/tmp/hl-hvmap-check-XXXXXX";
    int fd = mkstemp(path);
    if (fd < 0 || ftruncate(fd, (off_t)len) != 0) { perror("tmp file"); exit(2); }
    if (ro && (*ro = open(path, O_RDONLY)) < 0) { perror("open ro"); exit(2); }
    unlink(path);
    return fd;
}

int main(void) {
    size_t page = (size_t)getpagesize();
    printf("HVMAP GUARD DRY RUN (Hypervisor.framework not linked)\n");

    /* Guest RAM as guest_init reserves it, before and after touching. */
    char *anon = anon_map(8 * MiB, 1);
    check("anon-untouched-guest-ram", anon, 8 * MiB, R | W | X, G, HL_HVMAP_ALLOW);
    check("anon-untouched-external", anon, 8 * MiB, R | W, E, HL_HVMAP_UNCLASSIFIED);
    memset(anon, 1, 8 * MiB);
    check("anon-touched-guest-ram", anon, 8 * MiB, R | W | X, G, HL_HVMAP_ALLOW);

    /* guest_init's upgrade: unlinked tmp file MAP_SHARED|MAP_FIXED over the
     * anonymous reservation, then the restore of a 2 MiB primary slice. */
    char *primary = anon_map(64 * MiB, 2);
    int pfd = temp_file(64 * MiB, NULL);
    if (mmap(primary, 64 * MiB, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_FIXED, pfd, 0) != primary) {
        perror("primary MAP_FIXED"); return 2;
    }
    memset(primary, 2, MiB);
    check("primary-file-shared", primary, 64 * MiB, R | W | X, G, HL_HVMAP_ALLOW);
    check("primary-restore-slice", primary + 32 * MiB, 2 * MiB, R | W | X, G, HL_HVMAP_ALLOW);

    /* The former COW fork child: MAP_PRIVATE view of the guest-RAM file. */
    char *child = must_map(64 * MiB, PROT_READ | PROT_WRITE, MAP_PRIVATE, pfd, 0);
    check("cow-fork-child-primary", child, 64 * MiB, R | W | X, G, HL_HVMAP_COW);
    check("primary-with-cow-child", primary, 64 * MiB, R | W | X, G, HL_HVMAP_ALLOW);

    /* Shared file views as hl_shared maps them. */
    int ro = -1, fd = temp_file(MiB, &ro);
    char *shared = must_map(MiB, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    memset(shared, 3, page);
    check("shared-file-rw", shared, MiB, R | W, E, HL_HVMAP_ALLOW);
    char *second = must_map(MiB, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    check("shared-file-rw-second-view", second, MiB, R | W, E, HL_HVMAP_ALLOW);
    char *r_rw = must_map(MiB, PROT_READ, MAP_SHARED, fd, 0);
    check("shared-file-r-rwmax", r_rw, MiB, R, E, HL_HVMAP_ALLOW);
    char *r_r = must_map(MiB, PROT_READ, MAP_SHARED, ro, 0);
    check("shared-file-r-rmax", r_r, MiB, R, E, HL_HVMAP_MAX_NO_WRITE);

    /* The incident: MAP_PRIVATE|PROT_READ view of an O_RDONLY file. */
    char *priv_ro = must_map(MiB, PROT_READ, MAP_PRIVATE, ro, 0);
    volatile char sink = priv_ro[0];
    (void)sink;
    check("private-file-ro", priv_ro, MiB, R, E, HL_HVMAP_COW);
    char *priv_rw = must_map(MiB, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
    memset(priv_rw, 4, page);
    check("private-file-rw-written", priv_rw, MiB, R | W, E, HL_HVMAP_COW);

    /* Anonymous memory made copy-on-write by mach_vm_copy and by fork. */
    char *src = anon_map(8 * MiB, 3);
    char *dst = anon_map(8 * MiB, 4);
    memset(src, 5, 8 * MiB);
    if (mach_vm_copy(mach_task_self(), (mach_vm_address_t)(uintptr_t)src, 8 * MiB,
                     (mach_vm_address_t)(uintptr_t)dst) != KERN_SUCCESS) {
        fprintf(stderr, "mach_vm_copy failed\n"); return 2;
    }
    check("anon-mach-vm-copy-dst", dst, 8 * MiB, R | W | X, G, HL_HVMAP_ALLOW);
    check("anon-mach-vm-copy-src", src, 8 * MiB, R | W | X, G, HL_HVMAP_ALLOW);
    check("anon-mach-vm-copy-dst-ext", dst, 8 * MiB, R | W, E, HL_HVMAP_COW);
    char *forked = anon_map(4 * MiB, 5);
    memset(forked, 6, 4 * MiB);
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) _exit(0);
    if (pid < 0 || waitpid(pid, NULL, 0) != pid) { perror("fork"); return 2; }
    check("anon-after-fork", forked, 4 * MiB, R | W, G, HL_HVMAP_ALLOW);
    check("anon-after-fork-ext", forked, 4 * MiB, R | W, E, HL_HVMAP_COW);

    /* (e) Stage-2 flags beyond a lowered max protection. */
    char *rwmax = anon_map(MiB, 6);
    memset(rwmax, 7, MiB);
    if (mach_vm_protect(mach_task_self(), (mach_vm_address_t)(uintptr_t)rwmax, MiB, TRUE,
                        VM_PROT_READ | VM_PROT_WRITE) != KERN_SUCCESS) {
        fprintf(stderr, "mach_vm_protect failed\n"); return 2;
    }
    check("anon-rwmax-request-rwx", rwmax, MiB, R | W | X, G, HL_HVMAP_FLAGS_EXCEED_MAX);
    check("anon-rwmax-request-rw", rwmax, MiB, R | W, G, HL_HVMAP_ALLOW);

    /* (d) a hole inside the range, zero size, wrapping host/IPA ranges. */
    char *holey = anon_map(3 * page, 7);
    memset(holey, 8, 3 * page);
    munmap(holey + page, page);
    check("range-with-hole", holey, 3 * page, R | W, G, HL_HVMAP_UNMAPPED);
    check("zero-size", anon, 0, R | W, G, HL_HVMAP_UNMAPPED);
    check("wrapping-host-range", anon, SIZE_MAX, R | W, G, HL_HVMAP_UNMAPPED);
    check("bad-flags", anon, MiB, 0, G, HL_HVMAP_BAD_FLAGS);
    {
        cases++;
        int b0 = hv_calls;
        hv_ipa_t wrap_ipa = UINT64_MAX - page + 1;
        int ok_ipa = hl_hv_map_checked(anon, wrap_ipa, 2 * page, R | W, G) == HV_BAD_ARGUMENT &&
                     hl_hv_protect_host_checked(anon, wrap_ipa, 2 * page, R | W, G) == HV_BAD_ARGUMENT &&
                     hv_calls == b0;
        failed += !ok_ipa;
        printf("CASE wrapping-ipa-refused %s\n", ok_ipa ? "PASS" : "FAIL");
    }

    /* SysV shm as syscall_shm attaches it, writable and SHM_RDONLY. */
    int shmid = shmget(IPC_PRIVATE, 256 * 1024, IPC_CREAT | 0600);
    if (shmid < 0) { printf("SKIP sysv: shmget %s\n", strerror(errno)); }
    else {
        char *rw = shmat(shmid, NULL, 0), *rdonly = shmat(shmid, NULL, SHM_RDONLY);
        shmctl(shmid, IPC_RMID, NULL);
        if (rw == (void *)-1 || rdonly == (void *)-1) { perror("shmat"); return 2; }
        memset(rw, 9, page);
        check("sysv-shm-rw", rw, 256 * 1024, R | W, E, HL_HVMAP_ALLOW);
        check("sysv-shm-rdonly", rdonly, 256 * 1024, R | W, E, HL_HVMAP_MAX_NO_WRITE);
        shmdt(rw); shmdt(rdonly);
    }

    /* POSIX shm (the PulseAudio adapter's objects). */
    char name[64];
    snprintf(name, sizeof(name), "/hlhvmap.%d", (int)getpid());
    int sfd = shm_open(name, O_CREAT | O_EXCL | O_RDWR, 0600);
    if (sfd < 0 || ftruncate(sfd, (off_t)MiB) != 0) { perror("shm_open"); return 2; }
    shm_unlink(name);
    char *pshm = must_map(MiB, PROT_READ | PROT_WRITE, MAP_SHARED, sfd, 0);
    memset(pshm, 10, page);
    check("posix-shm-rw", pshm, MiB, R | W, E, HL_HVMAP_ALLOW);

    /* hv_vm_protect: refused without a host range, and host-checked. */
    cases++;
    int before = hv_calls;
    int ok = hl_hv_protect_unchecked_refused(0x40000000ULL, MiB, R | W) == HV_BAD_ARGUMENT &&
             hl_hv_protect_host_checked(r_r, 0x40000000ULL, MiB, R | W, E) == HV_BAD_ARGUMENT &&
             hv_calls == before;
    failed += !ok;
    printf("CASE hv-vm-protect-refused %s\n", ok ? "PASS" : "FAIL");

    printf("HV CALLS %d\n", hv_calls);
    if (hv_calls) failed++;
    printf("HVMAP GUARD %s %d/%d\n", failed ? "FAIL" : "ALL PASS", cases - failed, cases);
    return failed != 0;
}
