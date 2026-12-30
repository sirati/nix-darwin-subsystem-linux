/* Table test of the Stage-2 admission classifier. Pure; builds and runs on
 * Linux. The Darwin walker that feeds it is exercised by hvmap-guard-check.c. */
#include "hl_hvmap.h"
#include <stdio.h>

enum { R = HL_HV_MEMORY_READ, W = HL_HV_MEMORY_WRITE, X = HL_HV_MEMORY_EXEC };
enum { PR = HL_VM_PROT_READ, PW = HL_VM_PROT_WRITE, PX = HL_VM_PROT_EXECUTE };
enum { SHARE = HL_VM_INHERIT_SHARE, COPY = HL_VM_INHERIT_COPY, NONE = HL_VM_INHERIT_NONE };
#define G HL_HVMAP_GUEST_RAM
#define E HL_HVMAP_EXTERNAL

typedef struct {
    const char *name;
    hl_hvmap_entry e;   /* submap, share mode, external pager, shadow, max, inherit */
    unsigned flags;
    hl_hvmap_origin origin;
    hl_hvmap_verdict want;
} row;

#define ENTRY(sub, sm, ext, sh, max, inh) { sub, sm, ext, sh, max, inh }
static const row rows[] = {
    /* Product guest RAM: primary/overflow MAP_ANON, untouched and touched. */
    { "anon untouched guest RAM", ENTRY(0, HL_SM_EMPTY, 0, 0, PR|PW|PX, COPY), R|W|X, G, HL_HVMAP_ALLOW },
    { "anon touched guest RAM", ENTRY(0, HL_SM_PRIVATE, 0, 0, PR|PW|PX, COPY), R|W|X, G, HL_HVMAP_ALLOW },
    { "anon aliased guest RAM", ENTRY(0, HL_SM_PRIVATE_ALIASED, 0, 0, PR|PW|PX, COPY), R|W|X, G, HL_HVMAP_ALLOW },
    { "anon referenced twice", ENTRY(0, HL_SM_SHARED, 0, 0, PR|PW|PX, COPY), R|W|X, G, HL_HVMAP_ALLOW },
    { "anon large page", ENTRY(0, HL_SM_LARGE_PAGE, 0, 0, PR|PW|PX, COPY), R|W|X, G, HL_HVMAP_ALLOW },
    /* Product guest RAM: primary upgraded to a MAP_SHARED unlinked tmp file. */
    { "file shared, single map", ENTRY(0, HL_SM_PRIVATE, 1, 0, PR|PW|PX, SHARE), R|W|X, G, HL_HVMAP_ALLOW },
    { "file shared, other ref", ENTRY(0, HL_SM_SHARED, 1, 0, PR|PW|PX, SHARE), R|W|X, G, HL_HVMAP_ALLOW },
    { "file shared, true share", ENTRY(0, HL_SM_TRUESHARED, 1, 0, PR|PW|PX, SHARE), R|W|X, G, HL_HVMAP_ALLOW },
    { "file shared, mapped twice", ENTRY(0, HL_SM_PRIVATE_ALIASED, 1, 0, PR|PW|PX, SHARE), R|W, E, HL_HVMAP_ALLOW },
    { "file shared aliased", ENTRY(0, HL_SM_SHARED_ALIASED, 1, 0, PR|PW|PX, SHARE), R|W, E, HL_HVMAP_ALLOW },
    /* Shared views (hl_shared) and SysV/POSIX shm. */
    { "shared view RW", ENTRY(0, HL_SM_PRIVATE, 1, 0, PR|PW|PX, SHARE), R|W, E, HL_HVMAP_ALLOW },
    { "shared view R of RW-max", ENTRY(0, HL_SM_PRIVATE, 1, 0, PR|PW|PX, SHARE), R, E, HL_HVMAP_ALLOW },
    { "shared view R of R-max", ENTRY(0, HL_SM_PRIVATE, 1, 0, PR|PX, SHARE), R, E, HL_HVMAP_MAX_NO_WRITE },
    { "sysv shm RW", ENTRY(0, HL_SM_SHARED, 0, 0, PR|PW, SHARE), R|W, E, HL_HVMAP_ALLOW },
    { "sysv shm RDONLY", ENTRY(0, HL_SM_SHARED, 0, 0, PR, SHARE), R|W, E, HL_HVMAP_MAX_NO_WRITE },
    { "posix shm RW", ENTRY(0, HL_SM_TRUESHARED, 0, 0, PR|PW, SHARE), R|W, E, HL_HVMAP_ALLOW },
    /* (a) copy-on-write: file-backed or external COW is refused; anonymous
     * GUEST_RAM COW is admitted. */
    { "incident: private RO file", ENTRY(0, HL_SM_COW, 1, 0, PR|PW|PX, COPY), R, E, HL_HVMAP_COW },
    { "private file written", ENTRY(0, HL_SM_COW, 1, 1, PR|PW|PX, COPY), R|W|X, G, HL_HVMAP_COW },
    { "COW fork child primary", ENTRY(0, HL_SM_COW, 1, 0, PR|PW|PX, COPY), R|W|X, G, HL_HVMAP_COW },
    { "anon after mach_vm_copy", ENTRY(0, HL_SM_COW, 0, 0, PR|PW|PX, COPY), R|W|X, G, HL_HVMAP_ALLOW },
    { "anon after fork", ENTRY(0, HL_SM_COW, 0, 0, PR|PW|PX, COPY), R|W, G, HL_HVMAP_ALLOW },
    { "shadow without COW mode", ENTRY(0, HL_SM_PRIVATE, 0, 2, PR|PW|PX, COPY), R|W, G, HL_HVMAP_ALLOW },
    { "anon COW external", ENTRY(0, HL_SM_COW, 0, 0, PR|PW|PX, COPY), R|W, E, HL_HVMAP_COW },
    { "anon shadow external", ENTRY(0, HL_SM_PRIVATE, 0, 2, PR|PW|PX, COPY), R|W, E, HL_HVMAP_COW },
    { "COW with share inherit", ENTRY(0, HL_SM_COW, 1, 0, PR|PW|PX, SHARE), R, E, HL_HVMAP_COW },
    /* (b) external pager mapped other than shared. */
    { "file private, copy inherit", ENTRY(0, HL_SM_PRIVATE, 1, 0, PR|PW|PX, COPY), R|W, E, HL_HVMAP_FILE_PRIVATE },
    { "file private, no inherit", ENTRY(0, HL_SM_PRIVATE, 1, 0, PR|PW|PX, NONE), R|W, G, HL_HVMAP_FILE_PRIVATE },
    { "file aliased, copy inherit", ENTRY(0, HL_SM_PRIVATE_ALIASED, 1, 0, PR|PW|PX, COPY), R, E, HL_HVMAP_FILE_PRIVATE },
    { "file empty", ENTRY(0, HL_SM_EMPTY, 1, 0, PR|PW|PX, SHARE), R, G, HL_HVMAP_FILE_PRIVATE },
    { "file large page", ENTRY(0, HL_SM_LARGE_PAGE, 1, 0, PR|PW|PX, SHARE), R, G, HL_HVMAP_FILE_PRIVATE },
    { "file unknown mode", ENTRY(0, 99, 1, 0, PR|PW|PX, SHARE), R, G, HL_HVMAP_FILE_PRIVATE },
    /* (c) max protection without write (or read). */
    { "max R+X", ENTRY(0, HL_SM_PRIVATE, 0, 0, PR|PX, COPY), R, G, HL_HVMAP_MAX_NO_WRITE },
    { "max W only", ENTRY(0, HL_SM_PRIVATE, 0, 0, PW, COPY), W, G, HL_HVMAP_MAX_NO_WRITE },
    { "max none", ENTRY(0, HL_SM_EMPTY, 0, 0, 0, COPY), R, G, HL_HVMAP_MAX_NO_WRITE },
    /* (d) submaps and unclassified share modes. */
    { "submap", ENTRY(1, HL_SM_PRIVATE, 0, 0, PR|PW|PX, COPY), R, G, HL_HVMAP_SUBMAP },
    { "empty outside guest RAM", ENTRY(0, HL_SM_EMPTY, 0, 0, PR|PW|PX, COPY), R|W, E, HL_HVMAP_UNCLASSIFIED },
    { "unknown mode", ENTRY(0, 0, 0, 0, PR|PW|PX, COPY), R, G, HL_HVMAP_UNCLASSIFIED },
    { "unknown mode 9", ENTRY(0, 9, 0, 0, PR|PW|PX, COPY), R, G, HL_HVMAP_UNCLASSIFIED },
    /* (e) Stage-2 flags beyond max protection. */
    { "RWX on RW max", ENTRY(0, HL_SM_PRIVATE, 0, 0, PR|PW, COPY), R|W|X, G, HL_HVMAP_FLAGS_EXCEED_MAX },
    { "X on RW max shm", ENTRY(0, HL_SM_SHARED, 0, 0, PR|PW, SHARE), R|X, E, HL_HVMAP_FLAGS_EXCEED_MAX },
    { "RW on RW max", ENTRY(0, HL_SM_PRIVATE, 0, 0, PR|PW, COPY), R|W, G, HL_HVMAP_ALLOW },
    /* Flags themselves. */
    { "no flags", ENTRY(0, HL_SM_PRIVATE, 0, 0, PR|PW|PX, COPY), 0, G, HL_HVMAP_BAD_FLAGS },
    { "unknown flag bit", ENTRY(0, HL_SM_PRIVATE, 0, 0, PR|PW|PX, COPY), R|8, G, HL_HVMAP_BAD_FLAGS },
    /* Precedence: the first failing rule names the reason. */
    { "COW and R-max", ENTRY(0, HL_SM_COW, 1, 0, PR|PX, SHARE), R, E, HL_HVMAP_MAX_NO_WRITE },
    { "submap and COW", ENTRY(1, HL_SM_COW, 0, 0, PR|PW|PX, COPY), R, G, HL_HVMAP_SUBMAP },
    { "COW and exceed max", ENTRY(0, HL_SM_COW, 0, 0, PR|PW, COPY), R|W|X, G, HL_HVMAP_FLAGS_EXCEED_MAX },
};

int main(void) {
    int failed = 0, n = (int)(sizeof(rows) / sizeof(rows[0]));
    for (int i = 0; i < n; i++) {
        const row *r = &rows[i];
        hl_hvmap_verdict got = hl_hvmap_classify(&r->e, r->flags, r->origin);
        int ok = got == r->want;
        failed += !ok;
        printf("%s %-28s want=%s got=%s\n", ok ? "PASS" : "FAIL", r->name,
               hl_hvmap_reason(r->want), hl_hvmap_reason(got));
    }
    /* Audit #6: NULL entry rejected safely instead of dereferencing NULL. */
    {
        hl_hvmap_verdict got = hl_hvmap_classify(NULL, R, G);
        int ok = got == HL_HVMAP_QUERY_FAILED;
        failed += !ok;
        n++;
        printf("%s %-28s want=%s got=%s\n", ok ? "PASS" : "FAIL", "null entry",
               hl_hvmap_reason(HL_HVMAP_QUERY_FAILED), hl_hvmap_reason(got));
    }
    printf("HVMAP CLASSIFY %s %d/%d\n", failed ? "FAIL" : "ALL PASS", n - failed, n);
    return failed != 0;
}
