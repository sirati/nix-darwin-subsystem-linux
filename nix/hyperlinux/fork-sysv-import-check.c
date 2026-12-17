#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#define HL_SHM_MAX 64
#define HL_SHM_FORK_MAX_ATTACH 8
typedef struct { uint64_t guest_size; int need_tlbi; } guest_t;
#include "sysv-types.inc"
static hl_shm_seg_t segs[HL_SHM_MAX];
static pthread_mutex_t shm_lock=PTHREAD_MUTEX_INITIALIZER;
static int fail_kind, fail_at, slots, attaches, unmaps, maps, attached, detached, restored, hooks;
static hl_shm_seg_t *alloc_slot(void) {
    if (++slots==fail_at && fail_kind==1) return NULL;
    for(int i=0;i<HL_SHM_MAX;i++) if(!segs[i].used) { segs[i].used=1; return &segs[i]; }
    return NULL;
}
static int guest_control_gpa_overlap(guest_t *g,uint64_t a,uint64_t n) { (void)g;(void)a;(void)n;return 0; }
static int guest_control_va_overlap(guest_t *g,uint64_t a,uint64_t n) { (void)g;(void)a;(void)n;return 0; }
static void *shmat(int id,const void *addr,int flags) {
    (void)addr;(void)flags;
    if (++attaches==fail_at && fail_kind==2) {errno=ENOMEM;return (void *)(intptr_t)-1;}
    attached++; return (void *)(uintptr_t)(0x10000000+(unsigned)id*0x200000);
}
static int shmdt(const void *p) {assert(p);detached++;return 0;}
typedef int hv_return_t;
#define HV_SUCCESS 0
#define HV_MEMORY_READ 1
#define HV_MEMORY_WRITE 2
static int hv_vm_unmap(uint64_t ipa,size_t len) {(void)ipa;(void)len;return ++unmaps==fail_at && fail_kind==3 ? -1:0;}
static int hv_vm_map(void *p,uint64_t ipa,size_t len,int flags) {(void)p;(void)ipa;(void)len;(void)flags;return ++maps==fail_at && fail_kind==4 ? -1:0;}
static void hl_shm_restore_stage2(guest_t *g,uint64_t ipa,size_t len) {(void)g;(void)ipa;(void)len;restored++;}
static void hl_shm_ensure_hook(void) {hooks++;}
#include "sysv-import.inc"
static void reset(void) {
    memset(segs,0,sizeof(segs));segs[0].used=1;segs[0].host_shmid=999;
    slots=attaches=unmaps=maps=attached=detached=restored=hooks=0;
}
int main(void) {
    guest_t g={.guest_size=1ULL<<36};
    hl_shm_fork_rec_t r[3];
    for(int i=0;i<3;i++) r[i]=(hl_shm_fork_rec_t){.host_shmid=123+i,.size=16384,.map_size=16384,.ipa=0x20000000+(unsigned)i*0x200000,.ipa_span=0x200000,.nattach=1,.nattach_va=1,.attach_va={0x40000000+(unsigned)i*0x200000},.guest_va=0x40000000+(unsigned)i*0x200000};
    for(fail_kind=1;fail_kind<=4;fail_kind++) for(fail_at=1;fail_at<=3;fail_at++) {
        reset();g.need_tlbi=0;
        assert(hl_shm_fork_import(&g,r,3)<0);
        assert(segs[0].used && segs[0].host_shmid==999);
        for(int i=1;i<HL_SHM_MAX;i++) assert(!segs[i].used && !segs[i].host_addr && !segs[i].stage2_stolen);
        assert(detached==attached && !hooks && !g.need_tlbi);
        int stolen=unmaps-(fail_kind==3 && unmaps==fail_at ? 1:0);
        assert(restored==stolen);
    }
    reset();fail_kind=0;fail_at=0;
    assert(!hl_shm_fork_import(&g,r,3) && hooks==1 && g.need_tlbi);
    for(int i=0;i<3;i++) assert(segs[i+1].used && segs[i+1].host_shmid==r[i].host_shmid && segs[i+1].host_addr && segs[i+1].stage2_stolen);
    reset(); assert(hl_shm_fork_import(&g,r,HL_SHM_MAX+1)<0 && !slots);
    assert(hl_shm_fork_import(&g,NULL,1)<0 && !slots);
    assert(!hl_shm_fork_import(&g,NULL,0));
    puts("PASS SysV import slot/attach/unmap/guarded-map failures at all three positions unwind predecessors, preserve existing slots, and return failure");
}
