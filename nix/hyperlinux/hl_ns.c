/* hl_ns.c — Linux namespaces, capabilities and the shared fs struct for hl
 *
 * Linux behavior is the specification; the kernel functions each piece
 * follows are named in the comments (kernel/user_namespace.c, kernel/fork.c,
 * kernel/nsproxy.c, kernel/capability.c, security/commoncap.c, fs/open.c).
 */
#include "hl_ns.h"
#include "syscall.h"
#include "syscall_internal.h"
#include "syscall_proc.h"
#include "fd_object.h"
#include "thread.h"
#include "guest.h"
#include "vfs.h"
#include "trace.h"
#include "hl_container.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/shm.h>
#include <sys/socket.h>
#include <sys/stat.h>

#define HL_NS_MAGIC     0x484c4e53U /* "HLNS" */
#define HL_NS_FS_MAGIC  0x484c4653U /* "HLFS" */
#define HL_NS_IPC_MAGIC 0x484c4e58U /* "HLNX": fork blob */
#define HL_NS_IPC_VERSION 2
#define NS_PATH  HL_VFS_PATH_MAX
#define MAX_DEPTH 32            /* Linux: user and pid namespace nesting */
#define MAX_EXTENTS 5           /* UID_GID_MAP_MAX_BASE_EXTENTS */
#define SHM_KEYS 128
#define OVERFLOW_ID 65534U      /* /proc/sys/kernel/overflowuid default */
#define CAP_FULL ((1ULL << (HL_CAP_LAST_CAP + 1)) - 1)
#define HL_SECBITS_ALL_LOCKS (HL_SECBIT_NOROOT_LOCKED | \
                              HL_SECBIT_NO_SETUID_FIXUP_LOCKED | \
                              HL_SECBIT_KEEP_CAPS_LOCKED | \
                              HL_SECBIT_NO_CAP_AMBIENT_RAISE_LOCKED)
#define HL_SECBITS_VALID 0xffU
#define NS_CAP_SLOTS MAX_THREADS
#define LINUX_EUSERS 87
#define LINUX_EIDRM 43
#define LINUX_AF_INET 2
#define LINUX_AF_INET6 10

enum { NS_USER, NS_PID, NS_NET, NS_IPC, NS_MNT, NS_UTS, NS_CGROUP, NS_NTYPES };
static const char *const ns_names[NS_NTYPES] = {
    "user", "pid", "net", "ipc", "mnt", "uts", "cgroup" };
/* Initial namespace inode numbers as Linux reports them (PROC_*_INIT_INO;
 * init_net and the initial mount namespace take the next two). */
static const uint32_t ns_init_ids[NS_NTYPES] = {
    4026531837U, 4026531836U, 4026531840U, 4026531839U,
    4026531841U, 4026531838U, 4026531835U };
static const uint64_t ns_clone_flag[NS_NTYPES] = {
    HL_CLONE_NEWUSER, HL_CLONE_NEWPID, HL_CLONE_NEWNET, HL_CLONE_NEWIPC,
    HL_CLONE_NEWNS, HL_CLONE_NEWUTS, HL_CLONE_NEWCGROUP };

typedef struct { uint32_t first, lower, count; } ns_extent_t;

/* One namespace instance, shared by every member process. */
typedef struct {
    uint32_t magic, type;
    uint32_t id;           /* nsfs inode number */
    uint32_t owner;        /* id of the owning user namespace */
    _Atomic uint32_t lock;
    uint32_t pad;
    union {
        struct {
            uint32_t level, parent;
            uint32_t owner_uid, owner_gid; /* creator's native euid/egid */
            _Atomic uint32_t nuid, ngid;   /* published after the extents */
            ns_extent_t uid[MAX_EXTENTS], gid[MAX_EXTENTS];
            _Atomic uint32_t setgroups_allowed;
        } user;
        struct {
            uint32_t level;
            _Atomic int32_t last_pid;
            _Atomic uint32_t init_state;   /* 0 none yet, 1 running, 2 exited */
        } pid;
        struct { char nodename[65], domainname[65]; } uts;
        struct { int32_t used[SHM_KEYS], key[SHM_KEYS], shmid[SHM_KEYS]; } ipc;
    } u;
} ns_obj_t;

/* fs_struct: root, cwd and umask (shared through CLONE_FS). */
typedef struct {
    uint32_t magic;
    _Atomic uint32_t lock;
    _Atomic uint32_t umask;
    _Atomic uint32_t root_kind;
    int32_t root_owner;            /* host pid whose fdinfo is the root */
    _Atomic uint32_t root_dead;    /* that process has exited */
    char root[NS_PATH];
    char cwd[NS_PATH];
} ns_fs_t;

typedef struct { void *p; int fd; } ns_ref_t;
#define NS_REF_INIT { NULL, -1 }

typedef struct {
    uint64_t eff, prm, inh, bnd, amb;
    int keep;
    uint32_t secbits;
} ns_caps_t;

typedef struct {
    int64_t tid;
    int in_use;
    ns_caps_t c;
} ns_cap_slot_t;

static pthread_mutex_t ns_mu = PTHREAD_MUTEX_INITIALIZER;
static ns_ref_t users[MAX_DEPTH + 1];   /* [1..depth]; level 0 is initial */
static int depth;
static ns_ref_t cur[NS_NTYPES];         /* NS_USER slot unused */
static ns_ref_t pid_children;
static int mnt_ns_private;
/* Per-thread capabilities and securebits keyed by guest_tid.
 * caps_default is the O(1) process-default / fallback slot (tid 0, and main
 * thread while single-threaded) and holds the inheritance template for new
 * threads. Once a thread clone occurs, each thread gets its own slot in
 * cap_slots with an O(1) _Thread_local slot hint. */
static ns_caps_t caps_default;
static ns_cap_slot_t cap_slots[NS_CAP_SLOTS];
static int cap_slot_hi;
static uint32_t cap_table_gen;
static _Thread_local int cap_tls_slot = -1;
static _Thread_local int64_t cap_tls_tid;
static _Thread_local uint32_t cap_tls_gen;
static pthread_rwlock_t fs_rwlock = PTHREAD_RWLOCK_INITIALIZER;
static ns_fs_t fs_local;
static ns_fs_t *fs = &fs_local;
static int fs_fd = -1;
static _Atomic uint32_t fs_applied_umask;
static int registered_exit;

static size_t obj_size(void) { return 16384; }
static size_t fs_size(void) { return (sizeof(ns_fs_t) + 16383) & ~(size_t)16383; }

static void slock(_Atomic uint32_t *l) {
    while (atomic_exchange_explicit(l, 1, memory_order_acquire)) sched_yield();
}
static void sunlock(_Atomic uint32_t *l) {
    atomic_store_explicit(l, 0, memory_order_release);
}

static ns_obj_t *obj(const ns_ref_t *r) { return (ns_obj_t *)r->p; }
static ns_obj_t *user_obj(void) { return depth ? obj(&users[depth]) : NULL; }
static uint32_t ref_id(int type, const ns_ref_t *r) {
    return r->p ? obj(r)->id : ns_init_ids[type];
}
static uint32_t user_id(void) { return depth ? user_obj()->id : ns_init_ids[NS_USER]; }

/* Runtime-private descriptors never take guest-seeded stdio numbers. */
static int high_fd(int fd) {
    if (fd < 0 || fd >= 3) return fd;
    int moved = fcntl(fd, F_DUPFD_CLOEXEC, 3);
    close(fd);
    return moved;
}

/* An unlinked POSIX shared-memory object: lifetime is its descriptors. */
static void *shared_create(size_t size, int *fd_out) {
    for (int tries = 0; tries < 16; tries++) {
        char name[32];
        snprintf(name, sizeof(name), "/hlns.%d.%08x", (int)getpid(), arc4random());
        int fd = shm_open(name, O_RDWR | O_CREAT | O_EXCL, 0600);
        if (fd < 0) {
            if (errno == EEXIST) continue;
            return NULL;
        }
        shm_unlink(name);
        fd = high_fd(fd);
        if (fd < 0) return NULL;
        (void)fcntl(fd, F_SETFD, FD_CLOEXEC);
        if (ftruncate(fd, (off_t)size) < 0) { close(fd); return NULL; }
        void *p = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        if (p == MAP_FAILED) { close(fd); return NULL; }
        memset(p, 0, size);
        *fd_out = fd;
        return p;
    }
    errno = EEXIST;
    return NULL;
}

static void *shared_attach(int fd, size_t size) {
    struct stat st;
    if (fstat(fd, &st) < 0 || (size_t)st.st_size < size) return NULL;
    void *p = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    return p == MAP_FAILED ? NULL : p;
}

static void ref_drop(ns_ref_t *r, size_t size) {
    if (r->p) munmap(r->p, size);
    if (r->fd >= 0) close(r->fd);
    r->p = NULL; r->fd = -1;
}

static ns_obj_t *obj_create(int type, uint32_t owner, ns_ref_t *out) {
    int fd = -1;
    ns_obj_t *o = shared_create(obj_size(), &fd);
    if (!o) return NULL;
    o->magic = HL_NS_MAGIC;
    o->type = (uint32_t)type;
    /* Fresh nsfs inode numbers lie above the fixed initial ones. */
    o->id = 4026532000U + arc4random_uniform(268000000U);
    o->owner = owner;
    out->p = o; out->fd = fd;
    return o;
}

/* ---------- identity (kernel/user_namespace.c map_id_up/down) ---------- */

static uint32_t map_up(const ns_obj_t *u, int gid, uint32_t lower) {
    uint32_t n = atomic_load_explicit(gid ? &u->u.user.ngid : &u->u.user.nuid,
                                      memory_order_acquire);
    const ns_extent_t *e = gid ? u->u.user.gid : u->u.user.uid;
    for (uint32_t i = 0; i < n && i < MAX_EXTENTS; i++)
        if (lower >= e[i].lower && lower - e[i].lower < e[i].count)
            return e[i].first + (lower - e[i].lower);
    return UINT32_MAX;
}

static uint32_t map_down(const ns_obj_t *u, int gid, uint32_t id) {
    uint32_t n = atomic_load_explicit(gid ? &u->u.user.ngid : &u->u.user.nuid,
                                      memory_order_acquire);
    const ns_extent_t *e = gid ? u->u.user.gid : u->u.user.uid;
    for (uint32_t i = 0; i < n && i < MAX_EXTENTS; i++)
        if (id >= e[i].first && id - e[i].first < e[i].count)
            return e[i].lower + (id - e[i].first);
    return UINT32_MAX;
}

/* Native (kernel) id -> id in user namespace `level` of our chain. */
static uint32_t from_native_at(int level, int gid, uint32_t native) {
    uint32_t x = native;
    for (int l = 1; l <= level && x != UINT32_MAX; l++)
        x = map_up(obj(&users[l]), gid, x);
    return x;
}
static uint32_t to_native_at(int level, int gid, uint32_t id) {
    uint32_t x = id;
    for (int l = level; l >= 1 && x != UINT32_MAX; l--)
        x = map_down(obj(&users[l]), gid, x);
    return x;
}

uint32_t hl_ns_uid_from_native(uint32_t native) {
    pthread_mutex_lock(&ns_mu);
    uint32_t x = from_native_at(depth, 0, native);
    pthread_mutex_unlock(&ns_mu);
    return x == UINT32_MAX ? OVERFLOW_ID : x;
}
uint32_t hl_ns_gid_from_native(uint32_t native) {
    pthread_mutex_lock(&ns_mu);
    uint32_t x = from_native_at(depth, 1, native);
    pthread_mutex_unlock(&ns_mu);
    return x == UINT32_MAX ? OVERFLOW_ID : x;
}
uint32_t hl_ns_uid_to_native(uint32_t uid) {
    pthread_mutex_lock(&ns_mu);
    uint32_t x = to_native_at(depth, 0, uid);
    pthread_mutex_unlock(&ns_mu);
    return x;
}
uint32_t hl_ns_gid_to_native(uint32_t gid) {
    pthread_mutex_lock(&ns_mu);
    uint32_t x = to_native_at(depth, 1, gid);
    pthread_mutex_unlock(&ns_mu);
    return x;
}
uint32_t hl_ns_uid(void) { return hl_ns_uid_from_native((uint32_t)geteuid()); }
uint32_t hl_ns_gid(void) { return hl_ns_gid_from_native((uint32_t)getegid()); }

static int64_t current_tid_val(void) {
    return current_thread ? current_thread->guest_tid : 0;
}

static void caps_reset_table_locked(const ns_caps_t *base) {
    caps_default = *base;
    memset(cap_slots, 0, sizeof(cap_slots));
    cap_slot_hi = 0;
    cap_table_gen++;
}

/* mode: 0 = read-only (no slot alloc for other tids; materializes own slot if
 *           table is already multi-threaded so inherited caps stay isolated),
 *       1 = write (O(1) on caps_default while single-threaded; allocates a
 *           dedicated slot once multi-threaded or for non-main tid),
 *       2 = force dedicated slot allocation for tid (used on clone). */
static ns_caps_t *caps_for_tid_locked(int64_t tid, int mode) {
    if (tid <= 0) return &caps_default;
    if (cap_slot_hi == 0) {
        if (mode == 0) return &caps_default;
        if (mode == 1 && tid == proc_get_pid()) return &caps_default;
    }

    int64_t self_tid = current_tid_val();
    if (tid == self_tid &&
        cap_tls_gen == cap_table_gen &&
        cap_tls_tid == tid &&
        cap_tls_slot >= 0 && cap_tls_slot < cap_slot_hi &&
        cap_slots[cap_tls_slot].in_use &&
        cap_slots[cap_tls_slot].tid == tid) {
        return &cap_slots[cap_tls_slot].c;
    }

    int free_idx = -1;
    for (int i = 0; i < cap_slot_hi; i++) {
        if (cap_slots[i].in_use) {
            if (cap_slots[i].tid == tid) {
                if (tid == self_tid) {
                    cap_tls_slot = i;
                    cap_tls_tid = tid;
                    cap_tls_gen = cap_table_gen;
                }
                return &cap_slots[i].c;
            }
        } else if (free_idx < 0) {
            free_idx = i;
        }
    }

    /* Do not allocate a slot when read-only probing another thread. */
    if (mode == 0 && tid != self_tid) return &caps_default;

    ns_caps_t inherited = caps_default;
    if (tid == self_tid && current_thread && current_thread->parent_tid > 0) {
        for (int i = 0; i < cap_slot_hi; i++) {
            if (cap_slots[i].in_use && cap_slots[i].tid == current_thread->parent_tid) {
                inherited = cap_slots[i].c;
                break;
            }
        }
    }

    if (free_idx < 0) {
        if (cap_slot_hi < NS_CAP_SLOTS) {
            free_idx = cap_slot_hi++;
        } else {
            int64_t main_tid = proc_get_pid();
            for (int i = 0; i < NS_CAP_SLOTS; i++) {
                if (cap_slots[i].in_use &&
                    cap_slots[i].tid != self_tid &&
                    cap_slots[i].tid != main_tid &&
                    !thread_tid_alive(cap_slots[i].tid)) {
                    cap_slots[i].in_use = 0;
                    cap_slots[i].tid = 0;
                    if (free_idx < 0) free_idx = i;
                }
            }
            while (cap_slot_hi > 0 && !cap_slots[cap_slot_hi - 1].in_use)
                cap_slot_hi--;
            cap_table_gen++;
        }
    }

    if (free_idx < 0) return &caps_default;

    cap_slots[free_idx].tid = tid;
    cap_slots[free_idx].in_use = 1;
    cap_slots[free_idx].c = inherited;
    if (free_idx >= cap_slot_hi) cap_slot_hi = free_idx + 1;
    if (tid == self_tid) {
        cap_tls_slot = free_idx;
        cap_tls_tid = tid;
        cap_tls_gen = cap_table_gen;
    }
    return &cap_slots[free_idx].c;
}

static ns_caps_t *caps_for_current_locked(int mode) {
    return caps_for_tid_locked(current_tid_val(), mode);
}

void hl_ns_thread_inherit(int64_t parent_tid, int64_t child_tid) {
    if (child_tid <= 0) return;
    pthread_mutex_lock(&ns_mu);
    ns_caps_t inherited = *caps_for_tid_locked(parent_tid, 0);
    ns_caps_t *dst = caps_for_tid_locked(child_tid, 2);
    *dst = inherited;
    pthread_mutex_unlock(&ns_mu);
}

void hl_ns_thread_exit(int64_t tid) {
    if (tid <= 0 || tid == proc_get_pid()) return;
    pthread_mutex_lock(&ns_mu);
    for (int i = 0; i < cap_slot_hi; i++) {
        if (cap_slots[i].in_use && cap_slots[i].tid == tid) {
            cap_slots[i].in_use = 0;
            cap_slots[i].tid = 0;
            while (cap_slot_hi > 0 && !cap_slots[cap_slot_hi - 1].in_use)
                cap_slot_hi--;
            cap_table_gen++;
            break;
        }
    }
    pthread_mutex_unlock(&ns_mu);
}

int hl_ns_capable(int cap) {
    if (cap < 0 || cap > HL_CAP_LAST_CAP) return 0;
    pthread_mutex_lock(&ns_mu);
    int r = (int)((caps_for_current_locked(0)->eff >> cap) & 1);
    pthread_mutex_unlock(&ns_mu);
    return r;
}

/* cap_capable(): a capability in user namespace `owner` (one of ours). */
static int capable_in_locked(uint32_t owner, int cap) {
    if (owner == user_id()) return (int)((caps_for_current_locked(0)->eff >> cap) & 1);
    /* An ancestor namespace: a member of a child namespace has nothing. */
    return 0;
}

void hl_ns_init(void) {
    for (int i = 0; i <= MAX_DEPTH; i++) users[i] = (ns_ref_t)NS_REF_INIT;
    for (int i = 0; i < NS_NTYPES; i++) cur[i] = (ns_ref_t)NS_REF_INIT;
    pid_children = (ns_ref_t)NS_REF_INIT;
    depth = 0;
    mnt_ns_private = 0;
    /* Initial namespace: root (or HL_VIRTUAL_ROOT=1 virtual root) holds full
     * capabilities (no file caps). */
    uint32_t init_euid = hl_container_vcred_active()
        ? hl_container_geteuid() : (uint32_t)geteuid();
    ns_caps_t init_c = { 0 };
    init_c.eff = init_c.prm = (init_euid == 0) ? CAP_FULL : 0;
    init_c.bnd = CAP_FULL;
    caps_reset_table_locked(&init_c);
    fs_local.magic = HL_NS_FS_MAGIC;
    mode_t m = umask(0);
    umask(m);
    atomic_store(&fs_local.umask, (uint32_t)m);
    atomic_store(&fs_applied_umask, (uint32_t)m);
    atomic_store(&fs_local.root_kind, HL_NS_ROOT_NONE);
    snprintf(fs_local.root, sizeof(fs_local.root), "/");
}

/* ---------- pid namespaces ---------- */

static ns_obj_t *pid_active(void) { return obj(&cur[NS_PID]); }

int64_t hl_ns_alloc_pid(void) {
    pthread_mutex_lock(&ns_mu);
    ns_obj_t *p = pid_active();
    int64_t r = p ? (int64_t)atomic_fetch_add(&p->u.pid.last_pid, 1) + 1 : 0;
    pthread_mutex_unlock(&ns_mu);
    return r;
}

static void exit_handler(void) { hl_ns_exit(); }

/* zap_pid_ns_processes(): when init of a pid namespace exits, the kernel
 * kills every other member. hl reaches the members it can name safely:
 * its own unreaped children (their host pids cannot be reused). */
void hl_ns_exit(void) {
    pthread_mutex_lock(&ns_mu);
    ns_obj_t *p = pid_active();
    int init = p && proc_get_pid() == 1;
    if (init) atomic_store(&p->u.pid.init_state, 2);
    pthread_mutex_unlock(&ns_mu);
    if (init) proc_kill_children(SIGKILL);
}

/* ---------- capabilities (kernel/capability.c, security/commoncap.c) ---------- */

#define CAPV1 0x19980330U
#define CAPV2 0x20071026U
#define CAPV3 0x20080522U

static int cap_header(guest_t *g, uint64_t hdr_gva, int32_t *pid, int *words) {
    struct { uint32_t version; int32_t pid; } h;
    if (guest_read(g, hdr_gva, &h, sizeof(h)) < 0) return -LINUX_EFAULT;
    if (h.version == CAPV1) *words = 1;
    else if (h.version == CAPV2 || h.version == CAPV3) *words = 2;
    else {
        uint32_t v = CAPV3;
        if (guest_write(g, hdr_gva, &v, sizeof(v)) < 0) return -LINUX_EFAULT;
        return -LINUX_EINVAL;
    }
    *pid = h.pid;
    return 0;
}

int64_t hl_ns_capget(guest_t *g, uint64_t hdr_gva, uint64_t data_gva) {
    int32_t pid = 0; int words = 0;
    int rc = cap_header(g, hdr_gva, &pid, &words);
    if (!data_gva || rc) return (!data_gva && rc == -LINUX_EINVAL) ? 0 : rc;
    if (pid < 0) return -LINUX_EINVAL;
    int64_t self_tid = current_tid_val();
    int64_t main_tid = proc_get_pid();
    if (pid != 0 && (int64_t)pid != self_tid && (int64_t)pid != main_tid &&
        !thread_tid_alive((int64_t)pid))
        return -LINUX_ESRCH;
    int64_t target_tid = (pid == 0) ? self_tid : (int64_t)pid;
    pthread_mutex_lock(&ns_mu);
    const ns_caps_t *c = caps_for_tid_locked(target_tid, 0);
    uint64_t e = c->eff, p = c->prm, i = c->inh;
    pthread_mutex_unlock(&ns_mu);
    uint32_t d[6] = { (uint32_t)e, (uint32_t)p, (uint32_t)i,
                      (uint32_t)(e >> 32), (uint32_t)(p >> 32), (uint32_t)(i >> 32) };
    if (guest_write(g, data_gva, d, (size_t)words * 12) < 0) return -LINUX_EFAULT;
    return 0;
}

int64_t hl_ns_capset(guest_t *g, uint64_t hdr_gva, uint64_t data_gva) {
    int32_t pid = 0; int words = 0;
    int rc = cap_header(g, hdr_gva, &pid, &words);
    if (rc) return rc;
    int64_t self_tid = current_tid_val();
    int64_t main_tid = proc_get_pid();
    if (pid != 0 && (int64_t)pid != self_tid && (int64_t)pid != main_tid)
        return -LINUX_EPERM;
    int64_t target_tid = (pid == 0) ? self_tid : (int64_t)pid;
    uint32_t d[6] = { 0 };
    if (guest_read(g, data_gva, d, (size_t)words * 12) < 0) return -LINUX_EFAULT;
    uint64_t e = ((uint64_t)d[0] | ((uint64_t)d[3] << 32)) & CAP_FULL;
    uint64_t p = ((uint64_t)d[1] | ((uint64_t)d[4] << 32)) & CAP_FULL;
    uint64_t i = ((uint64_t)d[2] | ((uint64_t)d[5] << 32)) & CAP_FULL;
    pthread_mutex_lock(&ns_mu);
    const ns_caps_t *cur_c = caps_for_tid_locked(target_tid, 0);
    int64_t r = 0;
    int inh_capped = !((cur_c->eff >> HL_CAP_SETPCAP) & 1);
    if (inh_capped && (i & ~(cur_c->inh | cur_c->prm))) r = -LINUX_EPERM;
    else if (i & ~(cur_c->inh | cur_c->bnd)) r = -LINUX_EPERM;
    else if (p & ~cur_c->prm) r = -LINUX_EPERM;
    else if (e & ~p) r = -LINUX_EPERM;
    else {
        ns_caps_t *c = caps_for_tid_locked(target_tid, 1);
        c->eff = e; c->prm = p; c->inh = i;
        c->amb &= p & i;
    }
    pthread_mutex_unlock(&ns_mu);
    return r;
}

#define PR_GET_KEEPCAPS 7
#define PR_SET_KEEPCAPS 8
#define PR_CAPBSET_READ 23
#define PR_CAPBSET_DROP 24
#define PR_GET_SECUREBITS 27
#define PR_SET_SECUREBITS 28
#define PR_CAP_AMBIENT 47

int hl_ns_prctl(int option, uint64_t a2, uint64_t a3, uint64_t a4,
                uint64_t a5, int64_t *result) {
    int64_t r;
    pthread_mutex_lock(&ns_mu);
    switch (option) {
    case PR_GET_KEEPCAPS: {
        const ns_caps_t *c = caps_for_current_locked(0);
        r = (c->keep || (c->secbits & HL_SECBIT_KEEP_CAPS)) ? 1 : 0;
        break;
    }
    case PR_SET_KEEPCAPS:
        if (a2 > 1) {
            r = -LINUX_EINVAL;
        } else {
            const ns_caps_t *ro = caps_for_current_locked(0);
            if (ro->secbits & HL_SECBIT_KEEP_CAPS_LOCKED) {
                r = -LINUX_EPERM;
            } else {
                ns_caps_t *c = caps_for_current_locked(1);
                c->keep = (int)a2;
                if (a2) c->secbits |= HL_SECBIT_KEEP_CAPS;
                else c->secbits &= ~HL_SECBIT_KEEP_CAPS;
                r = 0;
            }
        }
        break;
    case PR_GET_SECUREBITS:
        r = (int64_t)caps_for_current_locked(0)->secbits;
        break;
    case PR_SET_SECUREBITS: {
        const ns_caps_t *ro = caps_for_current_locked(0);
        if ((a2 & ~(uint64_t)HL_SECBITS_VALID) ||
            ((((ro->secbits & HL_SECBITS_ALL_LOCKS) >> 1) & (ro->secbits ^ (uint32_t)a2)) != 0) ||
            ((ro->secbits & HL_SECBITS_ALL_LOCKS & ~(uint32_t)a2) != 0) ||
            (!((ro->eff >> HL_CAP_SETPCAP) & 1) && !hl_container_vcred_active())) {
            r = -LINUX_EPERM;
        } else {
            ns_caps_t *c = caps_for_current_locked(1);
            c->secbits = (uint32_t)a2;
            c->keep = (c->secbits & HL_SECBIT_KEEP_CAPS) ? 1 : 0;
            r = 0;
        }
        break;
    }
    case PR_CAPBSET_READ:
        r = a2 > HL_CAP_LAST_CAP ? -LINUX_EINVAL
            : (int64_t)((caps_for_current_locked(0)->bnd >> a2) & 1);
        break;
    case PR_CAPBSET_DROP:
        if (!((caps_for_current_locked(0)->eff >> HL_CAP_SETPCAP) & 1)) r = -LINUX_EPERM;
        else if (a2 > HL_CAP_LAST_CAP) r = -LINUX_EINVAL;
        else { caps_for_current_locked(1)->bnd &= ~(1ULL << a2); r = 0; }
        break;
    case PR_CAP_AMBIENT:
        if (a2 == 4) { /* CLEAR_ALL */
            if (a3 || a4 || a5) r = -LINUX_EINVAL;
            else { caps_for_current_locked(1)->amb = 0; r = 0; }
        } else if (a4 || a5 || a3 > HL_CAP_LAST_CAP) {
            r = -LINUX_EINVAL;
        } else if (a2 == 1) { /* IS_SET */
            r = (int64_t)((caps_for_current_locked(0)->amb >> a3) & 1);
        } else if (a2 == 2) { /* RAISE */
            uint64_t bit = 1ULL << a3;
            const ns_caps_t *ro = caps_for_current_locked(0);
            if ((ro->secbits & HL_SECBIT_NO_CAP_AMBIENT_RAISE) ||
                !(ro->prm & bit) || !(ro->inh & bit)) r = -LINUX_EPERM;
            else { caps_for_current_locked(1)->amb |= bit; r = 0; }
        } else if (a2 == 3) { /* LOWER */
            caps_for_current_locked(1)->amb &= ~(1ULL << a3); r = 0;
        } else r = -LINUX_EINVAL;
        break;
    default:
        pthread_mutex_unlock(&ns_mu);
        return 0;
    }
    pthread_mutex_unlock(&ns_mu);
    *result = r;
    return 1;
}

/* cap_emulate_setxuid() / cap_task_fix_setuid(), security/commoncap.c. */
void hl_ns_on_uid_change(uint32_t old_euid, uint32_t new_ruid,
                         uint32_t new_euid, uint32_t new_suid) {
    if (!((old_euid == 0 && new_euid != 0) || (old_euid != 0 && new_euid == 0)))
        return;
    pthread_mutex_lock(&ns_mu);
    const ns_caps_t *ro = caps_for_current_locked(0);
    if (ro->secbits & HL_SECBIT_NO_SETUID_FIXUP) {
        pthread_mutex_unlock(&ns_mu);
        return;
    }
    ns_caps_t *c = caps_for_current_locked(1);
    if (old_euid == 0 && new_ruid != 0 && new_euid != 0 && new_suid != 0) {
        c->eff = 0;
        if (!c->keep && !(c->secbits & HL_SECBIT_KEEP_CAPS)) {
            c->prm = 0;
            c->amb = 0;
        }
    } else if (old_euid == 0 && new_euid != 0) {
        c->eff = 0;
    } else if (old_euid != 0 && new_euid == 0) {
        c->eff = c->prm;
    }
    pthread_mutex_unlock(&ns_mu);
}

/* cap_bprm_creds_from_file() without file capabilities or set-id bits:
 * root in the user namespace gets pI|bset (unless SECBIT_NOROOT), everybody
 * else keeps only the ambient set; no_new_privs forbids a gain over the old
 * permitted set. */
void hl_ns_exec_commit(int no_new_privs) {
    pthread_mutex_lock(&ns_mu);
    ns_caps_t c = *caps_for_current_locked(0);
    uint32_t euid = hl_container_vcred_active()
        ? hl_container_geteuid()
        : from_native_at(depth, 0, (uint32_t)geteuid());
    uint64_t old_prm = c.prm;
    if (euid == 0 && !(c.secbits & HL_SECBIT_NOROOT)) {
        c.prm = (c.bnd | c.inh) & CAP_FULL;
        c.amb = 0;
        if (no_new_privs) c.prm &= old_prm;
        c.eff = c.prm;
    } else {
        c.prm = c.amb;
        if (no_new_privs) c.prm &= old_prm;
        c.eff = c.amb & c.prm;
    }
    c.keep = 0;
    c.secbits &= ~HL_SECBIT_KEEP_CAPS;
    caps_reset_table_locked(&c);
    pthread_mutex_unlock(&ns_mu);
}

/* ---------- UTS ---------- */

void hl_ns_uts(char *nodename, char *domainname, size_t len) {
    pthread_mutex_lock(&ns_mu);
    ns_obj_t *u = obj(&cur[NS_UTS]);
    if (u) {
        slock(&u->lock);
        snprintf(nodename, len, "%s", u->u.uts.nodename);
        snprintf(domainname, len, "%s", u->u.uts.domainname);
        sunlock(&u->lock);
    }
    pthread_mutex_unlock(&ns_mu);
}

int64_t hl_ns_sethostname(guest_t *g, uint64_t name_gva, uint64_t len, int domain) {
    pthread_mutex_lock(&ns_mu);
    ns_obj_t *u = obj(&cur[NS_UTS]);
    uint32_t owner = u ? u->owner : ns_init_ids[NS_USER];
    int ok = capable_in_locked(owner, HL_CAP_SYS_ADMIN);
    pthread_mutex_unlock(&ns_mu);
    if (!ok) return -LINUX_EPERM;
    if ((int64_t)len < 0 || len > 64) return -LINUX_EINVAL;
    char tmp[65] = { 0 };
    if (len && guest_read(g, name_gva, tmp, len) < 0) return -LINUX_EFAULT;
    /* Re-acquire ns_mu and re-fetch cur[NS_UTS] so a concurrent unshare(CLONE_NEWUTS)
     * cannot munmap u before we lock and write into it. */
    pthread_mutex_lock(&ns_mu);
    u = obj(&cur[NS_UTS]);
    owner = u ? u->owner : ns_init_ids[NS_USER];
    ok = capable_in_locked(owner, HL_CAP_SYS_ADMIN);
    if (!ok || !u) {
        pthread_mutex_unlock(&ns_mu);
        return -LINUX_EPERM;
    }
    slock(&u->lock);
    memcpy(domain ? u->u.uts.domainname : u->u.uts.nodename, tmp, sizeof(tmp));
    sunlock(&u->lock);
    pthread_mutex_unlock(&ns_mu);
    return 0;
}

/* ---------- groups (kernel/groups.c) ---------- */

int64_t hl_ns_getgroups(guest_t *g, int size, uint64_t list_gva) {
    if (size < 0) return -LINUX_EINVAL;
    gid_t groups[64];
    int n = getgroups(64, groups);
    if (n < 0) return linux_errno();
    if (size == 0) return n;
    if (size < n) return -LINUX_EINVAL;
    uint32_t out[64];
    for (int i = 0; i < n; i++) out[i] = hl_ns_gid_from_native((uint32_t)groups[i]);
    if (n && guest_write(g, list_gva, out, (size_t)n * 4) < 0) return -LINUX_EFAULT;
    return n;
}

/* may_setgroups(): CAP_SETGID in the user namespace, setgroups allowed and
 * a gid_map written. hl cannot change the native group list, and an
 * unprivileged tree never satisfies all three, so Linux answers EPERM too. */
int64_t hl_ns_setgroups(guest_t *g, int size, uint64_t list_gva) {
    (void)g; (void)size; (void)list_gva;
    return -LINUX_EPERM;
}

/* ---------- fs struct ---------- */

int hl_ns_root_kind(void) {
    pthread_rwlock_rdlock(&fs_rwlock);
    int r = (int)atomic_load(&fs->root_kind);
    pthread_rwlock_unlock(&fs_rwlock);
    return r;
}
int hl_ns_path_confined(void) { return hl_ns_root_kind() != HL_NS_ROOT_NONE; }

int hl_ns_in_private_mnt_ns(void) {
    pthread_mutex_lock(&ns_mu);
    int r = (cur[NS_MNT].p != NULL || mnt_ns_private) ? 1 : 0;
    pthread_mutex_unlock(&ns_mu);
    return r;
}

void hl_ns_mark_private_mnt_ns(void) {
    pthread_mutex_lock(&ns_mu);
    mnt_ns_private = 1;
    pthread_mutex_unlock(&ns_mu);
}

void hl_ns_root_copy(char *out, size_t len) {
    pthread_rwlock_rdlock(&fs_rwlock);
    slock(&fs->lock);
    snprintf(out, len, "%s", fs->root);
    sunlock(&fs->lock);
    pthread_rwlock_unlock(&fs_rwlock);
}

int hl_ns_fs_cwd_get(char *out, size_t len) {
    pthread_rwlock_rdlock(&fs_rwlock);
    if (fs_fd < 0) {
        pthread_rwlock_unlock(&fs_rwlock);
        return 0;
    }
    slock(&fs->lock);
    snprintf(out, len, "%s", fs->cwd);
    sunlock(&fs->lock);
    pthread_rwlock_unlock(&fs_rwlock);
    return 1;
}

int hl_ns_fs_cwd_set(const char *cwd) {
    pthread_rwlock_rdlock(&fs_rwlock);
    if (fs_fd < 0) {
        pthread_rwlock_unlock(&fs_rwlock);
        return 0;
    }
    slock(&fs->lock);
    snprintf(fs->cwd, sizeof(fs->cwd), "%s", cwd);
    size_t n = strlen(fs->cwd);
    while (n > 1 && fs->cwd[n - 1] == '/') fs->cwd[--n] = '\0';
    sunlock(&fs->lock);
    pthread_rwlock_unlock(&fs_rwlock);
    return 1;
}

void hl_ns_fs_sync(void) {
    pthread_rwlock_rdlock(&fs_rwlock);
    if (fs_fd < 0) {
        pthread_rwlock_unlock(&fs_rwlock);
        return;
    }
    uint32_t m = atomic_load(&fs->umask);
    pthread_rwlock_unlock(&fs_rwlock);
    if (m != atomic_load(&fs_applied_umask)) {
        umask((mode_t)m);
        atomic_store(&fs_applied_umask, m);
    }
}

int64_t hl_ns_umask(uint32_t mask) {
    mask &= 0777;
    pthread_rwlock_rdlock(&fs_rwlock);
    uint32_t old = atomic_exchange(&fs->umask, mask);
    pthread_rwlock_unlock(&fs_rwlock);
    umask((mode_t)mask);
    atomic_store(&fs_applied_umask, mask);
    return (int64_t)old;
}

/* Move a private fs struct into a shared object (first CLONE_FS). */
static int fs_share_locked(void) {
    if (fs_fd >= 0) return 0;
    char cwd[NS_PATH];
    hl_vfs_cwd_copy(cwd, sizeof(cwd));
    int fd = -1;
    ns_fs_t *s = shared_create(fs_size(), &fd);
    if (!s) return -LINUX_ENOMEM;
    s->magic = HL_NS_FS_MAGIC;
    snprintf(s->cwd, sizeof(s->cwd), "%s", cwd);
    pthread_rwlock_wrlock(&fs_rwlock);
    if (fs_fd >= 0) {
        pthread_rwlock_unlock(&fs_rwlock);
        munmap(s, fs_size());
        close(fd);
        return 0;
    }
    slock(&fs_local.lock);
    atomic_store(&s->umask, atomic_load(&fs_local.umask));
    atomic_store(&s->root_kind, atomic_load(&fs_local.root_kind));
    s->root_owner = fs_local.root_owner;
    atomic_store(&s->root_dead, atomic_load(&fs_local.root_dead));
    snprintf(s->root, sizeof(s->root), "%s", fs_local.root);
    sunlock(&fs_local.lock);
    fs = s; fs_fd = fd;
    pthread_rwlock_unlock(&fs_rwlock);
    return 0;
}

/* unshare(CLONE_FS) / CLONE_NEWNS: continue with a private copy. */
static void fs_unshare_locked(void) {
    char cwd[NS_PATH];
    pthread_rwlock_wrlock(&fs_rwlock);
    if (fs_fd < 0) {
        pthread_rwlock_unlock(&fs_rwlock);
        return;
    }
    slock(&fs->lock);
    atomic_store(&fs_local.umask, atomic_load(&fs->umask));
    atomic_store(&fs_local.root_kind, atomic_load(&fs->root_kind));
    fs_local.root_owner = fs->root_owner;
    atomic_store(&fs_local.root_dead, atomic_load(&fs->root_dead));
    snprintf(fs_local.root, sizeof(fs_local.root), "%s", fs->root);
    snprintf(fs_local.cwd, sizeof(fs_local.cwd), "%s", fs->cwd);
    sunlock(&fs->lock);
    snprintf(cwd, sizeof(cwd), "%s", fs_local.cwd);
    ns_fs_t *old = fs;
    int oldfd = fs_fd;
    fs = &fs_local; fs_fd = -1;
    munmap(old, fs_size());
    close(oldfd);
    pthread_rwlock_unlock(&fs_rwlock);
    hl_vfs_set_cwd(cwd);
}

static int normalize(char *path, size_t len) {
    /* path is absolute; resolves "." and "..", clamping ".." at "/". */
    char tmp[NS_PATH * 2];
    if (snprintf(tmp, sizeof(tmp), "%s", path) >= (int)sizeof(tmp)) return -LINUX_ENAMETOOLONG;
    char *parts[1024]; int n = 0;
    char *save = NULL;
    for (char *t = strtok_r(tmp, "/", &save); t; t = strtok_r(NULL, "/", &save)) {
        if (!strcmp(t, ".")) continue;
        if (!strcmp(t, "..")) { if (n) n--; continue; }
        if (n >= 1024) return -LINUX_ENAMETOOLONG;
        parts[n++] = t;
    }
    size_t off = 0;
    if (!n) { if (len < 2) return -LINUX_ENAMETOOLONG; path[0] = '/'; path[1] = 0; return 0; }
    for (int i = 0; i < n; i++) {
        int w = snprintf(path + off, len - off, "/%s", parts[i]);
        if (w < 0 || (size_t)w >= len - off) return -LINUX_ENAMETOOLONG;
        off += (size_t)w;
    }
    return 0;
}

static int under_root(const char *p, const char *root) {
    size_t rl = strlen(root);
    if (rl == 1 && root[0] == '/') return 1;
    return !strncmp(p, root, rl) && (p[rl] == '\0' || p[rl] == '/');
}

static int root_alive(void) {
    pthread_rwlock_rdlock(&fs_rwlock);
    if (atomic_load(&fs->root_dead)) {
        pthread_rwlock_unlock(&fs_rwlock);
        return 0;
    }
    pid_t owner = (pid_t)fs->root_owner;
    pthread_rwlock_unlock(&fs_rwlock);
    if (owner == getpid() || kill(owner, 0) == 0 || errno == EPERM) return 1;
    pthread_rwlock_rdlock(&fs_rwlock);
    if ((pid_t)fs->root_owner == owner) {
        atomic_store(&fs->root_dead, 1); /* never revived by a reused pid */
    }
    pthread_rwlock_unlock(&fs_rwlock);
    return 0;
}

/* stat("/") on a dead fdinfo root still reports the directory inode. */
int hl_ns_dead_root_stat(const char *path, struct stat *st) {
    if (hl_ns_root_kind() != HL_NS_ROOT_EMPTY || path[0] != '/' || root_alive()) return -2;
    char view[NS_PATH];
    snprintf(view, sizeof(view), "%s", path);
    if (normalize(view, sizeof(view)) || strcmp(view, "/")) return -2;
    memset(st, 0, sizeof(*st));
    st->st_mode = S_IFDIR | 0555;
    st->st_nlink = 2;
    st->st_blksize = 4096;
    return 0;
}

int hl_ns_root_compose(const char *base_dir, const char *path, char *out,
                       size_t len, int *empty) {
    char root[NS_PATH];
    pthread_rwlock_rdlock(&fs_rwlock);
    slock(&fs->lock);
    int kind = (int)atomic_load(&fs->root_kind);
    snprintf(root, sizeof(root), "%s", fs->root);
    sunlock(&fs->lock);
    pthread_rwlock_unlock(&fs_rwlock);
    *empty = 0;
    char view[NS_PATH * 2];
    if (path[0] == '/') {
        snprintf(view, sizeof(view), "%s", path);
    } else if (base_dir && under_root(base_dir, root)) {
        const char *rel = (strlen(root) == 1) ? base_dir : base_dir + strlen(root);
        if (snprintf(view, sizeof(view), "%s/%s", rel, path) >= (int)sizeof(view))
            return -LINUX_ENAMETOOLONG;
    } else {
        /* A cwd outside the root (chroot without chdir) resolves as before
         * and may still walk anywhere, as on Linux. */
        if (!base_dir) return -LINUX_EINVAL;
        if (snprintf(view, sizeof(view), "%s/%s", base_dir, path) >= (int)sizeof(view))
            return -LINUX_ENAMETOOLONG;
        int rc = normalize(view, sizeof(view));
        if (rc) return rc;
        if (snprintf(out, len, "%s", view) >= (int)len) return -LINUX_ENAMETOOLONG;
        return 0;
    }
    if (view[0] != '/') {
        char tmp[NS_PATH * 2];
        snprintf(tmp, sizeof(tmp), "/%s", view);
        snprintf(view, sizeof(view), "%s", tmp);
    }
    int rc = normalize(view, sizeof(view));
    if (rc) return rc;
    if (kind == HL_NS_ROOT_EMPTY) {
        /* /proc/<pid>/fdinfo of the chroot helper. While the helper lives
         * it is a directory we model as empty; once the helper is gone
         * every lookup and open in it fails ESRCH (proc_fd_permission on a
         * dead task), as measured on Linux. */
        if (!root_alive()) return -LINUX_ESRCH;
        if (strcmp(view, "/")) return -LINUX_ENOENT;
        snprintf(out, len, "%s", root);
        *empty = 1;
        return 0;
    }
    int w;
    if (kind == HL_NS_ROOT_NONE || (root[0] == '/' && root[1] == 0))
        w = snprintf(out, len, "%s", view);
    else
        w = snprintf(out, len, "%s%s", root, strcmp(view, "/") ? view : "");
    return (w < 0 || (size_t)w >= len) ? -LINUX_ENAMETOOLONG : 0;
}

void hl_ns_root_view(const char *real, char *out, size_t len) {
    char root[NS_PATH];
    pthread_rwlock_rdlock(&fs_rwlock);
    slock(&fs->lock);
    int kind = (int)atomic_load(&fs->root_kind);
    snprintf(root, sizeof(root), "%s", fs->root);
    sunlock(&fs->lock);
    pthread_rwlock_unlock(&fs_rwlock);
    if (kind == HL_NS_ROOT_NONE) { snprintf(out, len, "%s", real); return; }
    if (under_root(real, root)) {
        const char *rest = real + strlen(root);
        snprintf(out, len, "%s", *rest ? rest : "/");
        return;
    }
    /* d_path() for a directory outside the caller's root. */
    snprintf(out, len, "(unreachable)%s", real);
}

const char *hl_ns_empty_root_host(void) {
    static char dir[NS_PATH];
    static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    pthread_mutex_lock(&mu);
    if (!dir[0]) {
        struct stat st;
        /* macOS ships /var/empty: an empty root-owned 0555 directory. */
        if (!realpath("/var/empty", dir) || stat(dir, &st) || !S_ISDIR(st.st_mode)) {
            const char *base = getenv("TMPDIR");
            if (!base || base[0] != '/') base = "/tmp";
            char tmpl[NS_PATH];
            snprintf(tmpl, sizeof(tmpl), "%s/hl-emptyroot-XXXXXX", base);
            if (mkdtemp(tmpl) && chmod(tmpl, 0555) == 0 && realpath(tmpl, dir)) {}
            else dir[0] = '\0';
        }
    }
    pthread_mutex_unlock(&mu);
    return dir[0] ? dir : NULL;
}

/* Is `p` /proc/self/fdinfo (or the same through our pid)? */
static int is_self_fdinfo(const char *p) {
    if (!strcmp(p, "/proc/self/fdinfo") || !strcmp(p, "/proc/thread-self/fdinfo"))
        return 1;
    char own[64];
    snprintf(own, sizeof(own), "/proc/%lld/fdinfo", (long long)proc_get_pid());
    return !strcmp(p, own);
}

/* chroot(2), fs/open.c: look the directory up, then require
 * CAP_SYS_CHROOT in the caller's user namespace, then set fs->root. */
int64_t hl_ns_chroot(const char *path) {
    if (!path[0]) return -LINUX_ENOENT;
    char abs[NS_PATH];
    int kind;
    if (hl_vfs_mode() != HL_FS_ROOTED) return -2; /* upstream approximation */
    hl_vfs_resolve_t r;
    char cwd[NS_PATH];
    hl_vfs_cwd_copy(cwd, sizeof(cwd));
    char joined[NS_PATH * 2];
    if (path[0] == '/') snprintf(joined, sizeof(joined), "%s", path);
    else snprintf(joined, sizeof(joined), "%s/%s", cwd, path);
    if (normalize(joined, sizeof(joined)) == 0 && !hl_ns_path_confined() &&
        is_self_fdinfo(joined)) {
        if (!hl_ns_empty_root_host()) return -LINUX_ENOMEM;
        snprintf(abs, sizeof(abs), "%s", joined);
        kind = HL_NS_ROOT_EMPTY;
    } else {
        int rc = hl_vfs_resolve_at(LINUX_AT_FDCWD, path, 1, 0, &r);
        if (rc < 0) return rc;
        if (r.mount == NULL) return -LINUX_ENOENT;
        if (!r.is_virtual || !hl_vfs_is_synthetic_dir(r.guest_abs)) {
            struct stat st;
            const char *hp = r.is_virtual ? NULL : r.host_path;
            if (!hp) return -LINUX_ENOENT;
            if (stat(hp, &st) < 0) return linux_errno();
            if (!S_ISDIR(st.st_mode)) return -LINUX_ENOTDIR;
        }
        snprintf(abs, sizeof(abs), "%s", r.guest_abs);
        kind = strcmp(abs, "/") ? HL_NS_ROOT_DIR : HL_NS_ROOT_NONE;
        if (hl_ns_root_kind() == HL_NS_ROOT_EMPTY) kind = HL_NS_ROOT_EMPTY;
    }
    if (!hl_ns_capable(HL_CAP_SYS_CHROOT)) return -LINUX_EPERM;
    pthread_rwlock_rdlock(&fs_rwlock);
    slock(&fs->lock);
    if (kind != HL_NS_ROOT_EMPTY || atomic_load(&fs->root_kind) != HL_NS_ROOT_EMPTY) {
        snprintf(fs->root, sizeof(fs->root), "%s", abs);
        fs->root_owner = (int32_t)getpid();
        atomic_store(&fs->root_dead, 0);
    }
    atomic_store(&fs->root_kind, (uint32_t)kind);
    int shared = (fs_fd >= 0);
    sunlock(&fs->lock);
    pthread_rwlock_unlock(&fs_rwlock);
    if (hl_trace_on(HL_TRACE_FORK))
        hl_trace(HL_TRACE_FORK, "ns chroot root=%s kind=%d shared=%d", abs, kind, shared);
    return 0;
}

/* ---------- namespace creation (kernel/nsproxy.c, user_namespace.c) ---------- */

typedef struct {
    ns_ref_t user;        /* new user namespace (NEWUSER) */
    ns_ref_t ns[NS_NTYPES];
} ns_new_t;

static void new_drop(ns_new_t *n) {
    ref_drop(&n->user, obj_size());
    for (int t = 0; t < NS_NTYPES; t++) ref_drop(&n->ns[t], obj_size());
}

static int userns_disabled_by_env(void) {
    static _Atomic int cached = -1;
    int v = atomic_load_explicit(&cached, memory_order_acquire);
    if (v >= 0) return v;
    const char *env = getenv("HL_MAX_USER_NAMESPACES");
    int disabled = (env && env[0] == '0' && env[1] == '\0') ? 1 : 0;
    atomic_store_explicit(&cached, disabled, memory_order_release);
    return disabled;
}

/* Checks shared by clone and unshare. Called with ns_mu held. */
static int64_t create_checks_locked(uint64_t flags) {
    if (flags & HL_CLONE_NEWUSER) {
        if (userns_disabled_by_env()) return -LINUX_EPERM;
        if (depth >= MAX_DEPTH) return -LINUX_EUSERS;
        /* create_user_ns(): a chrooted process may not, and the creator's
         * ids must be mapped in the parent namespace. */
        pthread_rwlock_rdlock(&fs_rwlock);
        int rk = (int)atomic_load(&fs->root_kind);
        pthread_rwlock_unlock(&fs_rwlock);
        if (rk != HL_NS_ROOT_NONE) return -LINUX_EPERM;
        if (from_native_at(depth, 0, (uint32_t)geteuid()) == UINT32_MAX ||
            from_native_at(depth, 1, (uint32_t)getegid()) == UINT32_MAX)
            return -LINUX_EPERM;
    } else if ((flags & HL_CLONE_NEWNS_ANY) &&
               !((caps_for_current_locked(0)->eff >> HL_CAP_SYS_ADMIN) & 1)) {
        return -LINUX_EPERM;
    }
    if (flags & HL_CLONE_NEWPID) {
        ns_obj_t *p = obj(&pid_children);
        if ((p ? p->u.pid.level : 0) + 1 > MAX_DEPTH) return -LINUX_ENOSPC;
    }
    return 0;
}

static int64_t create_locked(uint64_t flags, ns_new_t *n) {
    n->user = (ns_ref_t)NS_REF_INIT;
    for (int t = 0; t < NS_NTYPES; t++) n->ns[t] = (ns_ref_t)NS_REF_INIT;
    uint32_t owner = user_id();
    if (flags & HL_CLONE_NEWUSER) {
        ns_obj_t *u = obj_create(NS_USER, owner, &n->user);
        if (!u) return -LINUX_ENOMEM;
        ns_obj_t *parent = user_obj();
        u->u.user.level = (uint32_t)depth + 1;
        u->u.user.parent = owner;
        u->u.user.owner_uid = (uint32_t)geteuid();
        u->u.user.owner_gid = (uint32_t)getegid();
        /* create_user_ns(): ns->flags = parent_ns->flags. */
        atomic_store(&u->u.user.setgroups_allowed,
                     parent ? atomic_load(&parent->u.user.setgroups_allowed) : 1);
        owner = u->id;
    }
    for (int t = 1; t < NS_NTYPES; t++) {
        if (!(flags & ns_clone_flag[t])) continue;
        ns_obj_t *o = obj_create(t, owner, &n->ns[t]);
        if (!o) { new_drop(n); return -LINUX_ENOMEM; }
        if (t == NS_PID) {
            ns_obj_t *p = obj(&pid_children);
            o->u.pid.level = (p ? p->u.pid.level : 0) + 1;
        } else if (t == NS_UTS) {
            ns_obj_t *u = obj(&cur[NS_UTS]);
            if (u) {
                slock(&u->lock);
                memcpy(&o->u.uts, &u->u.uts, sizeof(o->u.uts));
                sunlock(&u->lock);
            } else {
                snprintf(o->u.uts.nodename, sizeof(o->u.uts.nodename), "hl");
                snprintf(o->u.uts.domainname, sizeof(o->u.uts.domainname), "(none)");
            }
        }
    }
    return 0;
}

static int dup_ref(const ns_ref_t *r, ns_ref_t *out) {
    *out = (ns_ref_t)NS_REF_INIT;
    if (!r->p) return 0;
    int fd = fcntl(r->fd, F_DUPFD_CLOEXEC, 3);
    if (fd < 0) return -1;
    void *p = shared_attach(fd, obj_size());
    if (!p) { close(fd); return -1; }
    out->p = p; out->fd = fd;
    return 0;
}

int64_t hl_ns_unshare(uint64_t flags) {
    const uint64_t valid = HL_CLONE_THREAD | HL_CLONE_FS | HL_CLONE_NEWNS |
        HL_CLONE_SIGHAND | HL_CLONE_VM | HL_CLONE_FILES | HL_CLONE_SYSVSEM |
        HL_CLONE_NEWUTS | HL_CLONE_NEWIPC | HL_CLONE_NEWNET | HL_CLONE_NEWUSER |
        HL_CLONE_NEWPID | HL_CLONE_NEWCGROUP | HL_CLONE_NEWTIME;
    if (flags & ~valid) return -LINUX_EINVAL;
    /* Built like a kernel without CONFIG_TIME_NS. */
    if (flags & HL_CLONE_NEWTIME) return -LINUX_EINVAL;
    /* check_unshare_flags(): NEWUSER implies THREAD|FS, NEWNS implies FS. */
    if (flags & HL_CLONE_NEWUSER) flags |= HL_CLONE_THREAD | HL_CLONE_FS;
    if (flags & HL_CLONE_NEWNS) flags |= HL_CLONE_FS;
    if ((flags & (HL_CLONE_THREAD | HL_CLONE_SIGHAND | HL_CLONE_VM)) &&
        (thread_active_count() > 1 || thread_count_active_vm_clones() != 0))
        return -LINUX_EINVAL;
    pthread_mutex_lock(&ns_mu);
    int64_t rc = create_checks_locked(flags);
    /* copy_pid_ns(): only from a task whose pid_for_children is active. */
    if (!rc && (flags & HL_CLONE_NEWPID) &&
        ref_id(NS_PID, &pid_children) != ref_id(NS_PID, &cur[NS_PID]))
        rc = -LINUX_EINVAL;
    ns_new_t n;
    if (!rc) rc = create_locked(flags, &n);
    if (rc) { pthread_mutex_unlock(&ns_mu); return rc; }
    if (flags & HL_CLONE_FS) fs_unshare_locked();
    if (n.user.p) {
        users[++depth] = n.user;
        /* set_cred_user_ns(): full capabilities and default securebits in the
         * new namespace (unshare(CLONE_NEWUSER) is single-threaded). */
        ns_caps_t full = { 0 };
        full.eff = full.prm = full.bnd = CAP_FULL;
        caps_reset_table_locked(&full);
    }
    for (int t = 1; t < NS_NTYPES; t++) {
        if (!n.ns[t].p) continue;
        if (t == NS_PID) {
            ref_drop(&pid_children, obj_size());
            pid_children = n.ns[t];
        } else {
            ref_drop(&cur[t], obj_size());
            cur[t] = n.ns[t];
        }
    }
    if (flags & HL_CLONE_NEWNS) mnt_ns_private = 1;
    if (hl_trace_on(HL_TRACE_FORK))
        hl_trace(HL_TRACE_FORK, "ns unshare flags=0x%llx user=%u net=%u ipc=%u pid_for_children=%u",
                 (unsigned long long)flags, user_id(), ref_id(NS_NET, &cur[NS_NET]),
                 ref_id(NS_IPC, &cur[NS_IPC]), ref_id(NS_PID, &pid_children));
    pthread_mutex_unlock(&ns_mu);
    return 0;
}

int64_t hl_ns_clone_check(uint64_t flags, int vm_clone) {
    /* copy_process() */
    if ((flags & (HL_CLONE_NEWNS | HL_CLONE_FS)) == (HL_CLONE_NEWNS | HL_CLONE_FS))
        return -LINUX_EINVAL;
    if ((flags & (HL_CLONE_NEWUSER | HL_CLONE_FS)) == (HL_CLONE_NEWUSER | HL_CLONE_FS))
        return -LINUX_EINVAL;
    if ((flags & HL_CLONE_THREAD) && (flags & (HL_CLONE_NEWUSER | HL_CLONE_NEWPID)))
        return -LINUX_EINVAL;
    pthread_mutex_lock(&ns_mu);
    int64_t rc = 0;
    if ((flags & (HL_CLONE_THREAD | 0x8000ULL /* CLONE_PARENT */)) &&
        ref_id(NS_PID, &pid_children) != ref_id(NS_PID, &cur[NS_PID]))
        rc = -LINUX_EINVAL;
    else if (vm_clone && ((flags & HL_CLONE_NEWNS_ANY) ||
             ref_id(NS_PID, &pid_children) != ref_id(NS_PID, &cur[NS_PID])))
        rc = -LINUX_EINVAL; /* hl: a shared-VM clone shares one host process */
    else if (flags & HL_CLONE_NEWNS_ANY)
        rc = create_checks_locked(flags);
    if (!rc && !vm_clone) {
        /* alloc_pid(): no new members once a namespace's init has exited. */
        ns_obj_t *target = (flags & HL_CLONE_NEWPID) ? NULL : obj(&pid_children);
        if (target && atomic_load(&target->u.pid.init_state) == 2) rc = -LINUX_ENOMEM;
    }
    if (!rc && vm_clone) {
        /* Materialize a dedicated capability slot for the cloning thread and
         * snapshot its caps/securebits into caps_default for the new thread. */
        const ns_caps_t *parent_c = caps_for_current_locked(2);
        caps_default = *parent_c;
    }
    pthread_mutex_unlock(&ns_mu);
    return rc;
}

/* ---------- fork transfer ---------- */

typedef struct {
    uint32_t magic, version;
    int32_t depth;
    int32_t nfds;
    int32_t user_slot[MAX_DEPTH + 1];
    int32_t ns_slot[NS_NTYPES];
    int32_t pidc_slot;
    int32_t fs_slot;
    int64_t pid, ppid;
    uint64_t eff, prm, inh, bnd, amb;
    int32_t keep;
    uint32_t secbits;
    uint32_t root_kind, umask;
    int32_t root_owner;
    uint32_t root_dead;
    uint32_t private_mnt_ns;
    char root[NS_PATH];
} ns_blob_t;

static int io_all(int fd, void *buf, size_t n, int sending) {
    char *p = buf;
    while (n) {
        ssize_t k = sending ? write(fd, p, n) : read(fd, p, n);
        if (k < 0 && errno == EINTR) continue;
        if (k <= 0) return -1;
        p += k; n -= (size_t)k;
    }
    return 0;
}

static int send_rights(int sock, const int *fds, int count) {
    char byte = 'N';
    struct iovec iov = { &byte, 1 };
    char ctl[CMSG_SPACE(sizeof(int) * (MAX_DEPTH + NS_NTYPES + 4))];
    memset(ctl, 0, sizeof(ctl));
    struct msghdr msg = { .msg_iov = &iov, .msg_iovlen = 1 };
    if (count) {
        msg.msg_control = ctl;
        msg.msg_controllen = CMSG_SPACE(sizeof(int) * (size_t)count);
        struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
        c->cmsg_level = SOL_SOCKET; c->cmsg_type = SCM_RIGHTS;
        c->cmsg_len = CMSG_LEN(sizeof(int) * (size_t)count);
        memcpy(CMSG_DATA(c), fds, sizeof(int) * (size_t)count);
    }
    ssize_t r;
    do r = sendmsg(sock, &msg, 0); while (r < 0 && errno == EINTR);
    return r == 1 ? 0 : -1;
}

static int recv_rights(int sock, int *fds, int count) {
    char byte;
    struct iovec iov = { &byte, 1 };
    char ctl[CMSG_SPACE(sizeof(int) * (MAX_DEPTH + NS_NTYPES + 4))];
    struct msghdr msg = { .msg_iov = &iov, .msg_iovlen = 1,
                          .msg_control = ctl, .msg_controllen = sizeof(ctl) };
    ssize_t r;
    do r = recvmsg(sock, &msg, 0); while (r < 0 && errno == EINTR);
    if (r != 1) return -1;
    int got = 0;
    struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
    if (c && c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS)
        got = (int)((c->cmsg_len - CMSG_LEN(0)) / sizeof(int));
    if (got > 0) memcpy(fds, CMSG_DATA(c), sizeof(int) * (size_t)(got < count ? got : count));
    if (got != count) {
        for (int i = 0; i < got && i < count; i++) close(fds[i]);
        return -1;
    }
    return 0;
}

int64_t hl_ns_fork_send(int sock, uint64_t flags, int64_t child_tid) {
    ns_blob_t *b = calloc(1, sizeof(*b));
    if (!b) return -LINUX_ENOMEM;
    int fds[MAX_DEPTH + NS_NTYPES + 4];
    int nfds = 0;
    ns_new_t n;
    pthread_mutex_lock(&ns_mu);
    int64_t rc = 0;
    if (flags & HL_CLONE_NEWNS_ANY) rc = create_locked(flags, &n);
    else {
        n.user = (ns_ref_t)NS_REF_INIT;
        for (int t = 0; t < NS_NTYPES; t++) n.ns[t] = (ns_ref_t)NS_REF_INIT;
    }
    if (!rc && (flags & HL_CLONE_FS)) rc = fs_share_locked();
    if (rc) { pthread_mutex_unlock(&ns_mu); free(b); return rc; }

    b->magic = HL_NS_IPC_MAGIC; b->version = HL_NS_IPC_VERSION;
    b->depth = depth + (n.user.p ? 1 : 0);
    for (int l = 0; l <= MAX_DEPTH; l++) b->user_slot[l] = -1;
    for (int l = 1; l <= depth; l++) { b->user_slot[l] = nfds; fds[nfds++] = users[l].fd; }
    if (n.user.p) { b->user_slot[depth + 1] = nfds; fds[nfds++] = n.user.fd; }
    for (int t = 0; t < NS_NTYPES; t++) {
        b->ns_slot[t] = -1;
        if (t == NS_USER) continue;
        const ns_ref_t *r = n.ns[t].p ? &n.ns[t] : (t == NS_PID ? &pid_children : &cur[t]);
        if (r->p) { b->ns_slot[t] = nfds; fds[nfds++] = r->fd; }
    }
    b->pidc_slot = b->ns_slot[NS_PID]; /* a child starts with for_children == active */

    /* Which pid the child sees: its own number in its active namespace. */
    ns_obj_t *child_pid_ns = n.ns[NS_PID].p ? obj(&n.ns[NS_PID]) : obj(&pid_children);
    if (child_pid_ns == pid_active() ||
        (child_pid_ns && pid_active() && child_pid_ns->id == pid_active()->id)) {
        b->pid = child_tid; b->ppid = proc_get_pid();
    } else {
        b->pid = (int64_t)atomic_fetch_add(&child_pid_ns->u.pid.last_pid, 1) + 1;
        b->ppid = 0;
        if (b->pid == 1) atomic_store(&child_pid_ns->u.pid.init_state, 1);
    }

    if (n.user.p) {
        b->eff = b->prm = b->bnd = CAP_FULL; b->inh = b->amb = 0; b->keep = 0;
        b->secbits = 0;
    } else {
        const ns_caps_t *c = caps_for_current_locked(0);
        b->eff = c->eff; b->prm = c->prm; b->inh = c->inh;
        b->bnd = c->bnd; b->amb = c->amb; b->keep = c->keep;
        b->secbits = c->secbits;
    }
    b->fs_slot = -1;
    pthread_rwlock_rdlock(&fs_rwlock);
    if (flags & HL_CLONE_FS) { b->fs_slot = nfds; fds[nfds++] = fs_fd; }
    slock(&fs->lock);
    b->root_kind = atomic_load(&fs->root_kind);
    b->umask = atomic_load(&fs->umask);
    b->root_owner = fs->root_owner;
    b->root_dead = atomic_load(&fs->root_dead);
    b->private_mnt_ns = (cur[NS_MNT].p != NULL || n.ns[NS_MNT].p != NULL ||
                         mnt_ns_private) ? 1U : 0U;
    snprintf(b->root, sizeof(b->root), "%s", fs->root);
    sunlock(&fs->lock);
    pthread_rwlock_unlock(&fs_rwlock);
    b->nfds = nfds;
    if ((flags & (HL_CLONE_NEWNS_ANY | HL_CLONE_FS)) && hl_trace_on(HL_TRACE_FORK))
        hl_trace(HL_TRACE_FORK, "ns clone flags=0x%llx child=%lld sees pid=%lld user=%u net=%u ipc=%u fs=%s",
                 (unsigned long long)flags, (long long)child_tid, (long long)b->pid,
                 n.user.p ? obj(&n.user)->id : user_id(),
                 n.ns[NS_NET].p ? obj(&n.ns[NS_NET])->id : ref_id(NS_NET, &cur[NS_NET]),
                 n.ns[NS_IPC].p ? obj(&n.ns[NS_IPC])->id : ref_id(NS_IPC, &cur[NS_IPC]),
                 (flags & HL_CLONE_FS) ? "shared" : "copied");
    pthread_mutex_unlock(&ns_mu);

    int failed = io_all(sock, b, sizeof(*b), 1) < 0 || send_rights(sock, fds, nfds) < 0;
    /* The child holds its new namespaces; the parent keeps none of them. */
    new_drop(&n);
    free(b);
    return failed ? -LINUX_ENOMEM : 0;
}

int hl_ns_fork_receive(int sock, int64_t *pid, int64_t *ppid) {
    ns_blob_t *b = calloc(1, sizeof(*b));
    if (!b) return -1;
    int fds[MAX_DEPTH + NS_NTYPES + 4];
    if (io_all(sock, b, sizeof(*b), 0) < 0 || b->magic != HL_NS_IPC_MAGIC ||
        b->version != HL_NS_IPC_VERSION || b->nfds < 0 ||
        b->nfds > MAX_DEPTH + NS_NTYPES + 4 || b->depth < 0 || b->depth > MAX_DEPTH ||
        recv_rights(sock, fds, b->nfds) < 0) {
        free(b); return -1;
    }
    for (int i = 0; i < b->nfds; i++) fds[i] = high_fd(fds[i]);
    hl_ns_init();
    int ok = 1;
    for (int l = 1; l <= b->depth && ok; l++) {
        int s = b->user_slot[l];
        if (s < 0 || s >= b->nfds) { ok = 0; break; }
        users[l].fd = fds[s]; fds[s] = -1;
        users[l].p = shared_attach(users[l].fd, obj_size());
        ok = users[l].p && obj(&users[l])->magic == HL_NS_MAGIC &&
             obj(&users[l])->type == NS_USER;
    }
    depth = b->depth;
    for (int t = 1; t < NS_NTYPES && ok; t++) {
        int s = b->ns_slot[t];
        if (s < 0) continue;
        if (s >= b->nfds || fds[s] < 0) { ok = 0; break; }
        cur[t].fd = fds[s]; fds[s] = -1;
        cur[t].p = shared_attach(cur[t].fd, obj_size());
        ok = cur[t].p && obj(&cur[t])->magic == HL_NS_MAGIC &&
             obj(&cur[t])->type == (uint32_t)t;
    }
    if (ok && cur[NS_PID].p && dup_ref(&cur[NS_PID], &pid_children) < 0) ok = 0;
    mnt_ns_private = (b->private_mnt_ns || cur[NS_MNT].p != NULL) ? 1 : 0;
    ns_caps_t recv_c = { 0 };
    recv_c.eff = b->eff & CAP_FULL; recv_c.prm = b->prm & CAP_FULL;
    recv_c.inh = b->inh & CAP_FULL; recv_c.bnd = b->bnd & CAP_FULL;
    recv_c.amb = b->amb & CAP_FULL; recv_c.keep = b->keep ? 1 : 0;
    recv_c.secbits = b->secbits & HL_SECBITS_VALID;
    caps_reset_table_locked(&recv_c);
    if (ok && b->fs_slot >= 0) {
        if (b->fs_slot >= b->nfds || fds[b->fs_slot] < 0) ok = 0;
        else {
            ns_fs_t *s = shared_attach(fds[b->fs_slot], fs_size());
            if (!s || s->magic != HL_NS_FS_MAGIC) ok = 0;
            else {
                pthread_rwlock_wrlock(&fs_rwlock);
                fs = s; fs_fd = fds[b->fs_slot]; fds[b->fs_slot] = -1;
                pthread_rwlock_unlock(&fs_rwlock);
            }
        }
    } else if (ok) {
        pthread_rwlock_wrlock(&fs_rwlock);
        atomic_store(&fs_local.root_kind, b->root_kind);
        atomic_store(&fs_local.umask, b->umask & 0777);
        fs_local.root_owner = b->root_owner;
        atomic_store(&fs_local.root_dead, b->root_dead);
        snprintf(fs_local.root, sizeof(fs_local.root), "%s", b->root);
        pthread_rwlock_unlock(&fs_rwlock);
    }
    atomic_store(&fs_applied_umask, (uint32_t)-1);
    for (int i = 0; i < b->nfds; i++) if (fds[i] >= 0) close(fds[i]);
    *pid = b->pid; *ppid = b->ppid;
    if (ok && cur[NS_PID].p && b->pid == 1 && !registered_exit) {
        registered_exit = 1;
        atexit(exit_handler);
    }
    free(b);
    return ok ? 0 : -1;
}

/* ---------- /proc/self files ---------- */

/* "/proc/self/X", "/proc/thread-self/X" or "/proc/<own pid>/X" -> "X". */
static const char *proc_self_rest(const char *path) {
    if (!strncmp(path, "/proc/self/", 11)) return path + 11;
    if (!strncmp(path, "/proc/thread-self/", 18)) return path + 18;
    if (!strncmp(path, "/proc/", 6)) {
        char *end;
        long long n = strtoll(path + 6, &end, 10);
        if (end != path + 6 && *end == '/' && n == (long long)proc_get_pid()) return end + 1;
    }
    return NULL;
}

static int ns_link(const char *name, char *buf, size_t len) {
    pthread_mutex_lock(&ns_mu);
    int t = -1, children = 0;
    for (int i = 0; i < NS_NTYPES; i++) if (!strcmp(name, ns_names[i])) t = i;
    if (!strcmp(name, "pid_for_children")) { t = NS_PID; children = 1; }
    if (t < 0) { pthread_mutex_unlock(&ns_mu); return -LINUX_ENOENT; }
    uint32_t id;
    if (t == NS_USER) id = user_id();
    else if (children) {
        ns_obj_t *p = obj(&pid_children);
        /* pidns_for_children_get(): no link until the namespace has init. */
        if (p && p != pid_active() && atomic_load(&p->u.pid.init_state) == 0) {
            pthread_mutex_unlock(&ns_mu);
            return -LINUX_ENOENT;
        }
        id = ref_id(NS_PID, &pid_children);
    } else id = ref_id(t, &cur[t]);
    pthread_mutex_unlock(&ns_mu);
    int n = snprintf(buf, len, "%s:[%u]", ns_names[t], id);
    return n < 0 ? -LINUX_EINVAL : n;
}

int hl_ns_proc_readlink(const char *path, char *buf, size_t bufsiz) {
    const char *rest = proc_self_rest(path);
    if (!rest || strncmp(rest, "ns/", 3)) return -2;
    char link[64];
    int n = ns_link(rest + 3, link, sizeof(link));
    if (n < 0) { errno = n == -LINUX_ENOENT ? ENOENT : EINVAL; return -1; }
    if ((size_t)n > bufsiz) n = (int)bufsiz;
    memcpy(buf, link, (size_t)n);
    return n;
}

int hl_ns_proc_stat(const char *path, int follow, struct stat *st) {
    const char *rest = proc_self_rest(path);
    if (!rest) return -2;
    memset(st, 0, sizeof(*st));
    st->st_uid = geteuid(); st->st_gid = getegid();
    st->st_nlink = 1; st->st_blksize = 4096;
    if (!strcmp(rest, "ns") || !strcmp(rest, "ns/")) {
        st->st_mode = S_IFDIR | 0511; st->st_nlink = 2; return 0;
    }
    if (!strcmp(rest, "fdinfo") || !strcmp(rest, "fdinfo/")) {
        st->st_mode = S_IFDIR | 0500; st->st_nlink = 2; return 0;
    }
    if (!strcmp(rest, "uid_map") || !strcmp(rest, "gid_map") ||
        !strcmp(rest, "setgroups")) {
        st->st_mode = S_IFREG | 0644; return 0;
    }
    if (!strncmp(rest, "ns/", 3)) {
        char link[64];
        int n = ns_link(rest + 3, link, sizeof(link));
        if (n < 0) { errno = ENOENT; return -1; }
        if (!follow) { st->st_mode = S_IFLNK | 0777; st->st_size = n; return 0; }
        /* The nsfs inode the link names. */
        st->st_mode = S_IFREG | 0444;
        st->st_dev = makedev(0, 4);
        st->st_ino = strtoull(strchr(link, '[') + 1, NULL, 10);
        return 0;
    }
    return -2;
}

static int synthetic(const char *data, size_t len) {
    char tmpl[] = "/tmp/hl-proc-XXXXXX";
    int fd = mkstemp(tmpl);
    if (fd < 0) return -1;
    unlink(tmpl);
    if (len && write(fd, data, len) != (ssize_t)len) { close(fd); return -1; }
    lseek(fd, 0, SEEK_SET);
    fcntl(fd, F_SETFD, FD_CLOEXEC);
    return fd;
}

enum { MAP_UID, MAP_GID, MAP_SETGROUPS };
typedef struct { int which; int sysadmin; uint64_t pos; } map_file_t;

static size_t map_text(int which, char *buf, size_t len) {
    size_t off = 0;
    pthread_mutex_lock(&ns_mu);
    ns_obj_t *u = user_obj();
    if (which == MAP_SETGROUPS) {
        int allowed = u ? (int)atomic_load(&u->u.user.setgroups_allowed) : 1;
        off = (size_t)snprintf(buf, len, "%s\n", allowed ? "allow" : "deny");
    } else if (!u) {
        off = (size_t)snprintf(buf, len, "%10u %10u %10u\n", 0U, 0U, UINT32_MAX);
    } else {
        int gid = which == MAP_GID;
        uint32_t n = atomic_load(gid ? &u->u.user.ngid : &u->u.user.nuid);
        const ns_extent_t *e = gid ? u->u.user.gid : u->u.user.uid;
        for (uint32_t i = 0; i < n && i < MAX_EXTENTS && off < len; i++)
            off += (size_t)snprintf(buf + off, len - off, "%10u %10u %10u\n",
                                    e[i].first, e[i].lower, e[i].count);
    }
    pthread_mutex_unlock(&ns_mu);
    return off < len ? off : len;
}

static const char *skip_spaces(const char *p) {
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\v' || *p == '\f' || *p == '\r') p++;
    return p;
}
static int is_space(char c) { return c && strchr(" \t\n\v\f\r", c); }

/* map_write() + new_idmap_permitted(), kernel/user_namespace.c. */
static int64_t map_write(map_file_t *f, const char *kbuf) {
    int gid = f->which == MAP_GID;
    ns_extent_t ext[MAX_EXTENTS];
    uint32_t n = 0;
    char work[4096];
    snprintf(work, sizeof(work), "%s", kbuf);
    pthread_mutex_lock(&ns_mu);
    ns_obj_t *u = user_obj();
    int64_t rc = -LINUX_EPERM;
    if (u) slock(&u->lock);
    /* Only one successful write; the initial maps are always set. */
    if (!u || atomic_load(gid ? &u->u.user.ngid : &u->u.user.nuid)) goto out;
    if (!f->sysadmin) goto out;
    rc = -LINUX_EINVAL;
    for (char *pos = work, *next; pos; pos = next) {
        next = strchr(pos, '\n');
        if (next) { *next++ = '\0'; if (!*next) next = NULL; }
        const char *p = skip_spaces(pos);
        char *end;
        unsigned long first = strtoul(p, &end, 10);
        if (!is_space(*end)) goto out;
        p = skip_spaces(end);
        unsigned long lower = strtoul(p, &end, 10);
        if (!is_space(*end)) goto out;
        p = skip_spaces(end);
        unsigned long count = strtoul(p, &end, 10);
        if (*end && !is_space(*end)) goto out;
        if (*skip_spaces(end)) goto out;
        if (first > UINT32_MAX || lower > UINT32_MAX || count > UINT32_MAX) goto out;
        if (first == UINT32_MAX || lower == UINT32_MAX) goto out;
        if ((uint32_t)(first + count) <= (uint32_t)first) goto out;
        if ((uint32_t)(lower + count) <= (uint32_t)lower) goto out;
        for (uint32_t i = 0; i < n && i < MAX_EXTENTS; i++) {
            if (first < (uint64_t)ext[i].first + ext[i].count && ext[i].first < first + count) goto out;
            if (lower < (uint64_t)ext[i].lower + ext[i].count && ext[i].lower < lower + count) goto out;
        }
        /* More extents than we store are never permitted for an
         * unprivileged writer; keep parsing so syntax errors still win. */
        if (n < MAX_EXTENTS)
            ext[n] = (ns_extent_t){ (uint32_t)first, (uint32_t)lower, (uint32_t)count };
        n++;
    }
    if (n == 0) goto out;
    rc = -LINUX_EPERM;
    /* Unprivileged: exactly the writer's own id, count 1, and for gid_map
     * setgroups must already be denied. Privileged writers would need
     * CAP_SET[UG]ID in the parent namespace, which no hl process holds. */
    if (n != 1 || ext[0].count != 1 || u->u.user.owner_uid != (uint32_t)geteuid()) goto out;
    {
        uint32_t want = gid ? (uint32_t)getegid() : (uint32_t)geteuid();
        if (to_native_at(depth - 1, gid, ext[0].lower) != want) goto out;
        if (gid && atomic_load(&u->u.user.setgroups_allowed)) goto out;
    }
    if (gid) { u->u.user.gid[0] = ext[0]; atomic_store_explicit(&u->u.user.ngid, 1, memory_order_release); }
    else { u->u.user.uid[0] = ext[0]; atomic_store_explicit(&u->u.user.nuid, 1, memory_order_release); }
    rc = 0;
out:
    if (u) sunlock(&u->lock);
    pthread_mutex_unlock(&ns_mu);
    if (hl_trace_on(HL_TRACE_FORK))
        hl_trace(HL_TRACE_FORK, "ns %s write rc=%lld", gid ? "gid_map" : "uid_map", (long long)rc);
    return rc;
}

/* proc_setgroups_write(). */
static int64_t setgroups_write(const char *kbuf) {
    const char *p = kbuf;
    int allow;
    if (!strncmp(p, "allow", 5)) { allow = 1; p += 5; }
    else if (!strncmp(p, "deny", 4)) { allow = 0; p += 4; }
    else return -LINUX_EINVAL;
    if (*skip_spaces(p)) return -LINUX_EINVAL;
    pthread_mutex_lock(&ns_mu);
    ns_obj_t *u = user_obj();
    int64_t rc = -LINUX_EPERM;
    if (u) {
        slock(&u->lock);
        if (allow) rc = atomic_load(&u->u.user.setgroups_allowed) ? 0 : -LINUX_EPERM;
        else if (!atomic_load(&u->u.user.ngid)) {
            atomic_store(&u->u.user.setgroups_allowed, 0);
            rc = 0;
        }
        sunlock(&u->lock);
    }
    pthread_mutex_unlock(&ns_mu);
    return rc;
}

static int64_t map_file_write(hl_open_file_t *of, int host_fd, guest_t *g,
                              uint64_t buf_gva, uint64_t count) {
    (void)host_fd;
    map_file_t *f = of->state;
    if ((atomic_load(&of->status_flags) & 3) == 0) return -LINUX_EBADF; /* O_RDONLY */
    char kbuf[4096];
    if (f->which == MAP_SETGROUPS) {
        if (f->pos != 0 || count >= 8) return -LINUX_EINVAL;
    } else if (f->pos != 0 || count >= sizeof(kbuf)) {
        return -LINUX_EINVAL;
    }
    if (count && guest_read(g, buf_gva, kbuf, count) < 0) return -LINUX_EFAULT;
    kbuf[count] = '\0';
    int64_t rc = f->which == MAP_SETGROUPS ? setgroups_write(kbuf) : map_write(f, kbuf);
    if (rc < 0) return rc;
    f->pos += count;
    return (int64_t)count;
}

static void map_file_destroy(hl_open_file_t *of) {
    if (of && of->state) {
        free(of->state);
        of->state = NULL;
    }
    if (hl_fd_ops_host_file.destroy) hl_fd_ops_host_file.destroy(of);
}

static hl_fd_ops_t map_file_ops;
static pthread_once_t map_file_ops_once = PTHREAD_ONCE_INIT;

static void map_file_ops_init(void) {
    map_file_ops = hl_fd_ops_host_file;
    map_file_ops.write = map_file_write;
    map_file_ops.destroy = map_file_destroy;
}

int64_t hl_ns_proc_open(const char *path, int linux_flags) {
    const char *rest = proc_self_rest(path);
    if (!rest) return INT64_MIN;
    if (!strncmp(rest, "ns/", 3)) {
        char link[64];
        if (ns_link(rest + 3, link, sizeof(link)) < 0) return -LINUX_ENOENT;
        /* nsfs descriptors and setns() are not provided. */
        return -LINUX_EACCES;
    }
    int which;
    if (!strcmp(rest, "uid_map")) which = MAP_UID;
    else if (!strcmp(rest, "gid_map")) which = MAP_GID;
    else if (!strcmp(rest, "setgroups")) which = MAP_SETGROUPS;
    else return INT64_MIN;
    int writing = (linux_flags & 3) != 0;
    pthread_mutex_lock(&ns_mu);
    /* file_ns_capable(file, ns, CAP_SYS_ADMIN) on the opener's creds. */
    int sysadmin = (int)((caps_for_current_locked(0)->eff >> HL_CAP_SYS_ADMIN) & 1);
    pthread_mutex_unlock(&ns_mu);
    /* proc_setgroups_open(): writing requires CAP_SYS_ADMIN at open. */
    if (which == MAP_SETGROUPS && writing && !sysadmin) return -LINUX_EACCES;
    char text[512];
    size_t len = map_text(which, text, sizeof(text));
    int host = synthetic(text, len);
    if (host < 0) return linux_errno();
    host = high_fd(host);
    if (host < 0) return -LINUX_EMFILE;
    map_file_t *f = calloc(1, sizeof(*f));
    if (!f) { close(host); return -LINUX_ENOMEM; }
    f->which = which; f->sysadmin = sysadmin;
    pthread_once(&map_file_ops_once, map_file_ops_init);
    hl_open_file_t *of = hl_open_file_create(FD_REGULAR, &map_file_ops,
        (uint32_t)(linux_flags & ~LINUX_O_CLOEXEC), f);
    if (!of) { free(f); close(host); return -LINUX_ENOMEM; }
    int gfd = hl_fd_install(of, host, (linux_flags & LINUX_O_CLOEXEC) ? LINUX_O_CLOEXEC : 0);
    if (gfd < 0) return -LINUX_EMFILE;
    fd_table[gfd].linux_flags = linux_flags;
    return gfd;
}

int hl_ns_status_lines(char *buf, size_t len) {
    if (!buf || len == 0) return 0;
    pthread_mutex_lock(&ns_mu);
    const ns_caps_t *c = caps_for_current_locked(0);
    int n = snprintf(buf, len,
        "CapInh:\t%016llx\nCapPrm:\t%016llx\nCapEff:\t%016llx\n"
        "CapBnd:\t%016llx\nCapAmb:\t%016llx\n",
        (unsigned long long)c->inh, (unsigned long long)c->prm,
        (unsigned long long)c->eff, (unsigned long long)c->bnd,
        (unsigned long long)c->amb);
    pthread_mutex_unlock(&ns_mu);
    if (n < 0) {
        buf[0] = '\0';
        return 0;
    }
    if ((size_t)n >= len) return (int)(len - 1);
    return n;
}

/* ---------- network namespaces ---------- */

int hl_ns_net_isolated(void) {
    pthread_mutex_lock(&ns_mu);
    int r = cur[NS_NET].p != NULL;
    pthread_mutex_unlock(&ns_mu);
    return r;
}

const char *hl_ns_net_suffix(void) {
    static _Thread_local char s[32];
    pthread_mutex_lock(&ns_mu);
    if (cur[NS_NET].p) snprintf(s, sizeof(s), "-net%u", obj(&cur[NS_NET])->id);
    else s[0] = '\0';
    pthread_mutex_unlock(&ns_mu);
    return s;
}

/* A fresh network namespace has only "lo", and it is down: no address is
 * configured and no route exists (loopback_net_init). Measured on Linux 6.18
 * in `unshare -rn` (net.ipv4.ip_nonlocal_bind=0), and following the kernel:
 *  - IPv4 bind() of any address succeeds: with no local table,
 *    __inet_dev_addr_type() reports RTN_BROADCAST, which inet_bind accepts;
 *  - IPv6 bind() succeeds only for :: and v4-mapped addresses, others fail
 *    EADDRNOTAVAIL (ipv6_chk_addr finds no address);
 *  - connect()/sendto() find no route: ENETUNREACH for IPv4 and v4-mapped
 *    destinations, EADDRNOTAVAIL for IPv6 ones (source selection fails
 *    first in ip6_dst_lookup_tail).
 * The native socket is never bound, listened or connected, so nothing in an
 * isolated namespace reaches the host network. */
static int v4_mapped(const uint8_t *a) {
    static const uint8_t prefix[12] = { 0,0,0,0,0,0,0,0,0,0,0xff,0xff };
    return !memcmp(a, prefix, sizeof(prefix));
}

int hl_ns_net_gate(int op, int family, const void *linux_sa, uint32_t len) {
    if (family != LINUX_AF_INET && family != LINUX_AF_INET6) return 0;
    if (!hl_ns_net_isolated()) return 0;
    const uint8_t *sa = linux_sa;
    if (family == LINUX_AF_INET) {
        if (len < 16) return -LINUX_EINVAL;
        return op == 0 ? 1 : -LINUX_ENETUNREACH;
    }
    if (len < 24) return -LINUX_EINVAL;
    static const uint8_t any6[16];
    if (op == 0)
        return (!memcmp(sa + 8, any6, 16) || v4_mapped(sa + 8)) ? 1 : -LINUX_EADDRNOTAVAIL;
    return v4_mapped(sa + 8) ? -LINUX_ENETUNREACH : -LINUX_EADDRNOTAVAIL;
}

/* ---------- IPC namespaces (ipc/shm.c keys are per ipc_namespace) ---------- */

int hl_ns_shmget(int64_t key, size_t size, int host_flags, int64_t *result) {
    pthread_mutex_lock(&ns_mu);
    ns_obj_t *o = obj(&cur[NS_IPC]);
    if (!o) { pthread_mutex_unlock(&ns_mu); return 0; }
    slock(&o->lock);
    int64_t r = 0;
    int slot = -1, free_slot = -1;
    for (int i = 0; i < SHM_KEYS; i++) {
        if (!o->u.ipc.used[i]) { if (free_slot < 0) free_slot = i; continue; }
        struct shmid_ds ds;
        if (shmctl(o->u.ipc.shmid[i], IPC_STAT, &ds) != 0) {
            o->u.ipc.used[i] = 0;              /* destroyed segment */
            if (free_slot < 0) free_slot = i;
            continue;
        }
        if (key != 0 && o->u.ipc.key[i] == (int32_t)key) slot = i;
    }
    if (slot >= 0) {
        struct shmid_ds ds;
        if ((host_flags & IPC_CREAT) && (host_flags & IPC_EXCL)) r = -LINUX_EEXIST;
        else if (shmctl(o->u.ipc.shmid[slot], IPC_STAT, &ds) != 0) r = -LINUX_EIDRM;
        else if (size > ds.shm_segsz) r = -LINUX_EINVAL;
        else r = o->u.ipc.shmid[slot];
    } else if (key != 0 && !(host_flags & IPC_CREAT)) {
        r = -LINUX_ENOENT;
    } else if (free_slot < 0) {
        r = -LINUX_ENOSPC;
    } else {
        int id = shmget(IPC_PRIVATE, size, (host_flags & 0777) | IPC_CREAT);
        if (id < 0) r = linux_errno();
        else {
            o->u.ipc.used[free_slot] = 1;
            o->u.ipc.key[free_slot] = (int32_t)key;
            o->u.ipc.shmid[free_slot] = id;
            r = id;
        }
    }
    sunlock(&o->lock);
    pthread_mutex_unlock(&ns_mu);
    *result = r;
    return 1;
}

int hl_ns_shm_visible(int shmid) {
    pthread_mutex_lock(&ns_mu);
    ns_obj_t *o = obj(&cur[NS_IPC]);
    int r = 0;
    if (o) {
        r = -LINUX_EINVAL;
        slock(&o->lock);
        for (int i = 0; i < SHM_KEYS; i++)
            if (o->u.ipc.used[i] && o->u.ipc.shmid[i] == shmid) r = 0;
        sunlock(&o->lock);
    }
    pthread_mutex_unlock(&ns_mu);
    return r;
}

/* IPC_RMID: the key is released at once; attached users keep the id. */
void hl_ns_shm_removed(int shmid) {
    pthread_mutex_lock(&ns_mu);
    ns_obj_t *o = obj(&cur[NS_IPC]);
    if (o) {
        slock(&o->lock);
        for (int i = 0; i < SHM_KEYS; i++)
            if (o->u.ipc.used[i] && o->u.ipc.shmid[i] == shmid) o->u.ipc.key[i] = 0;
        sunlock(&o->lock);
    }
    pthread_mutex_unlock(&ns_mu);
}
