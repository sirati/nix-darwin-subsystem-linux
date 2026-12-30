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
#include <limits.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/shm.h>
#include <sys/socket.h>
#include <sys/stat.h>

#define HL_NS_MAGIC     0x484c4e53U /* "HLNS" */
#define HL_NS_STORE_MAGIC 0x484c5354U /* "HLST" */
#define HL_NS_MNT_VFS_MAGIC 0x484c4d56U /* "HLMV" */
#define HL_NS_FS_MAGIC  0x484c4653U /* "HLFS" */
#define HL_NS_IPC_MAGIC 0x484c4e58U /* "HLNX": fork blob */
#define HL_NS_IPC_VERSION 5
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
    _Atomic uint32_t refs;
    int owner_slot, pid_parent;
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

typedef struct { ns_obj_t *p; } ns_ref_t;
#define NS_REF_INIT { NULL }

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

typedef struct {
    int64_t tid;
    int in_use;
    ns_ref_t net;
} ns_net_slot_t;

typedef struct {
    int64_t tid;
    int in_use;
    ns_ref_t mnt;
    hl_vfs_t *vfs;
} ns_mnt_slot_t;

static pthread_mutex_t ns_mu = PTHREAD_MUTEX_INITIALIZER;
static ns_ref_t users[MAX_DEPTH + 1];   /* [1..depth]; level 0 is initial */
static int depth;
static ns_ref_t cur[NS_NTYPES];         /* NS_USER slot unused */
static ns_ref_t pid_children;
static int mnt_ns_private;
static int mnt_ns_save_pending;
/* Per-thread network namespace overrides keyed by guest_tid.
 * While single-threaded (net_slot_hi == 0), cur[NS_NET] is used directly.
 * In multi-threaded processes (e.g. Go podman's netns.NewNS() and Rust
 * netavark's setns worker thread), unshare(CLONE_NEWNET) and
 * setns(fd, CLONE_NEWNET) update only the calling thread's net_slots entry
 * so sibling threads (including the main thread spawning netavark) remain
 * in their own network namespace (matching Linux per-task nsproxy->net_ns). */
static ns_net_slot_t net_slots[NS_CAP_SLOTS];
static int net_slot_hi;
/* Per-thread mount namespace overrides keyed by guest_tid (used by
 * setns(fd, CLONE_NEWNS) and multi-threaded unshare(CLONE_NEWNS), e.g.
 * Go podman cp's joinMountAndExec, so sibling threads keep their host
 * mount table and restoring the initial mount namespace restores g_vfs). */
static ns_mnt_slot_t mnt_slots[NS_CAP_SLOTS];
static int mnt_slot_hi;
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
static _Atomic int64_t published_pid;

static size_t fs_size(void) { return (sizeof(ns_fs_t) + 16383) & ~(size_t)16383; }

static void slock(_Atomic uint32_t *l) {
    while (atomic_exchange_explicit(l, 1, memory_order_acquire)) sched_yield();
}
static void sunlock(_Atomic uint32_t *l) {
    atomic_store_explicit(l, 0, memory_order_release);
}

static ns_obj_t *obj(const ns_ref_t *r) { return r->p; }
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
        /* A newly created shm object is already zero-filled. */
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

/* A fork family shares one private, unlinked arena. Only slot numbers cross
 * fork IPC. No guest descriptor ever exposes the writable backing file.
 * Initial slots are immortal. Dynamic slots pin their owner and PID parent. */
#define NS_SLOTS 2048
#define NS_TASKS 4096
#define NS_BINDS 256
#define NS_THREAD_NETS 256
#define NS_PROC_FDS 512
typedef struct {
    pid_t host;
    int64_t pid, outer;
    int outer_ns;
    int slot[NS_NTYPES + 1]; /* last slot is pid_for_children */
} ns_task_t;
typedef struct {
    pid_t host;
    int64_t pid, outer, tid;
    int net_slot;
    uint32_t net_id;
} ns_thread_net_t;
typedef struct {
    pid_t host;
    int64_t pid, outer;
    int outer_ns;
    int pid_slot;
    int gfd;
    int ns_slot;
    uint32_t ns_id;
} ns_proc_fd_t;
typedef struct { int mnt, target; char path[NS_PATH]; } ns_bind_t;
typedef struct {
    uint32_t magic;
    uint32_t store_size;
    uint64_t session_dev;
    uint64_t session_ino;
    _Atomic uint32_t lock;
    uint32_t next;
    _Atomic unsigned nbinds;
    ns_task_t tasks[NS_TASKS];
    ns_bind_t binds[NS_BINDS];
    ns_thread_net_t thread_nets[NS_THREAD_NETS];
    ns_proc_fd_t proc_fds[NS_PROC_FDS];
    ns_obj_t objects[NS_SLOTS];
} ns_store_t;
static ns_store_t *store;
static int store_fd = -1;
/* Host exit can bypass the normal descriptor close sweep. Count open file
 * descriptions locally so inherited arena slots are released on exit. */
static _Atomic unsigned open_refs[NS_SLOTS];
static _Atomic unsigned local_ns_fd_count;
static int64_t outer_pid;
static int outer_pid_ns = NS_PID;
static ns_task_t *own_task;

static int slot_of(const ns_obj_t *o) { return (int)(o - store->objects); }
static int slot(int t, const ns_ref_t *r) { return r->p ? slot_of(obj(r)) : t; }
static int64_t current_tid_val(void);
static const ns_ref_t *net_ref_for_tid_locked(int64_t tid) {
    if (tid > 0 && net_slot_hi > 0) {
        for (int i = 0; i < net_slot_hi; i++) {
            if (net_slots[i].in_use && net_slots[i].tid == tid)
                return &net_slots[i].net;
        }
    }
    return &cur[NS_NET];
}
static const ns_ref_t *net_ref_for_current_locked(void) {
    return net_ref_for_tid_locked(current_tid_val());
}
static int net_slot_for_tid_locked(int64_t tid) {
    return slot(NS_NET, net_ref_for_tid_locked(tid));
}
static const ns_ref_t *mnt_ref_for_tid_locked(int64_t tid) {
    if (tid > 0 && mnt_slot_hi > 0) {
        for (int i = 0; i < mnt_slot_hi; i++) {
            if (mnt_slots[i].in_use && mnt_slots[i].tid == tid)
                return &mnt_slots[i].mnt;
        }
    }
    return &cur[NS_MNT];
}
static const ns_ref_t *mnt_ref_for_current_locked(void) {
    return mnt_ref_for_tid_locked(current_tid_val());
}
static int mnt_slot_for_tid_locked(int64_t tid) {
    return slot(NS_MNT, mnt_ref_for_tid_locked(tid));
}
static int active(int t) {
    if (t == NS_USER) return slot(t, &users[depth]);
    if (t == NS_NET) return net_slot_for_tid_locked(proc_get_pid());
    if (t == NS_MNT) return mnt_slot_for_tid_locked(proc_get_pid());
    return slot(t, &cur[t]);
}
static ns_obj_t *retain(int s) {
    ns_obj_t *o = &store->objects[s];
    if (s >= NS_NTYPES) atomic_fetch_add(&o->refs, 1);
    return o;
}
/* Caller holds store->lock so obj_create() cannot recycle slot s concurrently. */
static ns_obj_t *try_retain_slot_checked(int s, int expected_type, uint32_t expected_id) {
    if (!store || s < 0 || s >= NS_SLOTS) return NULL;
    ns_obj_t *o = &store->objects[s];
    if (s < NS_NTYPES) {
        if (expected_type >= 0 && s != expected_type) return NULL;
        if (expected_id != 0 && o->id != expected_id) return NULL;
        return o;
    }
    uint32_t r = atomic_load_explicit(&o->refs, memory_order_acquire);
    if (r == 0) return NULL;
    if (o->magic != HL_NS_MAGIC) return NULL;
    if (expected_type >= 0 && o->type != (uint32_t)expected_type) return NULL;
    if (expected_id != 0 && o->id != expected_id) return NULL;
    while (r > 0) {
        if (atomic_compare_exchange_weak_explicit(
                &o->refs, &r, r + 1,
                memory_order_acq_rel, memory_order_acquire))
            return o;
    }
    return NULL;
}
static void release(ns_obj_t *o);
static void mnt_vfs_unlink_id(uint32_t mnt_id) {
    if (mnt_id < 4026532000U) return;
    const char *sock = getenv("HL_CONTAINER_SOCKET");
    if (!sock || sock[0] != '/') return;
    char path[NS_PATH];
    int n = snprintf(path, sizeof(path), "%s.mnt.%u", sock, mnt_id);
    if (n > 0 && (size_t)n < sizeof(path))
        (void)unlink(path);
}

static void drop_mount(ns_obj_t *o) {
    int targets[NS_BINDS], n = 0;
    uint32_t mnt_id = o->id;
    slock(&store->lock);
    if (atomic_fetch_sub(&o->refs, 1) != 1) {
        sunlock(&store->lock);
        return;
    }
    int owner = o->owner_slot;
    for (int i = 0; i < NS_BINDS; i++) {
        ns_bind_t *b = &store->binds[i];
        if (b->path[0] && b->mnt == slot_of(o)) {
            targets[n++] = b->target;
            b->path[0] = 0;
        }
    }
    store->nbinds -= n;
    sunlock(&store->lock);
    mnt_vfs_unlink_id(mnt_id);
    for (int i = 0; i < n; i++) release(&store->objects[targets[i]]);
    release(&store->objects[owner]);
}
static void release(ns_obj_t *o) {
    if (!o || slot_of(o) < NS_NTYPES) return;
    if (o->type == NS_MNT) { drop_mount(o); return; }
    /* Snapshot the edges before dropping the last reference allows reuse. */
    int owner = o->owner_slot, parent = o->pid_parent;
    if (atomic_fetch_sub(&o->refs, 1) != 1) return;
    release(&store->objects[owner]);
    if (parent) release(&store->objects[parent]);
}
static void ref_drop(ns_ref_t *r) {
    release(obj(r));
    r->p = NULL;
}
static ns_ref_t pin(int s) {
    return (ns_ref_t){ s < NS_NTYPES ? NULL : retain(s) };
}
/* A new mount namespace starts with a private copy of the parent's binds. */
static int copy_binds(int from, int to) {
    unsigned need = 0;
    for (int i = 0; i < NS_BINDS; i++)
        if (store->binds[i].path[0] && store->binds[i].mnt == from) need++;
    if (need > NS_BINDS - store->nbinds) return -1;
    int j = 0;
    for (int i = 0; i < NS_BINDS; i++) {
        ns_bind_t *b = &store->binds[i];
        if (!b->path[0] || b->mnt != from) continue;
        while (j < NS_BINDS && store->binds[j].path[0]) j++;
        if (j == NS_BINDS) return -1;
        store->binds[j] = *b;
        store->binds[j].mnt = to;
        retain(b->target);
        store->nbinds++;
    }
    return 0;
}
static ns_obj_t *obj_create(int type, int owner, ns_ref_t *out) {
    if (!store) return NULL;
    slock(&store->lock);
    ns_obj_t *o = NULL;
    for (int i = NS_NTYPES; i < NS_SLOTS; i++) {
        ns_obj_t *candidate = &store->objects[i];
        if (atomic_load(&candidate->refs)) continue;
        if (type == NS_MNT && copy_binds(active(NS_MNT), i) < 0) break;
        o = candidate;
        memset(o, 0, sizeof(*o));
        atomic_store(&o->refs, 1);
        o->magic = HL_NS_MAGIC;
        o->type = type;
        o->id = store->next++;
        if (store->next < 4026532000U) store->next = 4026532000U;
        o->owner_slot = owner;
        o->owner = retain(owner)->id;
        if (type == NS_PID) {
            o->pid_parent = slot(NS_PID, &pid_children);
            retain(o->pid_parent);
        }
        out->p = o;
        break;
    }
    sunlock(&store->lock);
    return o;
}

/* Publish/clear per-thread netns overrides in the shared store so child
 * processes (e.g. netavark) can open /proc/<pid>/task/<tid>/ns/net.
 * Caller holds ns_mu and store->lock. */
static void publish_thread_net_store_locked(int64_t pid, int64_t tid, int net_slot) {
    if (!store || tid <= 0 || net_slot < 0 || net_slot >= NS_SLOTS) return;
    pid_t me = getpid();
    uint32_t net_id = store->objects[net_slot].id;
    int free_idx = -1;
    for (int i = 0; i < NS_THREAD_NETS; i++) {
        ns_thread_net_t *e = &store->thread_nets[i];
        if (e->host == me && e->tid == tid) {
            e->pid = pid;
            e->outer = outer_pid;
            e->net_slot = net_slot;
            e->net_id = net_id;
            return;
        }
        if (free_idx < 0 && (!e->host || (kill(e->host, 0) < 0 && errno == ESRCH)))
            free_idx = i;
    }
    if (free_idx >= 0) {
        ns_thread_net_t *e = &store->thread_nets[free_idx];
        e->host = me;
        e->pid = pid;
        e->outer = outer_pid;
        e->tid = tid;
        e->net_slot = net_slot;
        e->net_id = net_id;
    }
}

static void unpublish_thread_net_store_locked(int64_t tid) {
    if (!store || tid <= 0) return;
    pid_t me = getpid();
    for (int i = 0; i < NS_THREAD_NETS; i++) {
        ns_thread_net_t *e = &store->thread_nets[i];
        if (e->host == me && e->tid == tid) {
            e->host = 0;
            e->tid = 0;
            e->net_slot = NS_NET;
            e->net_id = 0;
        }
    }
}

static void unpublish_all_thread_nets_store_locked(void) {
    if (!store) return;
    pid_t me = getpid();
    for (int i = 0; i < NS_THREAD_NETS; i++) {
        ns_thread_net_t *e = &store->thread_nets[i];
        if (e->host == me) {
            e->host = 0;
            e->tid = 0;
            e->net_slot = NS_NET;
            e->net_id = 0;
        }
    }
}

/* Publish/clear open ns_ops descriptors in the shared store so child
 * processes (e.g. Buildah -> netavark passing /proc/<buildah_pid>/fd/<N>)
 * can open, stat, readlink, and setns() cross-PID namespace fds.
 * Caller holds ns_mu and store->lock. */
static void publish_proc_fd_store_locked(int64_t pid, int gfd, int ns_slot) {
    if (!store || gfd < 0 || gfd >= FD_TABLE_SIZE ||
        ns_slot < 0 || ns_slot >= NS_SLOTS)
        return;
    pid_t me = getpid();
    int pid_slot = active(NS_PID);
    uint32_t ns_id = store->objects[ns_slot].id;
    int free_idx = -1;
    for (int i = 0; i < NS_PROC_FDS; i++) {
        ns_proc_fd_t *e = &store->proc_fds[i];
        if (e->host == me && e->gfd == gfd) {
            e->pid = pid;
            e->outer = outer_pid;
            e->outer_ns = outer_pid_ns;
            e->pid_slot = pid_slot;
            e->ns_slot = ns_slot;
            e->ns_id = ns_id;
            return;
        }
        if (free_idx < 0 && (!e->host || (kill(e->host, 0) < 0 && errno == ESRCH)))
            free_idx = i;
    }
    if (free_idx >= 0) {
        ns_proc_fd_t *e = &store->proc_fds[free_idx];
        e->host = me;
        e->pid = pid;
        e->outer = outer_pid;
        e->outer_ns = outer_pid_ns;
        e->pid_slot = pid_slot;
        e->gfd = gfd;
        e->ns_slot = ns_slot;
        e->ns_id = ns_id;
        atomic_fetch_add_explicit(&local_ns_fd_count, 1, memory_order_release);
    }
}

static void unpublish_proc_fd_store_locked(int gfd) {
    if (!store || gfd < 0) return;
    pid_t me = getpid();
    for (int i = 0; i < NS_PROC_FDS; i++) {
        ns_proc_fd_t *e = &store->proc_fds[i];
        if (e->host == me && e->gfd == gfd) {
            e->host = 0;
            e->gfd = -1;
            e->ns_slot = 0;
            e->ns_id = 0;
            unsigned cur_n = atomic_load_explicit(&local_ns_fd_count, memory_order_relaxed);
            if (cur_n > 0)
                atomic_fetch_sub_explicit(&local_ns_fd_count, 1, memory_order_release);
        }
    }
}

static void unpublish_all_proc_fds_store_locked(void) {
    if (!store) return;
    pid_t me = getpid();
    for (int i = 0; i < NS_PROC_FDS; i++) {
        ns_proc_fd_t *e = &store->proc_fds[i];
        if (e->host == me) {
            e->host = 0;
            e->gfd = -1;
            e->ns_slot = 0;
            e->ns_id = 0;
        }
    }
    atomic_store_explicit(&local_ns_fd_count, 0, memory_order_release);
}

/* Called with ns_mu held. Readers pin the target before leaving store->lock.
 * Publish before releasing any reference from the previous snapshot. */
static void publish(int64_t pid) {
    if (!store) return;
    slock(&store->lock);
    if (!own_task) {
        for (int i = 0; i < NS_TASKS; i++) {
            ns_task_t *p = &store->tasks[i];
            if (!p->host || (kill(p->host, 0) < 0 && errno == ESRCH)) {
                own_task = p;
                break;
            }
        }
    }
    if (own_task) {
        published_pid = pid;
        own_task->host = getpid();
        own_task->pid = pid;
        own_task->outer = outer_pid;
        own_task->outer_ns = outer_pid_ns;
        for (int t = 0; t < NS_NTYPES; t++) own_task->slot[t] = active(t);
        own_task->slot[NS_NTYPES] = slot(NS_PID, &pid_children);
    }
    for (int i = 0; i < net_slot_hi; i++) {
        if (net_slots[i].in_use)
            publish_thread_net_store_locked(pid, net_slots[i].tid,
                                            slot(NS_NET, &net_slots[i].net));
    }
    if (atomic_load_explicit(&local_ns_fd_count, memory_order_relaxed) > 0) {
        pid_t me = getpid();
        int pid_slot = active(NS_PID);
        for (int i = 0; i < NS_PROC_FDS; i++) {
            ns_proc_fd_t *e = &store->proc_fds[i];
            if (e->host == me) {
                e->pid = pid;
                e->outer = outer_pid;
                e->outer_ns = outer_pid_ns;
                e->pid_slot = pid_slot;
            }
        }
    }
    sunlock(&store->lock);
}
static void store_init_contents(ns_store_t *s, uint64_t sdev, uint64_t sino) {
    memset(s, 0, sizeof(*s));
    s->magic = HL_NS_STORE_MAGIC;
    s->store_size = (uint32_t)sizeof(*s);
    s->session_dev = sdev;
    s->session_ino = sino;
    s->next = 4026532000U + arc4random_uniform(200000000U);
    for (int t = 0; t < NS_NTYPES; t++) {
        ns_obj_t *o = &s->objects[t];
        o->magic = HL_NS_MAGIC;
        o->type = t;
        o->id = ns_init_ids[t];
        o->owner = ns_init_ids[NS_USER];
        o->owner_slot = NS_USER;
    }
    snprintf(s->objects[NS_UTS].u.uts.domainname,
             sizeof(s->objects[NS_UTS].u.uts.domainname), "(none)");
}

static int ns_sidecar_fd_valid(int fd, struct stat *st_out);

static void store_init(void) {
    const char *sock = getenv("HL_CONTAINER_SOCKET");
    if (sock && sock[0] == '/') {
        struct stat sst;
        char spath[NS_PATH];
        int sn = snprintf(spath, sizeof(spath), "%s.hlns", sock);
        if (sn > 0 && (size_t)sn < sizeof(spath) && stat(sock, &sst) == 0) {
            int fd = open(spath, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
            if (fd >= 0) {
                fd = high_fd(fd);
                if (fd >= 0) {
                    (void)fcntl(fd, F_SETFD, FD_CLOEXEC);
                    if (flock(fd, LOCK_EX) == 0) {
                        struct stat st;
                        int ok = (ns_sidecar_fd_valid(fd, &st) == 0);
                        if (ok && (size_t)st.st_size < sizeof(*store))
                            ok = (ftruncate(fd, (off_t)sizeof(*store)) == 0);
                        if (ok) {
                            ns_store_t *p = mmap(NULL, sizeof(*store),
                                                 PROT_READ | PROT_WRITE,
                                                 MAP_SHARED, fd, 0);
                            if (p != MAP_FAILED) {
                                if (p->magic != HL_NS_STORE_MAGIC ||
                                    p->store_size != (uint32_t)sizeof(*store) ||
                                    p->session_dev != (uint64_t)sst.st_dev ||
                                    p->session_ino != (uint64_t)sst.st_ino ||
                                    p->objects[NS_USER].magic != HL_NS_MAGIC) {
                                    store_init_contents(p, (uint64_t)sst.st_dev,
                                                        (uint64_t)sst.st_ino);
                                    char init_mnt_path[NS_PATH];
                                    int imp = snprintf(init_mnt_path, sizeof(init_mnt_path),
                                                       "%s.mnt.%u", sock, ns_init_ids[NS_MNT]);
                                    if (imp > 0 && (size_t)imp < sizeof(init_mnt_path))
                                        (void)unlink(init_mnt_path);
                                }
                                store = p;
                                store_fd = fd;
                                (void)flock(fd, LOCK_UN);
                                return;
                            }
                        }
                        (void)flock(fd, LOCK_UN);
                    }
                    close(fd);
                }
            }
        }
    }
    store = shared_create(sizeof(*store), &store_fd);
    if (!store) return;
    store_init_contents(store, 0, 0);
}

void hl_ns_republish_pid(int64_t pid) {
    pthread_mutex_lock(&ns_mu);
    publish(pid);
    pthread_mutex_unlock(&ns_mu);
}

/* ---------- Sidecar .hlns and .mnt.<id> validation helpers ---------- */
static int ns_sidecar_fd_valid(int fd, struct stat *st_out) {
    struct stat st;
    if (fd < 0 || fstat(fd, &st) < 0) return -1;
    if (!S_ISREG(st.st_mode) || st.st_uid != geteuid() || (st.st_mode & 0077) != 0)
        return -1;
    if (st_out) *st_out = st;
    return 0;
}

static int ns_path_has_dotdot_or_ctrl(const char *p) {
    if (!p) return 1;
    for (const unsigned char *s = (const unsigned char *)p; *s; s++) {
        if (*s < 0x20U || *s == 0x7fU) return 1;
    }
    const char *s = p;
    while (*s) {
        while (*s == '/') s++;
        if (!*s) break;
        const char *seg = s;
        while (*s && *s != '/') s++;
        if ((size_t)(s - seg) == 2 && seg[0] == '.' && seg[1] == '.')
            return 1;
    }
    return 0;
}

static int ns_is_forbidden_host_bind_path(const char *path) {
    if (!path || path[0] != '/') return 1;
    size_t len = strlen(path);
    while (len > 1 && path[len - 1] == '/') len--;
    if (len == 1 && path[0] == '/') return 1;

    static const char *const forbidden[] = {
        "/etc",
        "/private/etc",
        "/root",
        "/boot",
        "/proc",
        "/sys",
        "/dev",
        "/sbin",
        "/usr/sbin",
        "/System",
        "/Library",
        "/private/var/db",
    };
    for (size_t i = 0; i < sizeof(forbidden) / sizeof(forbidden[0]); i++) {
        size_t flen = strlen(forbidden[i]);
        if (len >= flen && memcmp(path, forbidden[i], flen) == 0 &&
            (len == flen || path[flen] == '/')) {
            return 1;
        }
    }
    return 0;
}

static int ns_canonicalize_with_ancestors(const char *path, char *out, size_t out_sz) {
    if (!path || path[0] != '/' || !out || out_sz == 0) return -1;
    if (ns_path_has_dotdot_or_ctrl(path)) return -1;

    char canon[PATH_MAX > HL_VFS_PATH_MAX ? PATH_MAX : HL_VFS_PATH_MAX];
    if (realpath(path, canon) != NULL) {
        size_t clen = strlen(canon);
        if (clen >= out_sz) return -1;
        memcpy(out, canon, clen + 1);
        return 0;
    }

    size_t plen = strlen(path);
    if (plen >= sizeof(canon)) return -1;
    char prefix[HL_VFS_PATH_MAX];
    if (plen >= sizeof(prefix)) return -1;
    memcpy(prefix, path, plen + 1);

    size_t cut = plen;
    while (cut > 1) {
        while (cut > 1 && prefix[cut - 1] == '/') cut--;
        size_t next_cut = cut;
        while (next_cut > 0 && prefix[next_cut - 1] != '/') next_cut--;
        if (next_cut == 0) break;
        size_t anc_len = (next_cut > 1) ? (next_cut - 1) : 1;
        char saved_ch = prefix[anc_len];
        prefix[anc_len] = '\0';
        if (realpath(prefix, canon) != NULL) {
            prefix[anc_len] = saved_ch;
            /* Reject dangling symlink at the first non-existent component. */
            const char *rest = path + ((anc_len == 1) ? 0 : anc_len);
            const char *comp_start = rest;
            while (*comp_start == '/') comp_start++;
            const char *comp_end = comp_start;
            while (*comp_end && *comp_end != '/') comp_end++;
            if (comp_end > comp_start) {
                char probe[HL_VFS_PATH_MAX];
                size_t clen = strlen(canon);
                int pn = (clen == 1 && canon[0] == '/')
                    ? snprintf(probe, sizeof(probe), "/%.*s",
                               (int)(comp_end - comp_start), comp_start)
                    : snprintf(probe, sizeof(probe), "%s/%.*s", canon,
                               (int)(comp_end - comp_start), comp_start);
                struct stat lst;
                if (pn > 0 && (size_t)pn < sizeof(probe) &&
                    lstat(probe, &lst) == 0 && S_ISLNK(lst.st_mode)) {
                    return -1;
                }
            }
            size_t clen = strlen(canon);
            int n = (clen == 1 && canon[0] == '/')
                ? snprintf(out, out_sz, "%s", rest[0] == '/' ? rest : "/")
                : snprintf(out, out_sz, "%s%s", canon, rest);
            if (n <= 0 || (size_t)n >= out_sz) return -1;
            return 0;
        }
        prefix[anc_len] = saved_ch;
        cut = anc_len;
    }
    return -1;
}

static int ns_path_within_root(const char *candidate, const char *root) {
    if (!candidate || candidate[0] != '/' || !root || root[0] != '/') return 0;
    size_t clen = strlen(candidate);
    while (clen > 1 && candidate[clen - 1] == '/') clen--;
    size_t rlen = strlen(root);
    while (rlen > 1 && root[rlen - 1] == '/') rlen--;
    if (rlen <= 1) return 0; /* Never allow "/" as a bind root. */
    if (clen < rlen) return 0;
    if (memcmp(candidate, root, rlen) != 0) return 0;
    return (clen == rlen || candidate[rlen] == '/') ? 1 : 0;
}

static int ns_path_within_root_canon(const char *eff, const char *raw_root) {
    if (!raw_root || raw_root[0] != '/') return 0;
    if (ns_path_has_dotdot_or_ctrl(raw_root)) return 0;
    char canon_root[HL_VFS_PATH_MAX];
    const char *root = raw_root;
    if (ns_canonicalize_with_ancestors(raw_root, canon_root, sizeof(canon_root)) == 0) {
        root = canon_root;
    }
    if (ns_is_forbidden_host_bind_path(root)) return 0;
    return ns_path_within_root(eff, root);
}

static int validate_loaded_mount_host_path(const char *host_path, uint32_t flags,
                                           const char *sock_path,
                                           const hl_mount_t *cur_mounts,
                                           int cur_nmounts) {
    if (!host_path) return -1;
    if ((flags & HL_MOUNT_VIRTUAL) != 0 && host_path[0] == '\0')
        return 0;
    if (host_path[0] != '/' || ns_path_has_dotdot_or_ctrl(host_path))
        return -1;
    if (ns_is_forbidden_host_bind_path(host_path))
        return -1;

    char eff[HL_VFS_PATH_MAX];
    if (ns_canonicalize_with_ancestors(host_path, eff, sizeof(eff)) < 0)
        return -1;
    if (ns_path_has_dotdot_or_ctrl(eff) || ns_is_forbidden_host_bind_path(eff))
        return -1;

    if (ns_path_within_root_canon(eff, "/nix/store"))
        return 0;

    if (sock_path && sock_path[0] == '/') {
        const char *slash = strrchr(sock_path, '/');
        if (slash && slash > sock_path) {
            size_t dlen = (size_t)(slash - sock_path);
            while (dlen > 1 && sock_path[dlen - 1] == '/') dlen--;
            char backing_root[HL_VFS_PATH_MAX];
            int bn = snprintf(backing_root, sizeof(backing_root),
                              "%.*s/.hl-backing", (int)dlen, sock_path);
            if (bn > 0 && (size_t)bn < sizeof(backing_root) &&
                ns_path_within_root_canon(eff, backing_root)) {
                return 0;
            }
        }
    }

    static const char *const env_roots[] = {
        "HL_ROOTFS",
        "HL_WORK_DIR",
        "HL_PODMAN_STORAGE",
    };
    for (size_t i = 0; i < sizeof(env_roots) / sizeof(env_roots[0]); i++) {
        const char *v = getenv(env_roots[i]);
        if (v && v[0] == '/' && ns_path_within_root_canon(eff, v))
            return 0;
    }

    const char *allowed = getenv("HL_ALLOWED_BIND_ROOTS");
    if (allowed && allowed[0]) {
        const char *p = allowed;
        while (*p) {
            const char *colon = strchr(p, ':');
            size_t len = colon ? (size_t)(colon - p) : strlen(p);
            if (len > 0 && len < HL_VFS_PATH_MAX && p[0] == '/') {
                char root_buf[HL_VFS_PATH_MAX];
                memcpy(root_buf, p, len);
                root_buf[len] = '\0';
                if (ns_path_within_root_canon(eff, root_buf))
                    return 0;
            }
            if (!colon) break;
            p = colon + 1;
        }
    }

    if (cur_mounts && cur_nmounts > 0) {
        for (int i = 0; i < cur_nmounts; i++) {
            const hl_mount_t *cm = &cur_mounts[i];
            if ((cm->flags & HL_MOUNT_VIRTUAL) != 0) continue;
            if (cm->host_path[0] != '/') continue;
            if (ns_path_within_root_canon(eff, cm->host_path))
                return 0;
        }
    }

    return -1;
}
/* ---------- End sidecar .hlns and .mnt.<id> validation helpers ---------- */

/* ---------- Sidecar .mnt.<id> VFS + overlay persistence ---------- */
typedef struct {
    uint32_t magic;
    int32_t  nmounts;
    int32_t  pivoted;
    int32_t  mode;
    uint64_t next_mount_id;
    int32_t  noverlays;
    uint32_t _pad;
    char     cwd[HL_VFS_PATH_MAX];
} hl_mnt_vfs_hdr_t;

static int write_all_fd(int fd, const void *buf, size_t len) {
    const uint8_t *p = buf;
    while (len > 0) {
        ssize_t w = write(fd, p, len);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) return -1;
        p += (size_t)w;
        len -= (size_t)w;
    }
    return 0;
}

static int read_all_fd(int fd, void *buf, size_t len) {
    uint8_t *p = buf;
    while (len > 0) {
        ssize_t r = read(fd, p, len);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) return -1;
        p += (size_t)r;
        len -= (size_t)r;
    }
    return 0;
}

static int validate_loaded_overlay_record(const hl_overlay_record_t *ov,
                                          const char *sock_path,
                                          const hl_mount_t *cur_mounts,
                                          int cur_nmounts) {
    if (!ov) return -1;
    if (ov->active != 1 || (ov->ro != 0 && ov->ro != 1)) return -1;
    if (memchr(ov->dst_key, '\0', sizeof(ov->dst_key)) == NULL ||
        ov->dst_key[0] != '/' ||
        ns_path_has_dotdot_or_ctrl(ov->dst_key))
        return -1;
    if (memchr(ov->merged_dir, '\0', sizeof(ov->merged_dir)) == NULL ||
        ov->merged_dir[0] != '/' ||
        ns_path_has_dotdot_or_ctrl(ov->merged_dir) ||
        validate_loaded_mount_host_path(ov->merged_dir, 0, sock_path,
                                        cur_mounts, cur_nmounts) != 0)
        return -1;
    if (memchr(ov->upper_host, '\0', sizeof(ov->upper_host)) == NULL)
        return -1;
    if (ov->upper_host[0] != '\0') {
        if (ov->upper_host[0] != '/' ||
            ns_path_has_dotdot_or_ctrl(ov->upper_host) ||
            validate_loaded_mount_host_path(ov->upper_host, 0, sock_path,
                                            cur_mounts, cur_nmounts) != 0)
            return -1;
    }
    return 0;
}

static int mnt_vfs_write_sidecar_file(const char *sock, uint32_t mnt_id,
                                      const hl_vfs_t *snap,
                                      const hl_overlay_record_t *overlays,
                                      int noverlays) {
    if (!sock || sock[0] != '/' || !snap) return -1;
    if (snap->nmounts < 0 || snap->nmounts > HL_VFS_MAX_MOUNTS) return -1;
    if (noverlays < 0 || noverlays > HL_OVERLAY_MAX_MOUNTS) return -1;
    if (noverlays > 0 && !overlays) return -1;

    static _Atomic uint64_t mnt_save_seq;
    uint64_t seq = atomic_fetch_add_explicit(&mnt_save_seq, 1, memory_order_relaxed);
    char path[HL_VFS_PATH_MAX], tmp[HL_VFS_PATH_MAX];
    int pn = snprintf(path, sizeof(path), "%s.mnt.%u", sock, mnt_id);
    int tn = snprintf(tmp, sizeof(tmp), "%s.mnt.%u.tmp.%d.%llu",
                      sock, mnt_id, (int)getpid(), (unsigned long long)seq);
    if (pn <= 0 || (size_t)pn >= sizeof(path) || tn <= 0 || (size_t)tn >= sizeof(tmp))
        return -1;

    hl_mnt_vfs_hdr_t hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic = HL_NS_MNT_VFS_MAGIC;
    hdr.nmounts = snap->nmounts;
    hdr.pivoted = snap->pivoted;
    hdr.mode = (int32_t)snap->mode;
    hdr.next_mount_id = snap->next_mount_id;
    hdr.noverlays = noverlays;
    snprintf(hdr.cwd, sizeof(hdr.cwd), "%s", snap->cwd);

    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return -1;
    size_t mbytes = (size_t)snap->nmounts * sizeof(snap->mounts[0]);
    size_t obytes = (size_t)noverlays * sizeof(hl_overlay_record_t);
    int ok = (write_all_fd(fd, &hdr, sizeof(hdr)) == 0) &&
             (mbytes == 0 || write_all_fd(fd, snap->mounts, mbytes) == 0) &&
             (obytes == 0 || write_all_fd(fd, overlays, obytes) == 0);
    close(fd);
    if (ok) {
        if (rename(tmp, path) != 0) {
            (void)unlink(tmp);
            return -1;
        }
        return 0;
    }
    (void)unlink(tmp);
    return -1;
}

static int mnt_vfs_read_sidecar_file(const char *sock, uint32_t mnt_id,
                                     const hl_vfs_t *cur_snap,
                                     hl_vfs_t *dst_vfs,
                                     hl_overlay_record_t *dst_overlays,
                                     int max_overlays,
                                     int *noverlays_out) {
    if (!sock || sock[0] != '/' || !cur_snap) return -1;
    char path[HL_VFS_PATH_MAX];
    int pn = snprintf(path, sizeof(path), "%s.mnt.%u", sock, mnt_id);
    if (pn <= 0 || (size_t)pn >= sizeof(path)) return -1;

    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -1;

    struct stat st;
    if (ns_sidecar_fd_valid(fd, &st) != 0) {
        close(fd);
        return -1;
    }

    hl_mnt_vfs_hdr_t hdr;
    if (read_all_fd(fd, &hdr, sizeof(hdr)) != 0 ||
        hdr.magic != HL_NS_MNT_VFS_MAGIC ||
        hdr.nmounts < 0 || hdr.nmounts > HL_VFS_MAX_MOUNTS ||
        hdr.noverlays < 0 || hdr.noverlays > HL_OVERLAY_MAX_MOUNTS) {
        close(fd);
        return -1;
    }
    size_t mbytes = (size_t)hdr.nmounts * sizeof(hl_mount_t);
    size_t obytes = (size_t)hdr.noverlays * sizeof(hl_overlay_record_t);
    if (st.st_size < 0 ||
        (uint64_t)st.st_size != (uint64_t)sizeof(hdr) + (uint64_t)mbytes + (uint64_t)obytes) {
        close(fd);
        return -1;
    }

    hl_vfs_t *snap = calloc(1, sizeof(*snap));
    hl_overlay_record_t *ovs = (hdr.noverlays > 0)
        ? calloc((size_t)hdr.noverlays, sizeof(*ovs)) : NULL;
    if (!snap || (hdr.noverlays > 0 && !ovs)) {
        free(snap);
        free(ovs);
        close(fd);
        return -1;
    }
    *snap = *cur_snap;
    snap->mode = (hl_fs_mode_t)hdr.mode;
    snap->nmounts = hdr.nmounts;
    snap->pivoted = hdr.pivoted;
    snap->next_mount_id = hdr.next_mount_id;
    int cwd_ok = (memchr(hdr.cwd, '\0', sizeof(hdr.cwd)) != NULL && hdr.cwd[0] == '/' &&
                  !ns_path_has_dotdot_or_ctrl(hdr.cwd));
    snprintf(snap->cwd, sizeof(snap->cwd), "%s", cwd_ok ? hdr.cwd : "/");
    int ok = (mbytes == 0 || read_all_fd(fd, snap->mounts, mbytes) == 0) &&
             (obytes == 0 || read_all_fd(fd, ovs, obytes) == 0);
    close(fd);
    if (ok) {
        for (int i = 0; i < snap->nmounts; i++) {
            hl_mount_t *m = &snap->mounts[i];
            if (memchr(m->guest_prefix, '\0', sizeof(m->guest_prefix)) == NULL ||
                m->guest_prefix[0] != '/' ||
                ns_path_has_dotdot_or_ctrl(m->guest_prefix) ||
                memchr(m->host_path, '\0', sizeof(m->host_path)) == NULL ||
                validate_loaded_mount_host_path(m->host_path, m->flags, sock,
                                                cur_snap->mounts, cur_snap->nmounts) != 0) {
                ok = 0;
                break;
            }
            m->guest_len = strlen(m->guest_prefix);
        }
    }
    if (ok) {
        for (int i = 0; i < hdr.noverlays; i++) {
            if (validate_loaded_overlay_record(&ovs[i], sock,
                                               cur_snap->mounts, cur_snap->nmounts) != 0) {
                ok = 0;
                break;
            }
        }
    }
    if (ok) {
        if (dst_vfs) {
            hl_vfs_rebase_mount_ids(snap);
            *dst_vfs = *snap;
        }
        if (dst_overlays && noverlays_out) {
            int copy_n = hdr.noverlays;
            if (copy_n > max_overlays) copy_n = max_overlays;
            if (copy_n > 0)
                memcpy(dst_overlays, ovs, (size_t)copy_n * sizeof(*ovs));
            *noverlays_out = copy_n;
        } else if (noverlays_out) {
            *noverlays_out = hdr.noverlays;
        }
    }
    free(snap);
    free(ovs);
    return ok ? 0 : -1;
}
/* ---------- End sidecar .mnt.<id> VFS + overlay persistence ---------- */

static int mnt_id_persistable(uint32_t mnt_id) {
    return mnt_id == ns_init_ids[NS_MNT] || mnt_id >= 4026532000U;
}

uint32_t hl_ns_active_mnt_id(void) {
    pthread_mutex_lock(&ns_mu);
    const ns_ref_t *mref = mnt_ref_for_current_locked();
    uint32_t id = ref_id(NS_MNT, mref);
    pthread_mutex_unlock(&ns_mu);
    return id;
}

void hl_ns_save_mnt_vfs(void) {
    if (hl_vfs_mode() != HL_FS_ROOTED) return;
    const char *sock = getenv("HL_CONTAINER_SOCKET");
    if (!sock || sock[0] != '/') return;
    uint32_t mnt_id = hl_ns_active_mnt_id();
    if (!mnt_id_persistable(mnt_id)) return;

    hl_vfs_t *snap = malloc(sizeof(*snap));
    hl_overlay_record_t *ovs = calloc(HL_OVERLAY_MAX_MOUNTS, sizeof(*ovs));
    if (!snap || !ovs) {
        free(snap);
        free(ovs);
        return;
    }
    hl_vfs_fork_export(snap);
    int noverlays = hl_container_overlay_export(ovs, HL_OVERLAY_MAX_MOUNTS);
    (void)mnt_vfs_write_sidecar_file(sock, mnt_id, snap, ovs, noverlays);
    free(snap);
    free(ovs);
}

static int hl_ns_load_mnt_vfs_into(uint32_t mnt_id, hl_vfs_t *dst, int merge_overlays) {
    if (!dst || !mnt_id_persistable(mnt_id) || hl_vfs_mode() != HL_FS_ROOTED) return -1;
    const char *sock = getenv("HL_CONTAINER_SOCKET");
    if (!sock || sock[0] != '/') return -1;

    hl_vfs_t *cur_snap = calloc(1, sizeof(*cur_snap));
    hl_overlay_record_t *ovs = calloc(HL_OVERLAY_MAX_MOUNTS, sizeof(*ovs));
    if (!cur_snap || !ovs) {
        free(cur_snap);
        free(ovs);
        return -1;
    }
    hl_vfs_fork_export(cur_snap);
    int noverlays = 0;
    int rc = mnt_vfs_read_sidecar_file(sock, mnt_id, cur_snap, dst,
                                       ovs, HL_OVERLAY_MAX_MOUNTS, &noverlays);
    if (rc == 0)
        hl_container_overlay_import(ovs, noverlays, merge_overlays ? 0 : 1);
    free(cur_snap);
    free(ovs);
    return rc;
}

int hl_ns_restore_mnt_overlays(void) {
    if (hl_vfs_mode() != HL_FS_ROOTED) return -1;
    const char *sock = getenv("HL_CONTAINER_SOCKET");
    if (!sock || sock[0] != '/') return -1;
    uint32_t mnt_id = hl_ns_active_mnt_id();
    if (!mnt_id_persistable(mnt_id)) return -1;

    hl_vfs_t *cur_snap = calloc(1, sizeof(*cur_snap));
    hl_overlay_record_t *ovs = calloc(HL_OVERLAY_MAX_MOUNTS, sizeof(*ovs));
    if (!cur_snap || !ovs) {
        free(cur_snap);
        free(ovs);
        return -1;
    }
    hl_vfs_fork_export(cur_snap);
    int noverlays = 0;
    int rc = mnt_vfs_read_sidecar_file(sock, mnt_id, cur_snap, NULL,
                                       ovs, HL_OVERLAY_MAX_MOUNTS, &noverlays);
    if (rc == 0)
        hl_container_overlay_import(ovs, noverlays, 1);
    free(cur_snap);
    free(ovs);
    return rc;
}

void hl_ns_post_fork_sync(void) {
    if (mnt_ns_save_pending) {
        mnt_ns_save_pending = 0;
        hl_ns_save_mnt_vfs();
    } else if (!hl_container_overlay_has_active()) {
        (void)hl_ns_restore_mnt_overlays();
    }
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
static uint32_t base_euid(void) {
    return hl_container_vcred_active() ? hl_container_geteuid() : (uint32_t)geteuid();
}
static uint32_t base_egid(void) {
    return hl_container_vcred_active() ? hl_container_getegid() : (uint32_t)getegid();
}
uint32_t hl_ns_uid(void) { return hl_ns_uid_from_native(base_euid()); }
uint32_t hl_ns_gid(void) { return hl_ns_gid_from_native(base_egid()); }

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

static ns_ref_t *net_ref_mut_for_tid_locked(int64_t tid) {
    if (tid <= 0 || (thread_active_count() <= 1 && net_slot_hi == 0))
        return &cur[NS_NET];
    int free_idx = -1;
    for (int i = 0; i < net_slot_hi; i++) {
        if (net_slots[i].in_use) {
            if (net_slots[i].tid == tid)
                return &net_slots[i].net;
        } else if (free_idx < 0) {
            free_idx = i;
        }
    }
    if (free_idx < 0) {
        if (net_slot_hi < NS_CAP_SLOTS) {
            free_idx = net_slot_hi++;
        } else {
            int64_t main_tid = proc_get_pid();
            for (int i = 0; i < NS_CAP_SLOTS; i++) {
                if (net_slots[i].in_use &&
                    net_slots[i].tid != tid &&
                    net_slots[i].tid != main_tid &&
                    !thread_tid_alive(net_slots[i].tid)) {
                    int64_t dead_tid = net_slots[i].tid;
                    if (store) {
                        slock(&store->lock);
                        unpublish_thread_net_store_locked(dead_tid);
                        sunlock(&store->lock);
                    }
                    ref_drop(&net_slots[i].net);
                    net_slots[i].in_use = 0;
                    net_slots[i].tid = 0;
                    if (free_idx < 0) free_idx = i;
                }
            }
            while (net_slot_hi > 0 && !net_slots[net_slot_hi - 1].in_use)
                net_slot_hi--;
        }
    }
    if (free_idx < 0) return &cur[NS_NET];
    net_slots[free_idx].tid = tid;
    net_slots[free_idx].in_use = 1;
    net_slots[free_idx].net = pin(slot(NS_NET, &cur[NS_NET]));
    if (free_idx >= net_slot_hi) net_slot_hi = free_idx + 1;
    return &net_slots[free_idx].net;
}

static ns_mnt_slot_t *mnt_slot_mut_for_tid_locked(int64_t tid) {
    if (tid <= 0) return NULL;
    int free_idx = -1;
    for (int i = 0; i < mnt_slot_hi; i++) {
        if (mnt_slots[i].in_use) {
            if (mnt_slots[i].tid == tid)
                return &mnt_slots[i];
        } else if (free_idx < 0) {
            free_idx = i;
        }
    }
    if (free_idx < 0) {
        if (mnt_slot_hi < NS_CAP_SLOTS) {
            free_idx = mnt_slot_hi++;
        } else {
            int64_t main_tid = proc_get_pid();
            for (int i = 0; i < NS_CAP_SLOTS; i++) {
                if (mnt_slots[i].in_use &&
                    mnt_slots[i].tid != tid &&
                    mnt_slots[i].tid != main_tid &&
                    !thread_tid_alive(mnt_slots[i].tid)) {
                    ref_drop(&mnt_slots[i].mnt);
                    free(mnt_slots[i].vfs);
                    mnt_slots[i].vfs = NULL;
                    mnt_slots[i].in_use = 0;
                    mnt_slots[i].tid = 0;
                    if (free_idx < 0) free_idx = i;
                }
            }
            while (mnt_slot_hi > 0 && !mnt_slots[mnt_slot_hi - 1].in_use)
                mnt_slot_hi--;
        }
    }
    if (free_idx < 0) return NULL;
    mnt_slots[free_idx].tid = tid;
    mnt_slots[free_idx].in_use = 1;
    mnt_slots[free_idx].mnt = pin(slot(NS_MNT, &cur[NS_MNT]));
    mnt_slots[free_idx].vfs = NULL;
    if (free_idx >= mnt_slot_hi) mnt_slot_hi = free_idx + 1;
    return &mnt_slots[free_idx];
}

static void net_slot_clear_tid_locked(int64_t tid) {
    if (tid <= 0) return;
    if (store) {
        slock(&store->lock);
        unpublish_thread_net_store_locked(tid);
        sunlock(&store->lock);
    }
    for (int i = 0; i < net_slot_hi; i++) {
        if (net_slots[i].in_use && net_slots[i].tid == tid) {
            ref_drop(&net_slots[i].net);
            net_slots[i].in_use = 0;
            net_slots[i].tid = 0;
            while (net_slot_hi > 0 && !net_slots[net_slot_hi - 1].in_use)
                net_slot_hi--;
            break;
        }
    }
}

static void mnt_slot_clear_tid_locked(int64_t tid) {
    if (tid <= 0) return;
    for (int i = 0; i < mnt_slot_hi; i++) {
        if (mnt_slots[i].in_use && mnt_slots[i].tid == tid) {
            if (tid == current_tid_val())
                hl_vfs_set_thread_override(NULL);
            ref_drop(&mnt_slots[i].mnt);
            free(mnt_slots[i].vfs);
            mnt_slots[i].vfs = NULL;
            mnt_slots[i].in_use = 0;
            mnt_slots[i].tid = 0;
            while (mnt_slot_hi > 0 && !mnt_slots[mnt_slot_hi - 1].in_use)
                mnt_slot_hi--;
            break;
        }
    }
}

void hl_ns_thread_inherit(int64_t parent_tid, int64_t child_tid) {
    if (child_tid <= 0) return;
    pthread_mutex_lock(&ns_mu);
    ns_caps_t inherited = *caps_for_tid_locked(parent_tid, 0);
    ns_caps_t *dst = caps_for_tid_locked(child_tid, 2);
    *dst = inherited;
    const ns_ref_t *pnet = net_ref_for_tid_locked(parent_tid);
    if (pnet != &cur[NS_NET]) {
        ns_ref_t *cnet = net_ref_mut_for_tid_locked(child_tid);
        if (cnet != &cur[NS_NET]) {
            ns_ref_t old = *cnet;
            *cnet = pin(slot(NS_NET, pnet));
            ref_drop(&old);
            if (store) {
                slock(&store->lock);
                publish_thread_net_store_locked(proc_get_pid(), child_tid,
                                                slot(NS_NET, cnet));
                sunlock(&store->lock);
            }
        }
    }
    const ns_ref_t *pmnt = mnt_ref_for_tid_locked(parent_tid);
    if (pmnt != &cur[NS_MNT]) {
        ns_mnt_slot_t *cmnt = mnt_slot_mut_for_tid_locked(child_tid);
        if (cmnt) {
            ns_ref_t old = cmnt->mnt;
            cmnt->mnt = pin(slot(NS_MNT, pmnt));
            ref_drop(&old);
        }
    }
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
    if (store) {
        slock(&store->lock);
        unpublish_thread_net_store_locked(tid);
        sunlock(&store->lock);
    }
    for (int i = 0; i < net_slot_hi; i++) {
        if (net_slots[i].in_use && net_slots[i].tid == tid) {
            ref_drop(&net_slots[i].net);
            net_slots[i].in_use = 0;
            net_slots[i].tid = 0;
            while (net_slot_hi > 0 && !net_slots[net_slot_hi - 1].in_use)
                net_slot_hi--;
            break;
        }
    }
    mnt_slot_clear_tid_locked(tid);
    pthread_mutex_unlock(&ns_mu);
}

int hl_ns_capable(int cap) {
    if (cap < 0 || cap > HL_CAP_LAST_CAP) return 0;
    pthread_mutex_lock(&ns_mu);
    int r = (int)((caps_for_current_locked(0)->eff >> cap) & 1);
    pthread_mutex_unlock(&ns_mu);
    return r;
}

static uint32_t to_native_from_slot_locked(int user_slot, int gid, uint32_t id) {
    if (!store || user_slot < NS_NTYPES || user_slot >= NS_SLOTS) return id;
    uint32_t x = id;
    int s = user_slot;
    for (int hops = 0; hops <= MAX_DEPTH && s >= NS_NTYPES && s < NS_SLOTS && x != UINT32_MAX; hops++) {
        ns_obj_t *u = &store->objects[s];
        if (u->type != NS_USER) return UINT32_MAX;
        x = map_down(u, gid, x);
        s = u->owner_slot;
    }
    return x;
}

/* Linux security/commoncap.c cap_capable(cred, targ_ns, cap).
 * Caller holds ns_mu. */
static int cap_capable_in_slot_locked(int target_slot, int cap) {
    if (!store || target_slot < 0 || target_slot >= NS_SLOTS) return 0;
    int self_slot = active(NS_USER);
    uint32_t self_euid = base_euid();
    int s = target_slot;
    for (int hops = 0; hops <= MAX_DEPTH + 1; hops++) {
        if (s == self_slot)
            return (int)((caps_for_current_locked(0)->eff >> cap) & 1);
        if (s < NS_NTYPES)
            return 0;
        ns_obj_t *u = &store->objects[s];
        if (u->type != NS_USER) return 0;
        if (u->owner_slot == self_slot && u->u.user.owner_uid == self_euid)
            return 1;
        s = u->owner_slot;
    }
    return 0;
}

static void exit_handler(void);
static void init_state(void) {
    if (!registered_exit) { atexit(exit_handler); registered_exit = 1; }
    for (int i = 0; i <= MAX_DEPTH; i++) users[i] = (ns_ref_t)NS_REF_INIT;
    for (int i = 0; i < NS_NTYPES; i++) cur[i] = (ns_ref_t)NS_REF_INIT;
    pid_children = (ns_ref_t)NS_REF_INIT;
    memset(net_slots, 0, sizeof(net_slots));
    net_slot_hi = 0;
    depth = 0;
    mnt_ns_private = 0;
    mnt_ns_save_pending = 0;
    outer_pid = 0;
    outer_pid_ns = NS_PID;
    atomic_store_explicit(&local_ns_fd_count, 0, memory_order_relaxed);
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

void hl_ns_init(void) {
    init_state();
    store_init();
    publish(proc_get_pid());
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

static int pid_ns_is_ancestor_locked(int ancestor_slot, int child_slot) {
    if (!store || ancestor_slot < 0 || ancestor_slot >= NS_SLOTS ||
        child_slot < 0 || child_slot >= NS_SLOTS)
        return 0;
    int cur_slot = child_slot;
    for (int hops = 0; hops <= MAX_DEPTH + 1; hops++) {
        if (cur_slot == ancestor_slot) return 1;
        if (cur_slot < NS_NTYPES) break;
        const ns_obj_t *o = &store->objects[cur_slot];
        if (o->type != NS_PID) break;
        cur_slot = o->pid_parent;
        if (cur_slot < 0 || cur_slot >= NS_SLOTS) break;
    }
    return 0;
}

int32_t hl_ns_translate_host_pid(pid_t sender_host, int32_t fallback_pid) {
    if (sender_host <= 0) return fallback_pid;
    if (sender_host == getpid()) return (int32_t)proc_get_pid();
    if (!store) return fallback_pid;

    int32_t out = fallback_pid;
    int found = 0;
    int my_pid_slot = NS_PID;
    int64_t task_pid = 0;
    int64_t task_outer = 0;
    int task_pid_slot = NS_PID;
    int task_outer_ns = NS_PID;

    pthread_mutex_lock(&ns_mu);
    my_pid_slot = active(NS_PID);
    slock(&store->lock);
    for (int i = 0; i < NS_TASKS; i++) {
        const ns_task_t *p = &store->tasks[i];
        if (p->host == sender_host) {
            found = 1;
            task_pid = p->pid;
            task_outer = p->outer;
            task_pid_slot = p->slot[NS_PID];
            task_outer_ns = p->outer_ns;
            break;
        }
    }
    sunlock(&store->lock);
    if (found) {
        if (task_pid_slot == my_pid_slot) {
            out = (int32_t)task_pid;
        } else if (task_outer > 0 && task_outer_ns == my_pid_slot) {
            out = (int32_t)task_outer;
        } else if (pid_ns_is_ancestor_locked(my_pid_slot, task_pid_slot)) {
            if (my_pid_slot == NS_PID && hl_container_active()) {
                int32_t vpid = 0;
                uint32_t vuid = 0, vgid = 0;
                if (hl_container_get_peer_cred((int32_t)sender_host, &vpid, &vuid, &vgid))
                    out = vpid;
                else
                    out = task_outer > 0 ? (int32_t)task_outer : (int32_t)sender_host;
            } else {
                out = task_outer > 0 ? (int32_t)task_outer : (int32_t)sender_host;
            }
        } else {
            /* Sender is outside the receiver's PID namespace (e.g. parent
             * sending to child in CLONE_NEWPID): Linux returns 0. */
            out = 0;
        }
    }
    pthread_mutex_unlock(&ns_mu);
    return out;
}

static void exit_handler(void) {
    hl_ns_exit();
    if (!store) return;
    for (int s = NS_NTYPES; s < NS_SLOTS; s++) {
        unsigned n = atomic_exchange(&open_refs[s], 0);
        while (n--) release(&store->objects[s]);
    }
}

/* zap_pid_ns_processes(): when init of a pid namespace exits, the kernel
 * kills every other member. hl reaches the members it can name safely:
 * its own unreaped children (their host pids cannot be reused). */
void hl_ns_exit(void) {
    pthread_mutex_lock(&ns_mu);
    ns_obj_t *p = pid_active();
    int init = p && proc_get_pid() == 1;
    if (init) atomic_store(&p->u.pid.init_state, 2);
    if (own_task) {
        slock(&store->lock);
        own_task->host = 0;
        unpublish_all_thread_nets_store_locked();
        unpublish_all_proc_fds_store_locked();
        sunlock(&store->lock);
        own_task = NULL;
    } else if (store) {
        slock(&store->lock);
        unpublish_all_thread_nets_store_locked();
        unpublish_all_proc_fds_store_locked();
        sunlock(&store->lock);
    }
    for (int i = 0; i < net_slot_hi; i++) {
        if (net_slots[i].in_use) {
            ref_drop(&net_slots[i].net);
            net_slots[i].in_use = 0;
            net_slots[i].tid = 0;
        }
    }
    net_slot_hi = 0;
    hl_vfs_set_thread_override(NULL);
    for (int i = 0; i < mnt_slot_hi; i++) {
        if (mnt_slots[i].in_use) {
            ref_drop(&mnt_slots[i].mnt);
            free(mnt_slots[i].vfs);
            mnt_slots[i].vfs = NULL;
            mnt_slots[i].in_use = 0;
            mnt_slots[i].tid = 0;
        }
    }
    mnt_slot_hi = 0;
    for (int i = 1; i <= depth; i++) ref_drop(&users[i]);
    depth = 0;
    for (int i = 1; i < NS_NTYPES; i++) ref_drop(&cur[i]);
    ref_drop(&pid_children);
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
    uint32_t euid = from_native_at(depth, 0, base_euid());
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
    if (net_slot_hi > 0) {
        int64_t self_tid = current_tid_val();
        ns_ref_t kept = NS_REF_INIT;
        int found_self = 0;
        if (store) {
            slock(&store->lock);
            unpublish_all_thread_nets_store_locked();
            sunlock(&store->lock);
        }
        for (int i = 0; i < net_slot_hi; i++) {
            if (!net_slots[i].in_use) continue;
            if (net_slots[i].tid == self_tid) {
                kept = net_slots[i].net;
                found_self = 1;
            } else {
                ref_drop(&net_slots[i].net);
            }
            net_slots[i].in_use = 0;
            net_slots[i].tid = 0;
            net_slots[i].net = (ns_ref_t)NS_REF_INIT;
        }
        net_slot_hi = 0;
        if (found_self) {
            ns_ref_t old = cur[NS_NET];
            cur[NS_NET] = kept;
            ref_drop(&old);
        }
        publish(proc_get_pid());
    }
    if (mnt_slot_hi > 0) {
        int64_t self_tid = current_tid_val();
        ns_ref_t kept_mnt = NS_REF_INIT;
        hl_vfs_t *kept_vfs = NULL;
        int found_self = 0;
        for (int i = 0; i < mnt_slot_hi; i++) {
            if (!mnt_slots[i].in_use) continue;
            if (mnt_slots[i].tid == self_tid) {
                kept_mnt = mnt_slots[i].mnt;
                kept_vfs = mnt_slots[i].vfs;
                found_self = 1;
            } else {
                ref_drop(&mnt_slots[i].mnt);
                free(mnt_slots[i].vfs);
            }
            mnt_slots[i].in_use = 0;
            mnt_slots[i].tid = 0;
            mnt_slots[i].mnt = (ns_ref_t)NS_REF_INIT;
            mnt_slots[i].vfs = NULL;
        }
        mnt_slot_hi = 0;
        hl_vfs_set_thread_override(NULL);
        if (found_self) {
            ns_ref_t old = cur[NS_MNT];
            cur[NS_MNT] = kept_mnt;
            ref_drop(&old);
            mnt_ns_private = (cur[NS_MNT].p != NULL);
            if (kept_vfs) {
                hl_vfs_fork_import(kept_vfs);
                free(kept_vfs);
            }
        }
        publish(proc_get_pid());
    }
    pthread_mutex_unlock(&ns_mu);
    (void)hl_ns_restore_mnt_overlays();
}

/* ---------- UTS ---------- */

/* ns_mu protects the reference. Snapshot both fields under the shared
 * object lock so clone, uname and procfs observe the same UTS state. */
static void uts_snapshot_locked(char *nodename, char *domainname, size_t len) {
    if (!len) return;
    ns_obj_t *u = obj(&cur[NS_UTS]);
    if (!u && store) u = &store->objects[NS_UTS];
    if (u) {
        slock(&u->lock);
        snprintf(nodename, len, "%s", u->u.uts.nodename);
        snprintf(domainname, len, "%s",
                 u->u.uts.domainname[0] ? u->u.uts.domainname : "(none)");
        sunlock(&u->lock);
        if (nodename[0]) return;
    } else {
        snprintf(domainname, len, "(none)");
    }
    char host[256] = {0};
    if (gethostname(host, sizeof(host) - 1) != 0 || !host[0])
        snprintf(nodename, len, "hyperlinux");
    else
        snprintf(nodename, len, "%s", host);
}

void hl_ns_uts(char *nodename, char *domainname, size_t len) {
    pthread_mutex_lock(&ns_mu);
    uts_snapshot_locked(nodename, domainname, len);
    pthread_mutex_unlock(&ns_mu);
}

int64_t hl_ns_sethostname(guest_t *g, uint64_t name_gva, uint64_t len, int domain) {
    pthread_mutex_lock(&ns_mu);
    ns_obj_t *u = obj(&cur[NS_UTS]);
    if (!u && store) u = &store->objects[NS_UTS];
    int owner_slot = u ? u->owner_slot : NS_USER;
    int ok = cap_capable_in_slot_locked(owner_slot, HL_CAP_SYS_ADMIN);
    pthread_mutex_unlock(&ns_mu);
    if (!ok) return -LINUX_EPERM;
    if ((int64_t)len < 0 || len > 64) return -LINUX_EINVAL;
    char tmp[65] = { 0 };
    if (len && guest_read(g, name_gva, tmp, len) < 0) return -LINUX_EFAULT;
    tmp[len] = '\0';
    /* Re-acquire ns_mu and re-fetch cur[NS_UTS] so a concurrent unshare(CLONE_NEWUTS)
     * cannot munmap u before we lock and write into it. */
    pthread_mutex_lock(&ns_mu);
    u = obj(&cur[NS_UTS]);
    if (!u && store) u = &store->objects[NS_UTS];
    owner_slot = u ? u->owner_slot : NS_USER;
    ok = cap_capable_in_slot_locked(owner_slot, HL_CAP_SYS_ADMIN);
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
    const ns_ref_t *mref = mnt_ref_for_current_locked();
    int r = (mref->p != NULL || (mnt_ns_private && !hl_vfs_get_thread_override())) ? 1 : 0;
    pthread_mutex_unlock(&ns_mu);
    return r;
}

int hl_ns_thread_private_mnt_ns(void) {
    pthread_mutex_lock(&ns_mu);
    const ns_ref_t *mref = mnt_ref_for_current_locked();
    int r = (mref != &cur[NS_MNT] && mref->p != NULL && cur[NS_MNT].p == NULL) ? 1 : 0;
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
    /* The container manager assigns the initial vpid after hl_ns_init. */
    if (published_pid != proc_get_pid()) {
        pthread_mutex_lock(&ns_mu);
        publish(proc_get_pid());
        pthread_mutex_unlock(&ns_mu);
    }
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
        int tw = snprintf(tmp, sizeof(tmp), "/%s", view);
        if (tw < 0 || (size_t)tw >= sizeof(tmp)) return -LINUX_ENAMETOOLONG;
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
        int ew = snprintf(out, len, "%s", root);
        if (ew < 0 || (size_t)ew >= len) return -LINUX_ENAMETOOLONG;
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
    ref_drop(&n->user);
    for (int t = 0; t < NS_NTYPES; t++) ref_drop(&n->ns[t]);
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
        if (from_native_at(depth, 0, base_euid()) == UINT32_MAX ||
            from_native_at(depth, 1, base_egid()) == UINT32_MAX)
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
    int owner = active(NS_USER);
    if (flags & HL_CLONE_NEWUSER) {
        ns_obj_t *u = obj_create(NS_USER, owner, &n->user);
        if (!u) return -LINUX_ENOMEM;
        ns_obj_t *parent = user_obj();
        u->u.user.level = (uint32_t)depth + 1;
        u->u.user.parent = u->owner;
        u->u.user.owner_uid = base_euid();
        u->u.user.owner_gid = base_egid();
        /* create_user_ns(): ns->flags = parent_ns->flags. */
        atomic_store(&u->u.user.setgroups_allowed,
                     parent ? atomic_load(&parent->u.user.setgroups_allowed) : 1);
        owner = slot_of(u);
    }
    for (int t = 1; t < NS_NTYPES; t++) {
        if (!(flags & ns_clone_flag[t])) continue;
        ns_obj_t *o = obj_create(t, owner, &n->ns[t]);
        if (!o) { new_drop(n); return -LINUX_ENOMEM; }
        if (t == NS_PID) {
            ns_obj_t *p = obj(&pid_children);
            o->u.pid.level = (p ? p->u.pid.level : 0) + 1;
        } else if (t == NS_UTS) {
            uts_snapshot_locked(o->u.uts.nodename, o->u.uts.domainname,
                                sizeof(o->u.uts.nodename));
        }
    }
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
    /* Snapshot outside ns_mu. Publish only after all namespace checks pass. */
    if ((flags & HL_CLONE_NEWNS) && !hl_container_overlay_has_active())
        (void)hl_ns_restore_mnt_overlays();
    hl_fd_table_t *files = NULL;
    if (flags & HL_CLONE_FILES) {
        if (!current_thread) return -LINUX_EINVAL;
        files = hl_fd_clone(0);
        if (!files) return linux_errno();
    }
    pthread_mutex_lock(&ns_mu);
    int64_t rc = create_checks_locked(flags);
    /* copy_pid_ns(): only from a task whose pid_for_children is active. */
    if (!rc && (flags & HL_CLONE_NEWPID) &&
        ref_id(NS_PID, &pid_children) != ref_id(NS_PID, &cur[NS_PID]))
        rc = -LINUX_EINVAL;
    ns_new_t n;
    if (!rc) rc = create_locked(flags, &n);
    if (rc) {
        pthread_mutex_unlock(&ns_mu);
        hl_fd_put_table(files);
        return rc;
    }
    int multi_mnt = (flags & HL_CLONE_NEWNS) &&
                    !(flags & HL_CLONE_NEWUSER) &&
                    (thread_active_count() > 1 || mnt_slot_hi > 0) &&
                    current_tid_val() > 0;
    int multi_net = (flags & HL_CLONE_NEWNET) &&
                    !(flags & HL_CLONE_NEWUSER) &&
                    (thread_active_count() > 1 || net_slot_hi > 0) &&
                    current_tid_val() > 0;
    uint64_t mgr_flags = flags & HL_CLONE_NEWNS_ANY;
    if (multi_mnt) mgr_flags &= ~HL_CLONE_NEWNS;
    if (multi_net) mgr_flags &= ~HL_CLONE_NEWNET;
    if (mgr_flags && hl_container_active()) {
        rc = hl_container_unshare(mgr_flags);
        if (rc < 0) {
            new_drop(&n);
            pthread_mutex_unlock(&ns_mu);
            hl_fd_put_table(files);
            return rc;
        }
    }
    if (flags & HL_CLONE_FS) fs_unshare_locked();
    if (n.user.p) {
        users[++depth] = n.user;
        /* set_cred_user_ns(): full capabilities and default securebits in the
         * new namespace (unshare(CLONE_NEWUSER) is single-threaded). */
        ns_caps_t full = { 0 };
        full.eff = full.prm = full.bnd = CAP_FULL;
        caps_reset_table_locked(&full);
    }
    int save_new_mnt = 0;
    for (int t = 1; t < NS_NTYPES; t++) {
        if (!n.ns[t].p) continue;
        if (t == NS_MNT && multi_mnt) {
            ns_mnt_slot_t *ms = mnt_slot_mut_for_tid_locked(current_tid_val());
            if (ms) {
                hl_vfs_t *cloned = ms->vfs ? ms->vfs : calloc(1, sizeof(*cloned));
                if (cloned) {
                    hl_vfs_fork_export(cloned);
                    hl_vfs_rebase_mount_ids(cloned);
                    ms->vfs = cloned;
                    hl_vfs_set_thread_override(cloned);
                }
                ns_ref_t old = ms->mnt;
                ms->mnt = n.ns[t];
                n.ns[t] = old;
                save_new_mnt = 1;
                continue;
            }
        }
        if (t == NS_MNT && !multi_mnt && mnt_slot_hi > 0)
            mnt_slot_clear_tid_locked(current_tid_val());
        if (t == NS_NET && !multi_net && net_slot_hi > 0)
            net_slot_clear_tid_locked(current_tid_val());
        ns_ref_t *dst = (t == NS_PID) ? &pid_children
                      : (t == NS_NET) ? (multi_net ? net_ref_mut_for_tid_locked(current_tid_val()) : &cur[NS_NET])
                      : &cur[t];
        ns_ref_t old = *dst;
        *dst = n.ns[t];
        n.ns[t] = old;
        if (t == NS_MNT) {
            mnt_ns_private = 1;
            save_new_mnt = 1;
        }
    }
    publish(proc_get_pid());
    for (int t = 1; t < NS_NTYPES; t++) ref_drop(&n.ns[t]);
    if (hl_trace_on(HL_TRACE_FORK))
        hl_trace(HL_TRACE_FORK, "ns unshare flags=0x%llx user=%u net=%u ipc=%u pid_for_children=%u",
                 (unsigned long long)flags, user_id(), ref_id(NS_NET, net_ref_for_current_locked()),
                 ref_id(NS_IPC, &cur[NS_IPC]), ref_id(NS_PID, &pid_children));
    pthread_mutex_unlock(&ns_mu);
    if (save_new_mnt) hl_ns_save_mnt_vfs();
    if (files) {
        hl_fd_table_t *old = current_thread->files;
        current_thread->files = files;
        hl_fd_put_table(old);
    }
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
    int64_t outer;
    int32_t outer_ns;
    int32_t fs_slot;
    int64_t pid, ppid;
    uint64_t eff, prm, inh, bnd, amb;
    int32_t keep;
    uint32_t secbits;
    uint32_t root_kind, umask;
    int32_t root_owner;
    uint32_t root_dead;
    uint32_t private_mnt_ns;
    uint32_t new_mnt_ns;
    int32_t  noverlays;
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
    char ctl[CMSG_SPACE(sizeof(int) * 2)];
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
    char ctl[CMSG_SPACE(sizeof(int) * 2)];
    struct msghdr msg = { .msg_iov = &iov, .msg_iovlen = 1,
                          .msg_control = ctl, .msg_controllen = sizeof(ctl) };
    ssize_t r;
    do r = recvmsg(sock, &msg, 0); while (r < 0 && errno == EINTR);
    if (r != 1) return -1;
    int got = 0;
    struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
    if (c && c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS)
        got = (int)((c->cmsg_len - CMSG_LEN(0)) / sizeof(int));
    if (got > 2) return -1;
    if (got > 0) memcpy(fds, CMSG_DATA(c), sizeof(int) * (size_t)got);
    if (got != count || (msg.msg_flags & MSG_CTRUNC)) {
        for (int i = 0; i < got; i++) close(fds[i]);
        return -1;
    }
    return 0;
}

int64_t hl_ns_fork_send(int sock, uint64_t flags, int64_t child_tid) {
    ns_blob_t *b = calloc(1, sizeof(*b));
    if (!b) return -LINUX_ENOMEM;
    int fds[2];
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
    if (rc) { pthread_mutex_unlock(&ns_mu); new_drop(&n); free(b); return rc; }

    b->magic = HL_NS_IPC_MAGIC; b->version = HL_NS_IPC_VERSION;
    b->depth = depth + (n.user.p ? 1 : 0);
    if (!store) {
        pthread_mutex_unlock(&ns_mu);
        new_drop(&n);
        free(b);
        return -LINUX_ENOMEM;
    }
    fds[nfds++] = store_fd;
    /* child_tid is visible in the parent's active PID namespace. */
    b->outer = child_tid;
    b->outer_ns = active(NS_PID);
    for (int l = 1; l <= b->depth; l++) {
        b->user_slot[l] = slot(NS_USER, l > depth ? &n.user : &users[l]);
        retain(b->user_slot[l]);
    }
    for (int t = 1; t < NS_NTYPES; t++) {
        const ns_ref_t *r = n.ns[t].p ? &n.ns[t]
            : (t == NS_PID ? &pid_children
             : (t == NS_NET ? net_ref_for_current_locked()
              : (t == NS_MNT ? mnt_ref_for_current_locked() : &cur[t])));
        b->ns_slot[t] = slot(t, r);
        retain(b->ns_slot[t]);
    }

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
    b->private_mnt_ns = (mnt_ref_for_current_locked()->p != NULL || n.ns[NS_MNT].p != NULL ||
                         (mnt_ns_private && !hl_vfs_get_thread_override())) ? 1U : 0U;
    b->new_mnt_ns = (n.ns[NS_MNT].p != NULL) ? 1U : 0U;
    snprintf(b->root, sizeof(b->root), "%s", fs->root);
    sunlock(&fs->lock);
    pthread_rwlock_unlock(&fs_rwlock);
    b->nfds = nfds;
    if ((flags & (HL_CLONE_NEWNS_ANY | HL_CLONE_FS)) && hl_trace_on(HL_TRACE_FORK))
        hl_trace(HL_TRACE_FORK, "ns clone flags=0x%llx child=%lld sees pid=%lld user=%u net=%u ipc=%u fs=%s",
                 (unsigned long long)flags, (long long)child_tid, (long long)b->pid,
                 n.user.p ? obj(&n.user)->id : user_id(),
                 n.ns[NS_NET].p ? obj(&n.ns[NS_NET])->id : ref_id(NS_NET, net_ref_for_current_locked()),
                 n.ns[NS_IPC].p ? obj(&n.ns[NS_IPC])->id : ref_id(NS_IPC, &cur[NS_IPC]),
                 (flags & HL_CLONE_FS) ? "shared" : "copied");
    pthread_mutex_unlock(&ns_mu);

    hl_overlay_record_t *ov_buf = calloc(HL_OVERLAY_MAX_MOUNTS, sizeof(*ov_buf));
    int noverlays = ov_buf ? hl_container_overlay_export(ov_buf, HL_OVERLAY_MAX_MOUNTS) : 0;
    b->noverlays = noverlays;
    size_t ov_bytes = (size_t)noverlays * sizeof(*ov_buf);

    int failed = io_all(sock, b, sizeof(*b), 1) < 0 ||
                 (ov_bytes > 0 && io_all(sock, ov_buf, ov_bytes, 1) < 0) ||
                 send_rights(sock, fds, nfds) < 0;
    free(ov_buf);
    if (failed) {
        for (int l = 1; l <= b->depth; l++) release(&store->objects[b->user_slot[l]]);
        for (int t = 1; t < NS_NTYPES; t++) release(&store->objects[b->ns_slot[t]]);
    }
    /* The child holds its new namespaces; the parent keeps none of them. */
    new_drop(&n);
    free(b);
    return failed ? -LINUX_ENOMEM : 0;
}

int hl_ns_fork_receive(int sock, int64_t *pid, int64_t *ppid) {
    ns_blob_t *b = calloc(1, sizeof(*b));
    if (!b) return -1;
    int fds[2];
    if (io_all(sock, b, sizeof(*b), 0) < 0 || b->magic != HL_NS_IPC_MAGIC ||
        b->version != HL_NS_IPC_VERSION || b->nfds < 1 ||
        b->nfds > 2 || b->depth < 0 || b->depth > MAX_DEPTH ||
        b->noverlays < 0 || b->noverlays > HL_OVERLAY_MAX_MOUNTS) {
        free(b); return -1;
    }
    hl_overlay_record_t *ov_buf = NULL;
    if (b->noverlays > 0) {
        ov_buf = calloc((size_t)b->noverlays, sizeof(*ov_buf));
        if (!ov_buf ||
            io_all(sock, ov_buf, (size_t)b->noverlays * sizeof(*ov_buf), 0) < 0) {
            free(ov_buf);
            free(b);
            return -1;
        }
    }
    if (recv_rights(sock, fds, b->nfds) < 0) {
        free(ov_buf);
        free(b);
        return -1;
    }
    for (int i = 0; i < b->nfds; i++) fds[i] = high_fd(fds[i]);
    init_state();
    outer_pid = b->outer;
    outer_pid_ns = (b->outer_ns >= 0 && b->outer_ns < NS_SLOTS) ? b->outer_ns : NS_PID;
    store_fd = fds[0]; fds[0] = -1;
    store = shared_attach(store_fd, sizeof(*store));
    int ok = store && store->store_size == (uint32_t)sizeof(*store) &&
             store->objects[NS_USER].magic == HL_NS_MAGIC;
    for (int l = 1; l <= b->depth && ok; l++) {
        int s = b->user_slot[l];
        ok = s >= NS_NTYPES && s < NS_SLOTS && store->objects[s].type == NS_USER;
        if (ok) users[++depth].p = &store->objects[s];
    }
    for (int t = 1; t < NS_NTYPES && ok; t++) {
        int s = b->ns_slot[t];
        ok = s >= 0 && s < NS_SLOTS && store->objects[s].type == (uint32_t)t;
        if (ok && s >= NS_NTYPES) cur[t].p = &store->objects[s];
    }
    if (ok) pid_children = pin(b->ns_slot[NS_PID]);
    mnt_ns_private = (b->private_mnt_ns || cur[NS_MNT].p != NULL) ? 1 : 0;
    mnt_ns_save_pending = b->new_mnt_ns ? 1 : 0;
    if (ok) hl_container_overlay_import(ov_buf, b->noverlays, 1);
    free(ov_buf);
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
    if (ok) { publish(b->pid); ok = own_task != NULL; }
    free(b);
    return ok ? 0 : -1;
}

/* ---------- /proc/self files ---------- */

/* "/proc/self/X", "/proc/thread-self/X" or "/proc/<pid>[/task/<tid>]/X" -> "X". */
static const char *proc_pid_rest(const char *path, int64_t *pid_out) {
    if (strncmp(path, "/proc/", 6)) return NULL;
    const char *p = path + 6;
    int64_t pid;
    if (!strncmp(p, "self/", 5)) {
        pid = proc_get_pid();
        p += 5;
    } else if (!strncmp(p, "thread-self/", 12)) {
        pid = proc_get_pid();
        p += 12;
    } else {
        if (*p < '1' || *p > '9') return NULL;
        char *end;
        long long n = strtoll(p, &end, 10);
        if (end == p || *end != '/' || n <= 0 || n > INT32_MAX) return NULL;
        pid = (int64_t)n;
        p = end + 1;
    }
    if (!strncmp(p, "task/", 5)) {
        const char *tp = p + 5;
        if (*tp < '1' || *tp > '9') return NULL;
        char *end;
        long long tid = strtoll(tp, &end, 10);
        if (end == tp || *end != '/' || tid <= 0 || tid > INT32_MAX) return NULL;
        if (pid == proc_get_pid() && tid != pid && !thread_tid_alive((int64_t)tid))
            return NULL;
        p = end + 1;
    }
    *pid_out = pid;
    return p;
}

/* ns_mu serializes changes to this process. store->lock protects snapshots
 * from other hl processes and mount bindings, in that lock order. */
static int task_slots(int64_t pid, int *slots) {
    if (pid == proc_get_pid()) {
        for (int t = 0; t < NS_NTYPES; t++) slots[t] = active(t);
        slots[NS_NTYPES] = slot(NS_PID, &pid_children);
        return 0;
    }
    int self = active(NS_PID);
    ns_task_t *desc_match = NULL;
    for (int i = 0; i < NS_TASKS; i++) {
        ns_task_t *p = &store->tasks[i];
        if (!p->host) continue;
        int exact = (p->slot[NS_PID] == self)
            ? (p->pid == pid)
            : (p->outer == pid && (p->outer_ns == self ||
               (self == NS_PID && hl_container_active())));
        if (exact) {
            if (kill(p->host, 0) < 0 && errno == ESRCH) continue;
            memcpy(slots, p->slot, sizeof(p->slot));
            return 0;
        }
        /* Match live descendants in nested child PID namespaces (e.g. Chromium
         * browser opening /proc/<pid>/oom_score_adj for a renderer forked by
         * a CLONE_NEWPID zygote, whose PID was surfaced via SCM_CREDENTIALS). */
        if (!desc_match &&
            (p->outer == pid || p->pid == pid) &&
            pid_ns_is_ancestor_locked(self, p->slot[NS_PID])) {
            if (kill(p->host, 0) == 0 || errno == EPERM)
                desc_match = p;
        }
    }
    if (desc_match) {
        memcpy(slots, desc_match->slot, sizeof(desc_match->slot));
        return 0;
    }
    return -LINUX_ESRCH;
}

int hl_ns_pid_exists(int64_t pid) {
    if (pid <= 0 || pid > INT32_MAX) return 0;
    if (pid == proc_get_pid()) return 1;
    if (!store) return 0;
    int slots[NS_NTYPES + 1];
    pthread_mutex_lock(&ns_mu);
    slock(&store->lock);
    int found = (task_slots(pid, slots) == 0);
    sunlock(&store->lock);
    pthread_mutex_unlock(&ns_mu);
    return found;
}

static const char *ns_path(const char *path, int64_t *pid, int64_t *tid_out) {
    if (strncmp(path, "/proc/", 6)) return NULL;
    const char *p = path + 6;
    int64_t tid = 0;
    if (!strncmp(p, "self/", 5)) {
        *pid = proc_get_pid();
        tid = *pid;
        p += 5;
    } else if (!strncmp(p, "thread-self/", 12)) {
        *pid = proc_get_pid();
        tid = current_tid_val();
        if (tid <= 0) tid = *pid;
        p += 12;
    } else {
        if (*p < '1' || *p > '9') return NULL;
        char *end;
        long n = strtol(p, &end, 10);
        if (n > INT32_MAX || *end != '/') return NULL;
        *pid = n;
        if (*pid == proc_get_pid()) tid = *pid;
        p = end + 1;
    }
    if (!strncmp(p, "task/", 5)) {
        if (p[5] < '1' || p[5] > '9') return NULL;
        char *end;
        long t = strtol(p + 5, &end, 10);
        if (*end != '/' || t <= 0 || t > INT32_MAX) return NULL;
        if (*pid == proc_get_pid() && t != *pid && !thread_tid_alive(t)) return NULL;
        tid = t;
        p = end + 1;
    }
    if (tid_out) *tid_out = tid;
    return !strncmp(p, "ns/", 3) ? p + 3 : NULL;
}

static void ns_canon_bind_path(const char *path, char *out, size_t len) {
    if (!path || !out || len == 0) return;
    if (hl_vfs_mode() == HL_FS_ROOTED) {
        hl_vfs_resolve_t r;
        if (hl_vfs_resolve_at(LINUX_AT_FDCWD, path, 1, 1, &r) == 0 &&
            r.guest_abs[0] == '/') {
            snprintf(out, len, "%s", r.guest_abs);
            return;
        }
    }
    snprintf(out, len, "%s", path);
    if (out[0] == '/') (void)normalize(out, len);
}

static ns_bind_t *binding(const char *path, int mnt) {
    for (int i = 0; i < NS_BINDS; i++) {
        ns_bind_t *b = &store->binds[i];
        if (b->path[0] && b->mnt == mnt && !strcmp(b->path, path)) return b;
    }
    return NULL;
}

static const hl_fd_ops_t ns_ops;

/* ---------- Cross-PID /proc/<pid>/fd/<N> namespace fd lookup ---------- */
static int ns_proc_fd_path(const char *path, int64_t *pid_out, int *fd_out) {
    int64_t pid = 0;
    const char *rest = proc_pid_rest(path, &pid);
    if (!rest || strncmp(rest, "fd/", 3) != 0) return 0;
    const char *p = rest + 3;
    if (*p < '0' || *p > '9') return 0;
    char *end = NULL;
    long fd = strtol(p, &end, 10);
    if (!end || *end != '\0' || fd < 0 || fd >= FD_TABLE_SIZE) return 0;
    *pid_out = pid;
    *fd_out = (int)fd;
    return 1;
}

static int lookup_proc_fd(int64_t pid, int gfd, ns_obj_t **out) {
    if (gfd < 0 || gfd >= FD_TABLE_SIZE) return -2;
    if (pid == proc_get_pid()) {
        hl_fd_ref_t ref = {0};
        if (hl_fd_get(gfd, &ref) < 0) return -2;
        int rc = -2;
        if (ref.of && ref.of->ops == &ns_ops && ref.of->state) {
            ns_obj_t *o = ref.of->state;
            *out = retain(slot_of(o));
            rc = 1;
        }
        hl_fd_put(&ref);
        return rc;
    }
    if (!store) return -2;
    int rc = -2;
    pthread_mutex_lock(&ns_mu);
    int self = active(NS_PID);
    slock(&store->lock);
    int desc_slot = -1;
    uint32_t desc_id = 0;
    for (int i = 0; i < NS_PROC_FDS; i++) {
        const ns_proc_fd_t *e = &store->proc_fds[i];
        if (!e->host || e->gfd != gfd) continue;
        int exact = (e->pid_slot == self)
            ? (e->pid == pid)
            : (e->outer == pid && (e->outer_ns == self ||
               (self == NS_PID && hl_container_active())));
        if (exact) {
            if (kill(e->host, 0) < 0 && errno == ESRCH) continue;
            ns_obj_t *o = try_retain_slot_checked(e->ns_slot, -1, e->ns_id);
            if (o) {
                *out = o;
                rc = 1;
                break;
            }
            continue;
        }
        if (desc_slot < 0 &&
            (e->outer == pid || e->pid == pid) &&
            pid_ns_is_ancestor_locked(self, e->pid_slot)) {
            if (kill(e->host, 0) == 0 || errno == EPERM) {
                desc_slot = e->ns_slot;
                desc_id = e->ns_id;
            }
        }
    }
    if (rc == -2 && desc_slot >= 0) {
        ns_obj_t *o = try_retain_slot_checked(desc_slot, -1, desc_id);
        if (o) {
            *out = o;
            rc = 1;
        }
    }
    sunlock(&store->lock);
    pthread_mutex_unlock(&ns_mu);
    return rc;
}
/* ---------- End cross-PID /proc/<pid>/fd/<N> namespace fd lookup ---------- */

/* Return 1 for a proc magic link, 0 for a bind mount, -2 for other paths. */
static int lookup(const char *path, ns_obj_t **out) {
    int64_t pid = 0, tid = 0;
    int gfd = -1;
    const char *name = ns_path(path, &pid, &tid);
    if (!name && ns_proc_fd_path(path, &pid, &gfd))
        return lookup_proc_fd(pid, gfd, out);
    if (!store || path[0] != '/' || (!name && !store->nbinds)) return -2;
    int t = -1;
    char canon[NS_PATH];
    if (name) {
        for (int i = 0; i < NS_NTYPES; i++)
            if (!strcmp(name, ns_names[i])) t = i;
        if (!strcmp(name, "pid_for_children")) t = NS_NTYPES;
        if (t < 0) { errno = ENOENT; return -1; }
    } else {
        ns_canon_bind_path(path, canon, sizeof(canon));
    }
    pthread_mutex_lock(&ns_mu);
    slock(&store->lock);
    int rc = -2;
    if (name) {
        int slots[NS_NTYPES + 1];
        rc = -1;
        if (!task_slots(pid, slots)) {
            uint32_t expected_id = 0;
            if (pid == proc_get_pid() && tid > 0) {
                slots[NS_NET] = net_slot_for_tid_locked(tid);
                slots[NS_MNT] = mnt_slot_for_tid_locked(tid);
            } else if (pid != proc_get_pid() && tid > 0 && t == NS_NET) {
                for (int i = 0; i < NS_THREAD_NETS; i++) {
                    const ns_thread_net_t *e = &store->thread_nets[i];
                    if (!e->host || e->tid != tid) continue;
                    if (e->pid != pid && e->outer != pid) continue;
                    if (kill(e->host, 0) < 0 && errno == ESRCH) continue;
                    if (e->net_slot >= 0 && e->net_slot < NS_SLOTS) {
                        slots[NS_NET] = e->net_slot;
                        expected_id = e->net_id;
                        break;
                    }
                }
            }
            int expected_type = (t == NS_NTYPES) ? NS_PID : t;
            ns_obj_t *o = (slots[t] >= 0 && slots[t] < NS_SLOTS)
                        ? &store->objects[slots[t]] : NULL;
            if (o && (t != NS_NTYPES || slots[t] == slots[NS_PID] ||
                      atomic_load(&o->u.pid.init_state))) {
                ns_obj_t *retained = try_retain_slot_checked(slots[t], expected_type, expected_id);
                if (retained) {
                    *out = retained;
                    rc = 1;
                }
            }
        }
    } else {
        int mnt = slot(NS_MNT, mnt_ref_for_current_locked());
        ns_bind_t *b = binding(canon, mnt);
        if (!b && strcmp(canon, path) != 0)
            b = binding(path, mnt);
        if (b) { *out = retain(b->target); rc = 0; }
    }
    sunlock(&store->lock);
    pthread_mutex_unlock(&ns_mu);
    if (rc == -1) errno = ENOENT;
    return rc;
}

int hl_ns_proc_readlink(const char *path, char *buf, size_t bufsiz) {
    ns_obj_t *o;
    int rc = lookup(path, &o);
    if (rc < 0) return rc;
    char link[64];
    int n = snprintf(link, sizeof(link), "%s:[%u]", ns_names[o->type], o->id);
    release(o);
    if (!rc || n < 0 || !bufsiz) { errno = EINVAL; return -1; }
    if ((size_t)n > bufsiz) n = (int)bufsiz;
    memcpy(buf, link, (size_t)n);
    return n;
}

int64_t hl_ns_readlinkat(guest_t *g, int dirfd, uint64_t path_gva,
                         uint64_t buf, uint64_t size) {
    char path[NS_PATH], resolved[NS_PATH], link[64];
    if (guest_read_str(g, path_gva, path, sizeof(path)) < 0) return -LINUX_EFAULT;
    const char *p = path;
    if (path[0] != '/' && hl_container_resolve_dirfd(dirfd, path, resolved, sizeof(resolved)))
        p = resolved;
    int64_t pid;
    int gfd = -1;
    int is_ns = (ns_path(p, &pid, NULL) != NULL);
    int is_fd = !is_ns && ns_proc_fd_path(p, &pid, &gfd);
    if ((!is_ns && !is_fd) || !hl_vfs_emulates(p)) return INT64_MIN;
    int n = hl_ns_proc_readlink(p, link, size < sizeof(link) ? size : sizeof(link));
    if (n == -2) return INT64_MIN;
    if (n < 0) return linux_errno();
    return guest_write(g, buf, link, (size_t)n) < 0 ? -LINUX_EFAULT : n;
}

static void ns_stat(ns_obj_t *o, struct stat *st) {
    memset(st, 0, sizeof(*st));
    st->st_mode = S_IFREG | 0444;
    st->st_nlink = 1;
    st->st_blksize = 4096;
    st->st_dev = makedev(0, 4);
    st->st_ino = o->id;
}

int hl_ns_proc_stat(const char *path, int follow, struct stat *st) {
    ns_obj_t *o;
    int rc = lookup(path, &o);
    if (rc >= 0) {
        ns_stat(o, st);
        if (rc && !follow) {
            st->st_mode = S_IFLNK | 0777;
            st->st_size = snprintf(NULL, 0, "%s:[%u]", ns_names[o->type], o->id);
        }
        release(o);
        return 0;
    }
    if (rc == -1) return -1;
    int64_t pid = 0;
    const char *rest = proc_pid_rest(path, &pid);
    if (!rest) return -2;
    int is_ns_dir = (!strcmp(rest, "ns") || !strcmp(rest, "ns/"));
    int is_fdinfo = (!strcmp(rest, "fdinfo") || !strcmp(rest, "fdinfo/"));
    int is_map = (!strcmp(rest, "uid_map") || !strcmp(rest, "gid_map") ||
                  !strcmp(rest, "setgroups"));
    if (!is_ns_dir && !is_fdinfo && !is_map) return -2;
    if (pid != proc_get_pid()) {
        if (!store) return -2;
        int slots[NS_NTYPES + 1];
        pthread_mutex_lock(&ns_mu);
        slock(&store->lock);
        int found = (task_slots(pid, slots) == 0);
        sunlock(&store->lock);
        pthread_mutex_unlock(&ns_mu);
        if (!found) {
            errno = ENOENT;
            return -1;
        }
    }
    memset(st, 0, sizeof(*st));
    st->st_uid = geteuid(); st->st_gid = getegid();
    st->st_nlink = 1; st->st_blksize = 4096;
    if (is_ns_dir) {
        st->st_mode = S_IFDIR | 0511; st->st_nlink = 2; return 0;
    }
    if (is_fdinfo) {
        st->st_mode = S_IFDIR | 0500; st->st_nlink = 2; return 0;
    }
    st->st_mode = S_IFREG | 0644; return 0;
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

enum { MAP_UID = HL_IDMAP_UID, MAP_GID = HL_IDMAP_GID, MAP_SETGROUPS = HL_IDMAP_SETGROUPS };
typedef struct {
    int which;
    int sysadmin;
    int can_setid;
    int user_slot;
    int is_self;
    int32_t target_pid;
    uint64_t pos;
} map_file_t;

static ns_obj_t *user_obj_for_slot_locked(int user_slot) {
    if (!store || user_slot < NS_NTYPES || user_slot >= NS_SLOTS) return NULL;
    ns_obj_t *u = &store->objects[user_slot];
    return (u->type == NS_USER) ? u : NULL;
}

static size_t map_text(int which, int user_slot, char *buf, size_t len) {
    size_t off = 0;
    pthread_mutex_lock(&ns_mu);
    ns_obj_t *u = user_obj_for_slot_locked(user_slot);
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
    ns_obj_t *u = user_obj_for_slot_locked(f->user_slot);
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
        if (*p < '0' || *p > '9') goto out;
        errno = 0;
        unsigned long first = strtoul(p, &end, 10);
        if (end == p || errno == ERANGE || !is_space(*end)) goto out;
        p = skip_spaces(end);
        if (*p < '0' || *p > '9') goto out;
        errno = 0;
        unsigned long lower = strtoul(p, &end, 10);
        if (end == p || errno == ERANGE || !is_space(*end)) goto out;
        p = skip_spaces(end);
        if (*p < '0' || *p > '9') goto out;
        errno = 0;
        unsigned long count = strtoul(p, &end, 10);
        if (end == p || errno == ERANGE || (*end && !is_space(*end))) goto out;
        if (*skip_spaces(end)) goto out;
        if (first > UINT32_MAX || lower > UINT32_MAX || count > UINT32_MAX) goto out;
        if (first == UINT32_MAX || lower == UINT32_MAX) goto out;
        if ((uint32_t)(first + count) <= (uint32_t)first) goto out;
        if ((uint32_t)(lower + count) <= (uint32_t)lower) goto out;
        for (uint32_t i = 0; i < n && i < MAX_EXTENTS; i++) {
            if (first < (uint64_t)ext[i].first + ext[i].count && ext[i].first < first + count) goto out;
            if (lower < (uint64_t)ext[i].lower + ext[i].count && ext[i].lower < lower + count) goto out;
        }
        if (n < MAX_EXTENTS)
            ext[n] = (ns_extent_t){ (uint32_t)first, (uint32_t)lower, (uint32_t)count };
        n++;
    }
    if (n == 0 || n > MAX_EXTENTS) goto out;
    rc = -LINUX_EPERM;
    if (f->can_setid) {
        /* Privileged writer with CAP_SETUID/CAP_SETGID in parent userns:
         * permit 1..MAX_EXTENTS extents (e.g. nix-daemon mapping nixbld IDs). */
        if (gid) {
            memcpy(u->u.user.gid, ext, (size_t)n * sizeof(ext[0]));
            atomic_store_explicit(&u->u.user.ngid, n, memory_order_release);
        } else {
            memcpy(u->u.user.uid, ext, (size_t)n * sizeof(ext[0]));
            atomic_store_explicit(&u->u.user.nuid, n, memory_order_release);
        }
        rc = 0;
        goto out;
    }
    /* Unprivileged: exactly the writer's own id, count 1, and for gid_map
     * setgroups must already be denied. */
    if (n != 1 || ext[0].count != 1 || u->u.user.owner_uid != base_euid()) goto out;
    {
        uint32_t want = gid ? base_egid() : base_euid();
        if (to_native_from_slot_locked(u->owner_slot, gid, ext[0].lower) != want) goto out;
        if (gid && atomic_load(&u->u.user.setgroups_allowed)) goto out;
    }
    if (gid) { u->u.user.gid[0] = ext[0]; atomic_store_explicit(&u->u.user.ngid, 1, memory_order_release); }
    else { u->u.user.uid[0] = ext[0]; atomic_store_explicit(&u->u.user.nuid, 1, memory_order_release); }
    rc = 0;
out:
    if (u) sunlock(&u->lock);
    pthread_mutex_unlock(&ns_mu);
    if (hl_trace_on(HL_TRACE_FORK))
        hl_trace(HL_TRACE_FORK, "ns %s write slot=%d rc=%lld", gid ? "gid_map" : "uid_map", f->user_slot, (long long)rc);
    return rc;
}

/* proc_setgroups_write(). */
static int64_t setgroups_write(map_file_t *f, const char *kbuf) {
    const char *p = kbuf;
    int allow;
    if (!strncmp(p, "allow", 5)) { allow = 1; p += 5; }
    else if (!strncmp(p, "deny", 4)) { allow = 0; p += 4; }
    else return -LINUX_EINVAL;
    if (*skip_spaces(p)) return -LINUX_EINVAL;
    pthread_mutex_lock(&ns_mu);
    ns_obj_t *u = user_obj_for_slot_locked(f->user_slot);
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
    int64_t rc = f->which == MAP_SETGROUPS ? setgroups_write(f, kbuf) : map_write(f, kbuf);
    if (rc < 0) return rc;
    if (count > 0 && hl_container_active()) {
        hl_container_sync_proc_idmap(f->is_self ? 0 : f->target_pid,
                                     f->which, (const uint8_t *)kbuf, count);
    }
    f->pos += count;
    return (int64_t)count;
}

static void map_file_destroy(hl_open_file_t *of) {
    if (of && of->state) {
        map_file_t *f = of->state;
        int s = f->user_slot;
        free(f);
        of->state = NULL;
        if (store && s >= NS_NTYPES && s < NS_SLOTS) {
            atomic_fetch_sub(&open_refs[s], 1);
            release(&store->objects[s]);
        }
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

static void ns_proc_fd_sync(int gfd) {
    if (!store || gfd < 0 || gfd >= FD_TABLE_SIZE) return;
    int ns_slot = -1;
    hl_fd_ref_t ref = {0};
    if (hl_fd_get(gfd, &ref) == 0) {
        if (ref.of && ref.of->ops == &ns_ops && ref.of->state)
            ns_slot = slot_of(ref.of->state);
        hl_fd_put(&ref);
    }
    pthread_mutex_lock(&ns_mu);
    slock(&store->lock);
    if (ns_slot >= 0)
        publish_proc_fd_store_locked(proc_get_pid(), gfd, ns_slot);
    else
        unpublish_proc_fd_store_locked(gfd);
    sunlock(&store->lock);
    pthread_mutex_unlock(&ns_mu);
}

void hl_ns_fd_notify_close(int fd) {
    if (!store || fd < 0 || fd >= FD_TABLE_SIZE) return;
    if (atomic_load_explicit(&local_ns_fd_count, memory_order_acquire) == 0)
        return;
    ns_proc_fd_sync(fd);
}

void hl_ns_fd_notify_dup(int newfd) {
    if (!store || newfd < 0 || newfd >= FD_TABLE_SIZE) return;
    if (atomic_load_explicit(&local_ns_fd_count, memory_order_acquire) == 0)
        return;
    ns_proc_fd_sync(newfd);
}

static int64_t ns_install(ns_obj_t *o, int flags, int at, int host) {
    if (at < 0) host = high_fd(open("/dev/null", O_RDONLY | O_CLOEXEC));
    if (host < 0) {
        int saved = errno;
        release(o);
        errno = saved;
        return linux_errno();
    }
    hl_open_file_t *of = hl_open_file_create(FD_REGULAR, &ns_ops,
        (uint32_t)(flags & ~LINUX_O_CLOEXEC), o);
    if (!of) { close(host); release(o); return -LINUX_ENOMEM; }
    atomic_fetch_add(&open_refs[slot_of(o)], 1);
    int fd = at < 0 ? hl_fd_install(of, host, flags & LINUX_O_CLOEXEC)
                    : hl_fd_install_at(at, of, host, flags & LINUX_O_CLOEXEC, 1);
    if (fd < 0) return -LINUX_EMFILE;
    ns_proc_fd_sync(fd);
    return fd;
}

static int64_t ns_fstat(hl_open_file_t *of, int host, guest_t *g, uint64_t addr) {
    (void)host;
    const ns_obj_t *o = of->state;
    linux_stat_t st = { .st_mode = S_IFREG | 0444, .st_ino = o->id,
        .st_dev = makedev(0, 4), .st_nlink = 1, .st_blksize = 4096 };
    return guest_write(g, addr, &st, sizeof(st)) < 0 ? -LINUX_EFAULT : 0;
}

static int descendant(int s, int ancestor, int type) {
    while (s != ancestor && s >= NS_NTYPES) {
        ns_obj_t *o = &store->objects[s];
        s = type == NS_USER ? o->owner_slot : o->pid_parent;
    }
    return s == ancestor;
}

static int64_t ns_ioctl(hl_open_file_t *of, int host, guest_t *g,
                        uint64_t request, uint64_t arg) {
    (void)host;
    ns_obj_t *o = of->state;
    int s;
    switch (request) {
    case 0xb703: return ns_clone_flag[o->type]; /* NS_GET_NSTYPE */
    case 0xb704: { /* NS_GET_OWNER_UID */
        if (o->type != NS_USER) return -LINUX_EINVAL;
        uint32_t uid = hl_ns_uid_from_native(o->u.user.owner_uid);
        return guest_write(g, arg, &uid, sizeof(uid)) < 0 ? -LINUX_EFAULT : 0;
    }
    case 0xb702: /* NS_GET_PARENT */
        if (o->type != NS_USER && o->type != NS_PID) return -LINUX_EINVAL;
        if (slot_of(o) < NS_NTYPES) return -LINUX_EPERM;
        s = o->type == NS_PID ? o->pid_parent : o->owner_slot;
        break;
    case 0xb701: /* NS_GET_USERNS */
        if (slot_of(o) == NS_USER) return -LINUX_EPERM;
        s = o->owner_slot;
        break;
    default: return -LINUX_ENOTTY;
    }
    pthread_mutex_lock(&ns_mu);
    int type = store->objects[s].type;
    int visible = descendant(s, active(type), type);
    pthread_mutex_unlock(&ns_mu);
    return visible ? ns_install(retain(s), LINUX_O_CLOEXEC, -1, -1) : -LINUX_EPERM;
}

/* wc-net-broker netlink prefix, little-endian on both supported hosts.
 * Snapshot the typed files under fd_lock. Broker RPC must run outside it.
 * The caller reserves space for the original netlink message in advance. */
int hl_ns_net_prefix(uint8_t *wire, size_t capacity, int (*prepare)(uint64_t)) {
    if (!wire || capacity < 4) return -LINUX_EMSGSIZE;
    uint32_t count = 0;
    size_t off = 4;
    pthread_mutex_lock(&fd_lock);
    for (uint32_t fd = 0; fd < FD_TABLE_SIZE; fd++) {
        const hl_open_file_t *of = fd_table[fd].of;
        if (!of || of->ops != &ns_ops) continue;
        const ns_obj_t *o = of->state;
        if (o->type != NS_NET) continue;
        if (capacity - off < 12) {
            pthread_mutex_unlock(&fd_lock);
            return -LINUX_EMSGSIZE;
        }
        uint64_t id = o->id == ns_init_ids[NS_NET] ? 0 : o->id;
        memcpy(wire + off, &fd, 4);
        memcpy(wire + off + 4, &id, 8);
        count++;
        off += 12;
    }
    pthread_mutex_unlock(&fd_lock);
    memcpy(wire, &count, 4);
    for (size_t i = 4; prepare && i < off; i += 12) {
        uint64_t id;
        memcpy(&id, wire + i + 4, 8);
        int rc = prepare(id);
        if (rc < 0) return rc;
    }
    return (int)off;
}

static void ns_destroy(hl_open_file_t *of) {
    atomic_fetch_sub(&open_refs[slot_of(of->state)], 1);
    release(of->state);
}
static const hl_fd_ops_t ns_ops = {
    .ioctl = ns_ioctl, .fstat = ns_fstat, .destroy = ns_destroy
};

int hl_ns_fd_stat(int fd, struct stat *st) {
    hl_fd_ref_t ref = {0};
    if (hl_fd_get(fd, &ref) < 0) return 0;
    int found = ref.of && ref.of->ops == &ns_ops;
    if (found) ns_stat(ref.of->state, st);
    hl_fd_put(&ref);
    return found;
}

int64_t hl_ns_statfs(guest_t *g, int fd, uint64_t path_gva, uint64_t buf) {
    if (path_gva) {
        char path[NS_PATH];
        if (guest_read_str(g, path_gva, path, sizeof(path)) < 0) return -LINUX_EFAULT;
        ns_obj_t *o;
        if (!hl_vfs_emulates(path) || lookup(path, &o) < 0) return INT64_MIN;
        release(o);
    } else {
        struct stat st;
        if (!hl_ns_fd_stat(fd, &st)) return INT64_MIN;
    }
    linux_statfs_t fsinfo = { .f_type = 0x6e736673, .f_bsize = 4096,
                              .f_frsize = 4096, .f_namelen = 255 };
    return guest_write(g, buf, &fsinfo, sizeof(fsinfo)) < 0 ? -LINUX_EFAULT : 0;
}

/* Low two bits are reserved for the OSS/epoll fork records. */
int hl_ns_fd_export(int fd) {
    hl_fd_ref_t ref = {0};
    if (hl_fd_get(fd, &ref) < 0) return 0;
    int tag = 0;
    if (ref.of && ref.of->ops == &ns_ops) {
        int s = slot_of(ref.of->state);
        retain(s);
        tag = (s + 1) << 2;
    }
    hl_fd_put(&ref);
    return tag;
}

int hl_ns_fd_import(int fd, int tag, int flags) {
    int s = (tag >> 2) - 1;
    if (!store || s < 0 || s >= NS_SLOTS || fd < 0 || fd >= FD_TABLE_SIZE ||
        (tag & 3) || (s >= NS_NTYPES && !atomic_load(&store->objects[s].refs))) return -1;
    int host = fcntl(fd_table[fd].host_fd, F_DUPFD_CLOEXEC, 3);
    return ns_install(&store->objects[s], flags, fd, host) < 0 ? -1 : 0;
}

int64_t hl_ns_setns(int fd, uint32_t mask) {
    hl_fd_ref_t ref = {0};
    if (hl_fd_get(fd, &ref) < 0) return -LINUX_EBADF;
    ns_obj_t *o = ref.of && ref.of->ops == &ns_ops ? ref.of->state : NULL;
    int64_t pid = o ? 0 : hl_container_pidfd_get_pid(fd);
    int64_t rc = -LINUX_EINVAL;
    if (!store || (mask & ~HL_CLONE_NEWNS_ANY)) goto out;
    int slots[NS_NTYPES + 1] = {0};
    if (o) {
        if (mask && mask != ns_clone_flag[o->type]) goto out;
        mask = ns_clone_flag[o->type];
        slots[o->type] = slot_of(o);
    } else {
        if (pid <= 0 || !mask) goto out;
        /* pidfd_get_pid performs a second lookup. Reject a concurrent
         * close/reuse instead of combining two different descriptions. */
        hl_fd_ref_t check = {0};
        if (hl_fd_get(fd, &check) < 0) goto out;
        int same = ref.of && check.of == ref.of;
        hl_fd_put(&check);
        if (!same) goto out;
    }
    if ((mask & HL_CLONE_NEWUSER) &&
        (thread_active_count() > 1 || thread_count_active_vm_clones())) goto out;

    pthread_mutex_lock(&ns_mu);
    slock(&store->lock);
    if (!o && task_slots(pid, slots)) {
        sunlock(&store->lock);
        rc = -LINUX_ESRCH;
        goto unlock;
    }
    ns_ref_t next[NS_NTYPES] = {0};
    hl_vfs_t *prealloc_vfs = NULL;
    for (int t = 0; t < NS_NTYPES; t++)
        if (mask & ns_clone_flag[t]) next[t] = pin(slots[t]);
    sunlock(&store->lock);
    /* Validate the complete pidfd mask before committing any changes. */
    int user = active(NS_USER);
    if ((mask & HL_CLONE_NEWUSER) && user == slots[NS_USER]) goto drop;
    if ((mask & (HL_CLONE_NEWUSER | HL_CLONE_NEWNS)) && fs_fd >= 0) goto drop;
    rc = -LINUX_EPERM;
    uint64_t caps = caps_for_current_locked(0)->eff;
    if (!(caps & (1ULL << HL_CAP_SYS_ADMIN))) goto drop;
    if ((mask & HL_CLONE_NEWNS) && !(caps & (1ULL << HL_CAP_SYS_CHROOT))) goto drop;
    for (int t = 0; t < NS_NTYPES; t++) {
        if (!(mask & ns_clone_flag[t])) continue;
        ns_obj_t *target = &store->objects[slots[t]];
        if (!descendant(t == NS_USER ? slots[t] : target->owner_slot, user, NS_USER))
            goto drop;
    }
    if ((mask & HL_CLONE_NEWPID) && !descendant(slots[NS_PID], active(NS_PID), NS_PID)) {
        rc = -LINUX_EINVAL;
        goto drop;
    }
    if ((mask & HL_CLONE_NEWNS) && slots[NS_MNT] != slot(NS_MNT, &cur[NS_MNT])) {
        prealloc_vfs = calloc(1, sizeof(*prealloc_vfs));
        if (!prealloc_vfs) {
            rc = -LINUX_ENOMEM;
            goto drop;
        }
    }
    {
        uint64_t mgr_setns_flags = 0;
        if (mask & HL_CLONE_NEWUSER)
            mgr_setns_flags |= HL_CLONE_NEWUSER;
        if ((mask & HL_CLONE_NEWPID) && slots[NS_PID] != slot(NS_PID, &pid_children))
            mgr_setns_flags |= HL_CLONE_NEWPID;
        if ((mask & HL_CLONE_NEWNS) &&
            ((mask & HL_CLONE_NEWUSER) || depth > 0) &&
            slots[NS_MNT] != NS_MNT &&
            slots[NS_MNT] != slot(NS_MNT, mnt_ref_for_current_locked()))
            mgr_setns_flags |= HL_CLONE_NEWNS;
        if (mgr_setns_flags && hl_container_active()) {
            int64_t mrc = hl_container_unshare(mgr_setns_flags);
            if (mrc < 0) {
                rc = mrc;
                goto drop;
            }
        }
    }
    if (mask & HL_CLONE_NEWUSER) {
        int s = slots[NS_USER];
        while (s != user) {
            ns_obj_t *u = &store->objects[s];
            users[u->u.user.level] = pin(s);
            s = u->owner_slot;
        }
        depth = obj(&next[NS_USER])->u.user.level;
        ns_caps_t c = { .eff = CAP_FULL, .prm = CAP_FULL, .bnd = CAP_FULL };
        caps_reset_table_locked(&c);
    }
    uint32_t loaded_mnt_id = 0U;
    int switch_mnt_override = 0;
    int clear_mnt_override = 0;
    hl_vfs_t *mnt_target_vfs = NULL;
    for (int t = 1; t < NS_NTYPES; t++) {
        if (!(mask & ns_clone_flag[t])) continue;
        if (t == NS_MNT) {
            int64_t self_tid = current_tid_val();
            int base_mnt_slot = slot(NS_MNT, &cur[NS_MNT]);
            if (slots[NS_MNT] == base_mnt_slot) {
                mnt_slot_clear_tid_locked(self_tid);
                clear_mnt_override = 1;
                continue;
            }
            ns_mnt_slot_t *ms = mnt_slot_mut_for_tid_locked(self_tid);
            if (ms) {
                if (!ms->vfs) {
                    ms->vfs = prealloc_vfs;
                    prealloc_vfs = NULL;
                    hl_vfs_fork_export(ms->vfs);
                    hl_vfs_rebase_mount_ids(ms->vfs);
                }
                ns_ref_t old = ms->mnt;
                ms->mnt = next[t];
                next[t] = old;
                mnt_target_vfs = ms->vfs;
                loaded_mnt_id = ms->mnt.p ? obj(&ms->mnt)->id : 0U;
                switch_mnt_override = 1;
                continue;
            }
        }
        ns_ref_t *dst = (t == NS_PID) ? &pid_children
                      : (t == NS_NET) ? net_ref_mut_for_tid_locked(current_tid_val())
                      : &cur[t];
        ns_ref_t old = *dst;
        *dst = next[t];
        next[t] = old;
        if (t == NS_MNT) {
            mnt_ns_private = cur[NS_MNT].p != NULL;
            loaded_mnt_id = cur[NS_MNT].p ? obj(&cur[NS_MNT])->id : 0U;
        }
    }
    publish(proc_get_pid());
    rc = 0;
drop:
    free(prealloc_vfs);
    for (int t = 0; t < NS_NTYPES; t++) ref_drop(&next[t]);
unlock:
    pthread_mutex_unlock(&ns_mu);
    if (rc == 0) {
        if (clear_mnt_override) {
            hl_vfs_set_thread_override(NULL);
            (void)hl_ns_restore_mnt_overlays();
        } else if (switch_mnt_override && mnt_target_vfs) {
            if (mnt_id_persistable(loaded_mnt_id))
                (void)hl_ns_load_mnt_vfs_into(loaded_mnt_id, mnt_target_vfs, 1);
            hl_vfs_set_thread_override(mnt_target_vfs);
        } else if (mnt_id_persistable(loaded_mnt_id)) {
            hl_vfs_t *tmp = calloc(1, sizeof(*tmp));
            if (tmp) {
                if (hl_ns_load_mnt_vfs_into(loaded_mnt_id, tmp, 0) == 0)
                    hl_vfs_fork_import(tmp);
                free(tmp);
            }
        }
    }
out:
    hl_fd_put(&ref);
    return rc;
}

/* Handle only nsfs bind mounts. Ordinary mounts and propagation changes
 * continue through the container VFS. The binding itself pins the object. */
static int ns_lookup_procfd(const char *path, ns_obj_t **out) {
    const char *p = NULL;
    if (!strncmp(path, "/proc/self/fd/", 14)) p = path + 14;
    else if (!strncmp(path, "/proc/thread-self/fd/", 21)) p = path + 21;
    else return -2;
    if (*p < '0' || *p > '9') return -2;
    char *end = NULL;
    long fd = strtol(p, &end, 10);
    if (!end || *end != '\0' || fd < 0 || fd >= FD_TABLE_SIZE) return -2;
    hl_fd_ref_t ref = {0};
    if (hl_fd_get((int)fd, &ref) < 0) return -2;
    int hit = -2;
    if (ref.of && ref.of->ops == &ns_ops && ref.of->state) {
        ns_obj_t *objp = ref.of->state;
        *out = retain(slot_of(objp));
        hit = 0;
    }
    hl_fd_put(&ref);
    return hit;
}

int64_t hl_ns_mount(guest_t *g, uint64_t src, uint64_t dst, uint64_t flags, int unmount) {
    const uint64_t ms_bind = 0x1000, ms_remount = 0x20;
    if (!store || (unmount && !store->nbinds) ||
        (!unmount && (!(flags & ms_bind) || (flags & ms_remount)))) return INT64_MIN;
    char path[NS_PATH], source[NS_PATH], canon[NS_PATH];
    ns_obj_t *o = NULL;
    if (!unmount) {
        if (!src || guest_read_str(g, src, source, sizeof(source)) < 0) return INT64_MIN;
        if (!hl_vfs_emulates(source)) return INT64_MIN;
        int rc = ns_lookup_procfd(source, &o);
        if (rc == -2) rc = lookup(source, &o);
        if (rc < 0) return rc == -2 ? INT64_MIN : -LINUX_ENOENT;
    }
    if (!dst || guest_read_str(g, dst, path, sizeof(path)) < 0) {
        release(o);
        return -LINUX_EFAULT;
    }
    if (path[0] != '/' || !hl_vfs_emulates(path)) {
        release(o);
        return unmount ? INT64_MIN : -LINUX_EINVAL;
    }
    ns_canon_bind_path(path, canon, sizeof(canon));
    pthread_mutex_lock(&ns_mu);
    int mnt = slot(NS_MNT, mnt_ref_for_current_locked());
    int admin = (caps_for_current_locked(0)->eff >> HL_CAP_SYS_ADMIN) & 1;
    slock(&store->lock);
    ns_bind_t *b = binding(canon, mnt);
    if (!b && strcmp(canon, path) != 0) b = binding(path, mnt);
    int64_t rc = 0;
    if (unmount && !b) rc = INT64_MIN;
    else if (!admin) rc = -LINUX_EPERM;
    else if (unmount) {
        o = &store->objects[b->target];
        b->path[0] = 0;
        store->nbinds--;
    } else if (b) rc = -LINUX_EBUSY;
    else {
        rc = -LINUX_ENOSPC;
        for (int i = 0; i < NS_BINDS; i++) {
            b = &store->binds[i];
            if (b->path[0]) continue;
            store->nbinds++;
            b->mnt = mnt;
            b->target = slot_of(o);
            memcpy(b->path, canon, strlen(canon) + 1);
            o = NULL;
            rc = 0;
            break;
        }
    }
    sunlock(&store->lock);
    pthread_mutex_unlock(&ns_mu);
    release(o);
    return rc;
}


int64_t hl_ns_proc_open(const char *path, int linux_flags) {
    ns_obj_t *o;
    int rc = lookup(path, &o);
    if (rc >= 0) {
        if (linux_flags & LINUX_O_DIRECTORY) rc = -LINUX_ENOTDIR;
        else if (rc && (linux_flags & LINUX_O_NOFOLLOW) && !(linux_flags & LINUX_O_PATH)) rc = -LINUX_ELOOP;
        else if (!(linux_flags & LINUX_O_PATH) && (linux_flags & 3)) rc = -LINUX_EACCES;
        else return ns_install(o, linux_flags, -1, -1);
        release(o);
        return rc;
    }
    if (rc == -1) return -LINUX_ENOENT;
    int64_t pid = 0;
    const char *rest = proc_pid_rest(path, &pid);
    if (!rest) return INT64_MIN;
    int which;
    if (!strcmp(rest, "uid_map")) which = MAP_UID;
    else if (!strcmp(rest, "gid_map")) which = MAP_GID;
    else if (!strcmp(rest, "setgroups")) which = MAP_SETGROUPS;
    else return INT64_MIN;
    int writing = (linux_flags & 3) != 0;
    int user_slot = NS_USER;
    int sysadmin = 0;
    int can_setid = 0;
    pthread_mutex_lock(&ns_mu);
    if (pid == proc_get_pid()) {
        user_slot = active(NS_USER);
    } else if (store) {
        int slots[NS_NTYPES + 1];
        slock(&store->lock);
        int found = (task_slots(pid, slots) == 0);
        if (found) {
            user_slot = slots[NS_USER];
            if (user_slot >= NS_NTYPES) retain(user_slot);
        }
        sunlock(&store->lock);
        if (!found) {
            pthread_mutex_unlock(&ns_mu);
            return -LINUX_ENOENT;
        }
    } else {
        pthread_mutex_unlock(&ns_mu);
        return -LINUX_ENOENT;
    }
    if (pid == proc_get_pid() && store && user_slot >= NS_NTYPES)
        retain(user_slot);
    /* file_ns_capable(file, ns, CAP_SYS_ADMIN) and CAP_SET[UG]ID on parent ns. */
    sysadmin = cap_capable_in_slot_locked(user_slot, HL_CAP_SYS_ADMIN);
    if (which != MAP_SETGROUPS && store && user_slot >= NS_NTYPES) {
        int parent_slot = store->objects[user_slot].owner_slot;
        can_setid = cap_capable_in_slot_locked(parent_slot,
                        which == MAP_GID ? HL_CAP_SETGID : HL_CAP_SETUID);
    }
    pthread_mutex_unlock(&ns_mu);
    /* proc_setgroups_open(): writing requires CAP_SYS_ADMIN at open. */
    if (which == MAP_SETGROUPS && writing && !sysadmin) {
        if (store && user_slot >= NS_NTYPES) release(&store->objects[user_slot]);
        return -LINUX_EACCES;
    }
    char text[512];
    size_t len = map_text(which, user_slot, text, sizeof(text));
    int host = synthetic(text, len);
    if (host < 0) {
        int err = linux_errno();
        if (store && user_slot >= NS_NTYPES) release(&store->objects[user_slot]);
        return err;
    }
    host = high_fd(host);
    if (host < 0) {
        if (store && user_slot >= NS_NTYPES) release(&store->objects[user_slot]);
        return -LINUX_EMFILE;
    }
    map_file_t *f = calloc(1, sizeof(*f));
    if (!f) {
        close(host);
        if (store && user_slot >= NS_NTYPES) release(&store->objects[user_slot]);
        return -LINUX_ENOMEM;
    }
    f->which = which;
    f->sysadmin = sysadmin;
    f->can_setid = can_setid;
    f->user_slot = user_slot;
    f->is_self = (pid == proc_get_pid()) ? 1 : 0;
    f->target_pid = (int32_t)pid;
    if (store && user_slot >= NS_NTYPES)
        atomic_fetch_add(&open_refs[user_slot], 1);
    pthread_once(&map_file_ops_once, map_file_ops_init);
    hl_open_file_t *of = hl_open_file_create(FD_REGULAR, &map_file_ops,
        (uint32_t)(linux_flags & ~LINUX_O_CLOEXEC), f);
    if (!of) {
        if (store && user_slot >= NS_NTYPES) {
            atomic_fetch_sub(&open_refs[user_slot], 1);
            release(&store->objects[user_slot]);
        }
        free(f);
        close(host);
        return -LINUX_ENOMEM;
    }
    int gfd = hl_fd_install(of, host, (linux_flags & LINUX_O_CLOEXEC) ? LINUX_O_CLOEXEC : 0);
    if (gfd < 0) return -LINUX_EMFILE;
    pthread_mutex_lock(&fd_lock);
    if (fd_table[gfd].of == of)
        fd_table[gfd].linux_flags = linux_flags;
    pthread_mutex_unlock(&fd_lock);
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
    int r = net_ref_for_current_locked()->p != NULL;
    pthread_mutex_unlock(&ns_mu);
    return r;
}

const char *hl_ns_net_suffix(void) {
    static _Thread_local char s[32];
    pthread_mutex_lock(&ns_mu);
    const ns_ref_t *nr = net_ref_for_current_locked();
    if (nr->p) snprintf(s, sizeof(s), "-net%u", obj(nr)->id);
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
    if (len < 24 || !sa) return -LINUX_EINVAL;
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
