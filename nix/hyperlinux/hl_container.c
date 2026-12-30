/* hl_container.c — Thin C passthrough into crates/wc-hyperlinux (Rust).
 *
 * Bridges Linux syscalls in Hyper Linux (`hl`) to the native Rust container
 * runtime (`wc-hl-container` / `wc-hl-manager`):
 *  - Simulated cgroupfs v2 (`/sys/fs/cgroup`), statfs magic, getdents64, dirfd ops, inotify
 *  - Container `/proc` entries for unmodified `systemd`
 *  - Cross-box `eventfd` with transparent `SCM_RIGHTS` transfer (PipeWire / D-Bus / systemd)
 *  - Android Binder (`/dev/binder`, `/dev/hwbinder`, `/dev/vndbinder`, `/dev/binderfs/`)
 *    and `/dev/ashmem` for ARM64 Lepton / Waydroid
 *  - Container `AF_NETLINK` (`NETLINK_KOBJECT_UEVENT` / `NETLINK_ROUTE`)
 */
#include "hl_container.h"
#include "wc_hyperlinux.h"

/* Wave A2 Rust FFI extensions exported by crates/wc-hyperlinux. */
extern int32_t wc_hl_container_pid_exists(int32_t vpid);
extern int32_t wc_hl_eventfd_export_fds(const wc_hl_eventfd *handle, int32_t *out_fds);
extern int32_t wc_hl_eventfd_probe_backing_fd(int32_t raw_fd);
extern int32_t wc_hl_eventfd_adopt_fds(int32_t backing_fd, int32_t read_fd, int32_t write_fd,
    wc_hl_eventfd **out_handle, int32_t *out_poll_fd);
extern int32_t wc_hl_evdev_attach_fd(uint64_t id, int32_t transfer_fd, uint8_t *out_kind,
    int32_t *out_wake_fd, int32_t *out_transfer_fd);
extern int32_t wc_hl_binder_recv_v2_ex(uint8_t domain, uint64_t client_id,
    int32_t vpid, int32_t vtid,
    wc_hl_binder_msg_v2 *out_meta,
    uint64_t *out_async_token,
    uint8_t *payload_buf, size_t payload_cap,
    uint64_t *offsets_buf, size_t offsets_cap,
    uint8_t *sg_buf, size_t sg_cap,
    int32_t *fds_buf, size_t fds_cap,
    wc_hl_binder_ref_event *ref_events_buf, size_t ref_events_cap);
extern int32_t wc_hl_binder_async_done(uint8_t domain, uint64_t client_id,
    uint64_t async_token);
extern int32_t wc_hl_binder_handle_ref(uint8_t domain, uint64_t client_id,
    int32_t vpid, uint32_t handle, int32_t strong_delta, int32_t weak_delta);
extern int32_t wc_hl_binder_abort_txn(uint8_t domain, uint64_t client_id,
    int32_t vpid, int32_t vtid);
#include "device.h"
#include "hl_ns.h"
#include "hl_shared.h"
#include "hl_seals.h"
#include "hl_socket.h"
#include "syscall.h"
#include "syscall_fs.h"
#include "syscall_internal.h"
#include "syscall_net.h"
#include "syscall_poll.h"
#include "syscall_proc.h"
#include "syscall_signal.h"
#include "proc_emulation.h"
#include "hl_fuse_uring.h"
#include "thread.h"
#include "fd_object.h"
#include "guest.h"
#include "vfs.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <libproc.h>
#include <mach/mach_time.h>
#include <inttypes.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <sys/resource.h>
#ifdef __APPLE__
#include <net/if_mib.h>
#include <net/route.h>
#include <sys/clonefile.h>
#endif
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/event.h>
#include <sys/mman.h>
#include <sys/proc.h>
#include <sys/proc_info.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/sysctl.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>

#define LINUX_PR_SET_CHILD_SUBREAPER 36
#define LINUX_PR_GET_CHILD_SUBREAPER 37
#define LINUX_AT_REMOVEDIR 0x200
#define LINUX_MS_RDONLY      0x000001ULL
#define LINUX_MS_NOSUID      0x000002ULL
#define LINUX_MS_NOEXEC      0x000008ULL
#define LINUX_MS_REMOUNT     0x000020ULL
#define LINUX_MS_BIND        0x001000ULL
#define LINUX_MS_MOVE        0x002000ULL
#define LINUX_MS_REC         0x004000ULL
#define LINUX_MS_UNBINDABLE  (1ULL << 17)
#define LINUX_MS_PRIVATE     (1ULL << 18)
#define LINUX_MS_SLAVE       (1ULL << 19)
#define LINUX_MS_SHARED      (1ULL << 20)
#define LINUX_MNT_DETACH     2
#define LINUX_EFD_SEMAPHORE 1
#define LINUX_EFD_NONBLOCK  0x800
#define LINUX_EFD_CLOEXEC   0x80000

#define LINUX_CGROUP2_SUPER_MAGIC  0x63677270ULL
#define LINUX_PROC_SUPER_MAGIC     0x9fa0ULL
#define LINUX_SYSFS_MAGIC          0x62656572ULL
#define LINUX_TMPFS_MAGIC          0x01021994ULL
#define LINUX_BINDERFS_SUPER_MAGIC 0x6c6f6f70ULL
#define LINUX_BPF_FS_MAGIC         0xcafe4a11ULL

#define LINUX_AF_NETLINK           16
#define LINUX_NETLINK_ROUTE        0
#define LINUX_NETLINK_AUDIT        9
#define LINUX_NETLINK_KOBJECT_UEVENT 15

/* Android 64-bit Binder ioctl and command constants (aarch64-linux UAPI). */
#define BINDER_WRITE_READ                    0xc0306201U
#define BINDER_SET_IDLE_TIMEOUT              0x40086203U
#define BINDER_SET_MAX_THREADS               0x40046205U
#define BINDER_SET_IDLE_PRIORITY             0x40046206U
#define BINDER_SET_CONTEXT_MGR               0x40046207U
#define BINDER_THREAD_EXIT                   0x40046208U
#define BINDER_VERSION                       0xc0046209U
#define BINDER_GET_NODE_DEBUG_INFO           0xc018620bU
#define BINDER_GET_NODE_INFO_FOR_REF         0xc018620cU
#define BINDER_SET_CONTEXT_MGR_EXT           0x4018620dU
#define BINDER_FREEZE                        0x400c620eU
#define BINDER_GET_FROZEN_INFO               0xc00c620fU
#define BINDER_ENABLE_ONEWAY_SPAM_DETECTION  0x40046210U
#define BINDER_GET_EXTENDED_ERROR            0xc00c6211U

#define BC_TRANSACTION                       0x40406300U
#define BC_REPLY                             0x40406301U
#define BC_ACQUIRE_RESULT                    0x40046302U
#define BC_FREE_BUFFER                       0x40086303U
#define BC_INCREFS                           0x40046304U
#define BC_ACQUIRE                           0x40046305U
#define BC_RELEASE                           0x40046306U
#define BC_DECREFS                           0x40046307U
#define BC_INCREFS_DONE                      0x40106308U
#define BC_ACQUIRE_DONE                      0x40106309U
#define BC_ATTEMPT_ACQUIRE                   0x4008630aU
#define BC_REGISTER_LOOPER                   0x0000630bU
#define BC_ENTER_LOOPER                      0x0000630cU
#define BC_EXIT_LOOPER                       0x0000630dU
#define BC_REQUEST_DEATH_NOTIFICATION        0x400c630eU
#define BC_CLEAR_DEATH_NOTIFICATION          0x400c630fU
#define BC_DEAD_BINDER_DONE                  0x40086310U
#define BC_TRANSACTION_SG                    0x40486311U
#define BC_REPLY_SG                          0x40486312U
#define BC_REQUEST_FREEZE_NOTIFICATION       0x400c6313U
#define BC_CLEAR_FREEZE_NOTIFICATION         0x400c6314U
#define BC_FREEZE_NOTIFICATION_DONE          0x40086315U

#define BR_ERROR                             0x80047200U
#define BR_OK                                0x00007201U
#define BR_TRANSACTION                       0x80407202U
#define BR_REPLY                             0x80407203U
#define BR_ACQUIRE_RESULT                    0x80047204U
#define BR_DEAD_REPLY                        0x00007205U
#define BR_TRANSACTION_COMPLETE              0x00007206U
#define BR_INCREFS                           0x80107207U
#define BR_ACQUIRE                           0x80107208U
#define BR_RELEASE                           0x80107209U
#define BR_DECREFS                           0x8010720aU
#define BR_NOOP                              0x0000720cU
#define BR_SPAWN_LOOPER                      0x0000720dU
#define BR_FINISHED                          0x0000720eU
#define BR_DEAD_BINDER                       0x8008720fU
#define BR_CLEAR_DEATH_NOTIFICATION_DONE     0x80087210U
#define BR_FAILED_REPLY                      0x00007211U

#define BINDER_TYPE_BINDER                   0x73622a85U
#define BINDER_TYPE_WEAK_BINDER              0x77622a85U
#define BINDER_TYPE_HANDLE                   0x73682a85U
#define BINDER_TYPE_WEAK_HANDLE              0x77682a85U
#define BINDER_TYPE_FD                       0x66642a85U
#define BINDER_TYPE_FDA                      0x66646185U
#define BINDER_TYPE_PTR                      0x70742a85U
#define BINDER_BUFFER_FLAG_HAS_PARENT        0x01U
#define BINDER_TF_ONE_WAY                    0x01U
#define BINDER_CURRENT_PROTOCOL_VERSION      8

#define BINDER_MAX_PAYLOAD                   (1024U * 1024U)
#define BINDER_MAX_OFFSETS                   4096U
#define BINDER_MAX_SG_BUF                    (2U * 1024U * 1024U)
#define BINDER_MAX_REF_EVENTS                128U

/* Android ashmem ioctl constants (aarch64-linux + 32-bit compat aliases). */
#define ASHMEM_SET_NAME             0x41007701U
#define ASHMEM_GET_NAME             0x81007702U
#define ASHMEM_SET_SIZE             0x40087703U
#define COMPAT_ASHMEM_SET_SIZE      0x40047703U
#define ASHMEM_GET_SIZE             0x00007704U
#define ASHMEM_SET_PROT_MASK        0x40087705U
#define COMPAT_ASHMEM_SET_PROT_MASK 0x40047705U
#define ASHMEM_GET_PROT_MASK        0x00007706U
#define ASHMEM_PIN                  0x40087707U
#define ASHMEM_UNPIN                0x40087708U
#define ASHMEM_GET_PIN_STATUS       0x00007709U

static int g_active = 0;
static int32_t g_vpid = 0;
static _Atomic int g_local_subreaper;
static uint8_t g_fd_mnt_id[FD_TABLE_SIZE];
static uint8_t g_fd_is_mnt_root[FD_TABLE_SIZE];

/* Virtual UID/GID state (opt-in via HL_VIRTUAL_ROOT=1 or HL_VIRTUAL_UID/GID). */
static pthread_mutex_t g_vcred_lock = PTHREAD_MUTEX_INITIALIZER;
static int g_vcred_inited = 0;
static int g_vcred_active = 0;
static uint32_t g_vruid = 0, g_veuid = 0, g_vsuid = 0;
static uint32_t g_vrgid = 0, g_vegid = 0, g_vsgid = 0;
#define HL_VCRED_MAX_GROUPS 65536
static uint32_t *g_vgroups = NULL;
static int g_vgroups_cap = 0;
static int g_vgroups_count = 0;
static int g_vgroups_set = 0;

/* ---------- Virtual credential env parsing & groups helpers ---------- */
static int parse_strict_u32(const char *s, const char **end_out, uint32_t *out) {
    if (!s || s[0] < '0' || s[0] > '9') return -1;
    uint32_t acc = 0;
    const char *p = s;
    while (*p >= '0' && *p <= '9') {
        uint32_t d = (uint32_t)(*p - '0');
        if (acc > (UINT32_MAX - d) / 10U) return -1;
        acc = acc * 10U + d;
        p++;
    }
    if (end_out) *end_out = p;
    if (out) *out = acc;
    return 0;
}

static uint32_t parse_env_u32(const char *val, uint32_t fallback) {
    if (!val || !val[0]) return fallback;
    const char *end = NULL;
    uint32_t v = 0;
    if (parse_strict_u32(val, &end, &v) < 0 || !end || *end != '\0')
        return fallback;
    return v;
}

static int parse_vgroups_env(const char *vgrps, uint32_t **out_arr, int *out_count) {
    *out_arr = NULL;
    *out_count = 0;
    if (!vgrps || !vgrps[0]) return 0;
    int cap = 0;
    int cnt = 0;
    uint32_t *arr = NULL;
    const char *p = vgrps;
    while (*p && cnt < HL_VCRED_MAX_GROUPS) {
        while (*p == ',') p++;
        if (!*p) break;
        const char *end = NULL;
        uint32_t v = 0;
        if (parse_strict_u32(p, &end, &v) < 0 || !end || (*end != '\0' && *end != ',')) {
            /* Skip malformed or out-of-range token safely without wrapping to gid 0. */
            while (*p && *p != ',') p++;
            continue;
        }
        if (cnt >= cap) {
            int ncap = cap ? (cap < 32768 ? cap * 2 : HL_VCRED_MAX_GROUPS) : 16;
            if (ncap > HL_VCRED_MAX_GROUPS) ncap = HL_VCRED_MAX_GROUPS;
            uint32_t *narr = realloc(arr, (size_t)ncap * sizeof(uint32_t));
            if (!narr) {
                free(arr);
                return -1;
            }
            arr = narr;
            cap = ncap;
        }
        arr[cnt++] = v;
        p = end;
    }
    *out_arr = arr;
    *out_count = cnt;
    return 0;
}
/* ---------- End virtual credential env parsing & groups helpers ---------- */

static void vcred_ensure_init_locked(void) {
    if (g_vcred_inited) return;
    g_vcred_inited = 1;
    const char *vroot = getenv("HL_VIRTUAL_ROOT");
    const char *vuid = getenv("HL_VIRTUAL_UID");
    const char *vgid = getenv("HL_VIRTUAL_GID");
    int root_on = (vroot && vroot[0] != '\0' && strcmp(vroot, "0") != 0);
    int has_uid = (vuid && vuid[0] != '\0');
    int has_gid = (vgid && vgid[0] != '\0');
    if (!root_on && !has_uid && !has_gid) {
        g_vcred_active = 0;
        return;
    }
    g_vcred_active = 1;
    uint32_t base_uid = has_uid ? parse_env_u32(vuid, 0) : 0;
    uint32_t base_gid = has_gid ? parse_env_u32(vgid, 0) : 0;
    g_veuid = base_uid;
    g_vruid = parse_env_u32(getenv("HL_VIRTUAL_RUID"), base_uid);
    g_vsuid = parse_env_u32(getenv("HL_VIRTUAL_SUID"), base_uid);
    g_vegid = base_gid;
    g_vrgid = parse_env_u32(getenv("HL_VIRTUAL_RGID"), base_gid);
    g_vsgid = parse_env_u32(getenv("HL_VIRTUAL_SGID"), base_gid);
    free(g_vgroups);
    g_vgroups = NULL;
    g_vgroups_cap = 0;
    g_vgroups_count = 0;
    g_vgroups_set = 0;
    const char *vgrps = getenv("HL_VIRTUAL_GROUPS");
    if (vgrps != NULL) {
        g_vgroups_set = 1;
        uint32_t *parsed = NULL;
        int parsed_n = 0;
        if (parse_vgroups_env(vgrps, &parsed, &parsed_n) == 0) {
            g_vgroups = parsed;
            g_vgroups_cap = parsed_n;
            g_vgroups_count = parsed_n;
        }
    }
}

static void vcred_publish_to_manager(void) {
    if (!g_active || g_vpid <= 0) return;
    pthread_mutex_lock(&g_vcred_lock);
    vcred_ensure_init_locked();
    if (!g_vcred_active) {
        pthread_mutex_unlock(&g_vcred_lock);
        return;
    }
    uint32_t ru = g_vruid, eu = g_veuid, su = g_vsuid;
    uint32_t rg = g_vrgid, eg = g_vegid, sg = g_vsgid;
    pthread_mutex_unlock(&g_vcred_lock);
    (void)wc_hl_container_set_cred(g_vpid, ru, eu, su, rg, eg, sg);
}

int hl_container_vcred_active(void) {
    pthread_mutex_lock(&g_vcred_lock);
    vcred_ensure_init_locked();
    int active = g_vcred_active;
    pthread_mutex_unlock(&g_vcred_lock);
    return active;
}

uint32_t hl_container_getuid(void) {
    pthread_mutex_lock(&g_vcred_lock);
    vcred_ensure_init_locked();
    int active = g_vcred_active;
    uint32_t v = g_vruid;
    pthread_mutex_unlock(&g_vcred_lock);
    return active ? v : hl_ns_uid();
}

uint32_t hl_container_geteuid(void) {
    pthread_mutex_lock(&g_vcred_lock);
    vcred_ensure_init_locked();
    int active = g_vcred_active;
    uint32_t v = g_veuid;
    pthread_mutex_unlock(&g_vcred_lock);
    return active ? v : hl_ns_uid();
}

uint32_t hl_container_getgid(void) {
    pthread_mutex_lock(&g_vcred_lock);
    vcred_ensure_init_locked();
    int active = g_vcred_active;
    uint32_t v = g_vrgid;
    pthread_mutex_unlock(&g_vcred_lock);
    return active ? v : hl_ns_gid();
}

uint32_t hl_container_getegid(void) {
    pthread_mutex_lock(&g_vcred_lock);
    vcred_ensure_init_locked();
    int active = g_vcred_active;
    uint32_t v = g_vegid;
    pthread_mutex_unlock(&g_vcred_lock);
    return active ? v : hl_ns_gid();
}

void hl_container_getresuid(uint32_t *ruid, uint32_t *euid, uint32_t *suid) {
    pthread_mutex_lock(&g_vcred_lock);
    vcred_ensure_init_locked();
    int active = g_vcred_active;
    uint32_t r = g_vruid;
    uint32_t e = g_veuid;
    uint32_t s = g_vsuid;
    pthread_mutex_unlock(&g_vcred_lock);
    if (!active) {
        r = e = s = hl_ns_uid();
    }
    if (ruid) *ruid = r;
    if (euid) *euid = e;
    if (suid) *suid = s;
}

void hl_container_getresgid(uint32_t *rgid, uint32_t *egid, uint32_t *sgid) {
    pthread_mutex_lock(&g_vcred_lock);
    vcred_ensure_init_locked();
    int active = g_vcred_active;
    uint32_t r = g_vrgid;
    uint32_t e = g_vegid;
    uint32_t s = g_vsgid;
    pthread_mutex_unlock(&g_vcred_lock);
    if (!active) {
        r = e = s = hl_ns_gid();
    }
    if (rgid) *rgid = r;
    if (egid) *egid = e;
    if (sgid) *sgid = s;
}

int64_t hl_container_setuid(uint32_t uid) {
    pthread_mutex_lock(&g_vcred_lock);
    vcred_ensure_init_locked();
    if (!g_vcred_active) {
        pthread_mutex_unlock(&g_vcred_lock);
        return 0;
    }
    if (uid != (uint32_t)-1) {
        if (g_veuid == 0) {
            g_vruid = uid;
            g_veuid = uid;
            g_vsuid = uid;
        } else {
            g_veuid = uid;
        }
    }
    pthread_mutex_unlock(&g_vcred_lock);
    vcred_publish_to_manager();
    return 0;
}

int64_t hl_container_setgid(uint32_t gid) {
    pthread_mutex_lock(&g_vcred_lock);
    vcred_ensure_init_locked();
    if (!g_vcred_active) {
        pthread_mutex_unlock(&g_vcred_lock);
        return 0;
    }
    if (gid != (uint32_t)-1) {
        if (g_veuid == 0 || g_vegid == 0) {
            g_vrgid = gid;
            g_vegid = gid;
            g_vsgid = gid;
        } else {
            g_vegid = gid;
        }
    }
    pthread_mutex_unlock(&g_vcred_lock);
    vcred_publish_to_manager();
    return 0;
}

int64_t hl_container_setreuid(uint32_t ruid, uint32_t euid) {
    pthread_mutex_lock(&g_vcred_lock);
    vcred_ensure_init_locked();
    if (!g_vcred_active) {
        pthread_mutex_unlock(&g_vcred_lock);
        return 0;
    }
    uint32_t old_ruid = g_vruid;
    if (ruid != (uint32_t)-1) g_vruid = ruid;
    if (euid != (uint32_t)-1) g_veuid = euid;
    if (ruid != (uint32_t)-1 || (euid != (uint32_t)-1 && euid != old_ruid)) {
        g_vsuid = g_veuid;
    }
    pthread_mutex_unlock(&g_vcred_lock);
    vcred_publish_to_manager();
    return 0;
}

int64_t hl_container_setregid(uint32_t rgid, uint32_t egid) {
    pthread_mutex_lock(&g_vcred_lock);
    vcred_ensure_init_locked();
    if (!g_vcred_active) {
        pthread_mutex_unlock(&g_vcred_lock);
        return 0;
    }
    uint32_t old_rgid = g_vrgid;
    if (rgid != (uint32_t)-1) g_vrgid = rgid;
    if (egid != (uint32_t)-1) g_vegid = egid;
    if (rgid != (uint32_t)-1 || (egid != (uint32_t)-1 && egid != old_rgid)) {
        g_vsgid = g_vegid;
    }
    pthread_mutex_unlock(&g_vcred_lock);
    vcred_publish_to_manager();
    return 0;
}

int64_t hl_container_setresuid(uint32_t ruid, uint32_t euid, uint32_t suid) {
    pthread_mutex_lock(&g_vcred_lock);
    vcred_ensure_init_locked();
    if (!g_vcred_active) {
        pthread_mutex_unlock(&g_vcred_lock);
        return 0;
    }
    if (ruid != (uint32_t)-1) g_vruid = ruid;
    if (euid != (uint32_t)-1) g_veuid = euid;
    if (suid != (uint32_t)-1) g_vsuid = suid;
    pthread_mutex_unlock(&g_vcred_lock);
    vcred_publish_to_manager();
    return 0;
}

int64_t hl_container_setresgid(uint32_t rgid, uint32_t egid, uint32_t sgid) {
    pthread_mutex_lock(&g_vcred_lock);
    vcred_ensure_init_locked();
    if (!g_vcred_active) {
        pthread_mutex_unlock(&g_vcred_lock);
        return 0;
    }
    if (rgid != (uint32_t)-1) g_vrgid = rgid;
    if (egid != (uint32_t)-1) g_vegid = egid;
    if (sgid != (uint32_t)-1) g_vsgid = sgid;
    pthread_mutex_unlock(&g_vcred_lock);
    vcred_publish_to_manager();
    return 0;
}

int64_t hl_container_setgroups(guest_t *g, int size, uint64_t list_gva) {
    if (size < 0 || size > HL_VCRED_MAX_GROUPS) return -LINUX_EINVAL;
    uint32_t *tmp = NULL;
    if (size > 0) {
        tmp = malloc((size_t)size * sizeof(uint32_t));
        if (!tmp) return -LINUX_ENOMEM;
        if (guest_read(g, list_gva, tmp, (size_t)size * sizeof(uint32_t)) < 0) {
            free(tmp);
            return -LINUX_EFAULT;
        }
    }
    pthread_mutex_lock(&g_vcred_lock);
    vcred_ensure_init_locked();
    if (!g_vcred_active) {
        pthread_mutex_unlock(&g_vcred_lock);
        free(tmp);
        return -LINUX_EPERM;
    }
    uint32_t *old = g_vgroups;
    g_vgroups = tmp;
    g_vgroups_cap = size;
    g_vgroups_count = size;
    g_vgroups_set = 1;
    pthread_mutex_unlock(&g_vcred_lock);
    free(old);
    return 0;
}

int64_t hl_container_getgroups(guest_t *g, int size, uint64_t list_gva) {
    if (size < 0) return -LINUX_EINVAL;
    uint32_t small_buf[64];
    uint32_t *heap_buf = NULL;
    uint32_t *tmp = small_buf;
    int n = 0;
    int set = 0;
    pthread_mutex_lock(&g_vcred_lock);
    vcred_ensure_init_locked();
    set = g_vgroups_set;
    n = g_vgroups_count;
    if (set && size > 0 && size >= n && n > 0) {
        if (n > 64) {
            heap_buf = malloc((size_t)n * sizeof(uint32_t));
            if (!heap_buf) {
                pthread_mutex_unlock(&g_vcred_lock);
                return -LINUX_ENOMEM;
            }
            tmp = heap_buf;
        }
        memcpy(tmp, g_vgroups, (size_t)n * sizeof(uint32_t));
    }
    pthread_mutex_unlock(&g_vcred_lock);
    if (!set) {
        free(heap_buf);
        return 0;
    }
    if (size == 0) {
        free(heap_buf);
        return n;
    }
    if (size < n) {
        free(heap_buf);
        return -LINUX_EINVAL;
    }
    int wr_rc = (n > 0) ? guest_write(g, list_gva, tmp, (size_t)n * sizeof(uint32_t)) : 0;
    free(heap_buf);
    if (wr_rc < 0) return -LINUX_EFAULT;
    return n;
}

int hl_container_in_group(uint32_t gid) {
    pthread_mutex_lock(&g_vcred_lock);
    vcred_ensure_init_locked();
    int found = 0;
    if (g_vcred_active && g_vgroups_set && g_vgroups) {
        for (int i = 0; i < g_vgroups_count; i++) {
            if (g_vgroups[i] == gid) {
                found = 1;
                break;
            }
        }
    }
    pthread_mutex_unlock(&g_vcred_lock);
    return found;
}

int hl_container_get_peer_cred(int32_t host_pid, int32_t *out_pid,
                               uint32_t *out_uid, uint32_t *out_gid) {
    if (!out_pid || !out_uid || !out_gid) return 0;
    int vcred = hl_container_vcred_active();
    if (!g_active && !vcred) return 0;
    if (g_active && host_pid > 0) {
        int32_t vpid = 0;
        uint32_t uid = 0, gid = 0;
        if (wc_hl_container_get_peer_cred(host_pid, &vpid, &uid, &gid) == 0) {
            *out_pid = vpid;
            if (vcred) {
                *out_uid = uid;
                *out_gid = gid;
            }
            return 1;
        }
    }
    if (host_pid == (int32_t)getpid()) {
        *out_pid = (int32_t)proc_get_pid();
        if (vcred) {
            *out_uid = hl_container_geteuid();
            *out_gid = hl_container_getegid();
        }
        return 1;
    }
    return 0;
}

static int is_vcred_env_key(const char *entry) {
    return strncmp(entry, "HL_VIRTUAL_ROOT=", 16) == 0 ||
           strncmp(entry, "HL_VIRTUAL_UID=", 15) == 0 ||
           strncmp(entry, "HL_VIRTUAL_RUID=", 16) == 0 ||
           strncmp(entry, "HL_VIRTUAL_SUID=", 16) == 0 ||
           strncmp(entry, "HL_VIRTUAL_GID=", 15) == 0 ||
           strncmp(entry, "HL_VIRTUAL_RGID=", 16) == 0 ||
           strncmp(entry, "HL_VIRTUAL_SGID=", 16) == 0 ||
           strncmp(entry, "HL_VIRTUAL_GROUPS=", 18) == 0;
}

char **hl_container_fork_envp(char *const *base_env) {
    pthread_mutex_lock(&g_vcred_lock);
    vcred_ensure_init_locked();
    if (!g_vcred_active) {
        pthread_mutex_unlock(&g_vcred_lock);
        return NULL;
    }
    uint32_t ru = g_vruid, eu = g_veuid, su = g_vsuid;
    uint32_t rg = g_vrgid, eg = g_vegid, sg = g_vsgid;
    int grps_set = g_vgroups_set;
    int grps_n = g_vgroups_count;
    uint32_t *grps = NULL;
    if (grps_n > 0 && g_vgroups) {
        grps = malloc((size_t)grps_n * sizeof(uint32_t));
        if (!grps) {
            pthread_mutex_unlock(&g_vcred_lock);
            return NULL;
        }
        memcpy(grps, g_vgroups, (size_t)grps_n * sizeof(uint32_t));
    } else {
        grps_n = 0;
    }
    pthread_mutex_unlock(&g_vcred_lock);

    size_t base_count = 0;
    if (base_env) {
        while (base_env[base_count] != NULL) base_count++;
    }
    if (base_count > (SIZE_MAX / sizeof(char *)) - 9U) {
        free(grps);
        return NULL;
    }
    char **envp = calloc(base_count + 9, sizeof(char *));
    if (!envp) {
        free(grps);
        return NULL;
    }

    size_t n = 0;
    if (base_env) {
        for (size_t i = 0; i < base_count; i++) {
            if (is_vcred_env_key(base_env[i])) continue;
            envp[n] = strdup(base_env[i]);
            if (!envp[n]) {
                free(grps);
                hl_container_fork_envp_free(envp);
                return NULL;
            }
            n++;
        }
    }

    char buf[64];
    const struct { const char *k; uint32_t v; } kvs[7] = {
        { "HL_VIRTUAL_ROOT", 1 },
        { "HL_VIRTUAL_UID",  eu },
        { "HL_VIRTUAL_RUID", ru },
        { "HL_VIRTUAL_SUID", su },
        { "HL_VIRTUAL_GID",  eg },
        { "HL_VIRTUAL_RGID", rg },
        { "HL_VIRTUAL_SGID", sg },
    };
    for (size_t i = 0; i < 7; i++) {
        snprintf(buf, sizeof(buf), "%s=%u", kvs[i].k, kvs[i].v);
        envp[n] = strdup(buf);
        if (!envp[n]) {
            free(grps);
            hl_container_fork_envp_free(envp);
            return NULL;
        }
        n++;
    }
    if (grps_set) {
        size_t gcap = 19U + (size_t)grps_n * 11U;
        char *gbuf = malloc(gcap);
        if (!gbuf) {
            free(grps);
            hl_container_fork_envp_free(envp);
            return NULL;
        }
        size_t pos = (size_t)snprintf(gbuf, gcap, "HL_VIRTUAL_GROUPS=");
        for (int i = 0; i < grps_n; i++) {
            int wn = snprintf(gbuf + pos, gcap - pos, "%s%u", i ? "," : "", grps[i]);
            if (wn <= 0 || (size_t)wn >= gcap - pos) break;
            pos += (size_t)wn;
        }
        envp[n++] = gbuf;
    }
    free(grps);
    envp[n] = NULL;
    return envp;
}

void hl_container_fork_envp_free(char **envp) {
    if (!envp) return;
    for (size_t i = 0; envp[i] != NULL; i++) {
        free(envp[i]);
    }
    free(envp);
}

static int host_err_to_linux(int32_t neg_host_err) {
    if (neg_host_err >= 0) return neg_host_err;
    errno = -neg_host_err;
    return (int)linux_errno();
}

static const char *cgroup_rel(const char *path) {
    if (!path) return NULL;
    if (strcmp(path, "/sys/fs/cgroup") == 0) return "/";
    if (strncmp(path, "/sys/fs/cgroup/", 15) == 0) return path + 14;
    return NULL;
}

/* Stat a virtual cgroup path, handling write-only cgroup.kill (where the
 * daemon's stat() calls read_control_file() and returns -EACCES after
 * confirming the parent cgroup directory exists). */
static int cgroup_is_pressure_rel(const char *rel) {
    if (!rel) return 0;
    size_t len = strlen(rel);
    return (len >= 16 && strcmp(rel + len - 16, "/memory.pressure") == 0) ||
           (len >= 13 && strcmp(rel + len - 13, "/cpu.pressure") == 0) ||
           (len >= 12 && strcmp(rel + len - 12, "/io.pressure") == 0);
}

static int32_t cgroup_stat_compat(const char *rel, wc_hl_vfs_stat *out) {
    if (cgroup_is_pressure_rel(rel)) {
        const char *slash = strrchr(rel, '/');
        char parent[LINUX_PATH_MAX];
        if (!slash || slash == rel) {
            strcpy(parent, "/");
        } else {
            size_t plen = (size_t)(slash - rel);
            if (plen >= sizeof(parent)) return -ENAMETOOLONG;
            memcpy(parent, rel, plen);
            parent[plen] = '\0';
        }
        wc_hl_vfs_stat pst;
        int32_t prc = wc_hl_cgroup_stat(parent, &pst);
        if (prc == 0 && pst.is_dir) {
            out->ino = (pst.ino << 8) | 0x33ULL;
            out->is_dir = 0;
            out->mode = 0100666U;
            out->size = 0;
            out->nlink = 1;
            return 0;
        }
    }
    int32_t rc = wc_hl_cgroup_stat(rel, out);
    if (rc == -EACCES && rel) {
        size_t rlen = strlen(rel);
        if (rlen >= 12 && strcmp(rel + rlen - 12, "/cgroup.kill") == 0) {
            char parent[LINUX_PATH_MAX];
            size_t plen = rlen - 12;
            if (plen == 0) {
                parent[0] = '/';
                parent[1] = '\0';
            } else if (plen < sizeof(parent)) {
                memcpy(parent, rel, plen);
                parent[plen] = '\0';
            } else {
                return rc;
            }
            wc_hl_vfs_stat pst;
            int32_t prc = wc_hl_cgroup_stat(parent, &pst);
            if (prc == 0 && pst.is_dir) {
                out->ino = (pst.ino << 8) | 8ULL;
                out->is_dir = 0;
                out->mode = 0100200U;
                out->size = 0;
                out->nlink = 1;
                return 0;
            }
        }
    }
    return rc;
}

static int is_container_proc_path(const char *path) {
    if (!path || strncmp(path, "/proc/", 6) != 0) return 0;
    const char *rest = path + 6;
    if (strcmp(rest, "filesystems") == 0 ||
        strcmp(rest, "cgroups") == 0 ||
        strcmp(rest, "cmdline") == 0 ||
        strcmp(rest, "mounts") == 0 ||
        strcmp(rest, "diskstats") == 0 ||
        strcmp(rest, "sys/kernel/random/boot_id") == 0 ||
        strcmp(rest, "sys/kernel/pid_max") == 0 ||
        strcmp(rest, "sys/fs/nr_open") == 0 ||
        strcmp(rest, "sys/kernel/osrelease") == 0 ||
        strcmp(rest, "sys/kernel/hostname") == 0 ||
        strcmp(rest, "sys/kernel/domainname") == 0) {
        return 1;
    }
    if (strcmp(rest, "self/cgroup") == 0 ||
        strcmp(rest, "thread-self/cgroup") == 0 ||
        strcmp(rest, "self/mountinfo") == 0 ||
        strcmp(rest, "self/mounts") == 0 ||
        strcmp(rest, "self/loginuid") == 0 ||
        strcmp(rest, "self/sessionid") == 0 ||
        strcmp(rest, "self/oom_score_adj") == 0) {
        return 1;
    }
    if (rest[0] >= '1' && rest[0] <= '9') {
        const char *slash = strchr(rest, '/');
        if (slash) {
            const char *sub = slash + 1;
            if (strncmp(sub, "task/", 5) == 0) {
                const char *tslash = strchr(sub + 5, '/');
                if (tslash) sub = tslash + 1;
            }
            if (strcmp(sub, "cgroup") == 0 ||
                strcmp(sub, "comm") == 0 ||
                strcmp(sub, "cmdline") == 0 ||
                strcmp(sub, "stat") == 0 ||
                strcmp(sub, "statm") == 0 ||
                strcmp(sub, "io") == 0 ||
                strcmp(sub, "status") == 0 ||
                strcmp(sub, "environ") == 0 ||
                strcmp(sub, "oom_score_adj") == 0 ||
                strcmp(sub, "sched") == 0 ||
                strcmp(sub, "mountinfo") == 0 ||
                strcmp(sub, "mounts") == 0) {
                return 1;
            }
        }
    }
    return 0;
}

static int make_temp_backing_fd(size_t initial_size) {
    char tmpl[] = "/tmp/hl-ct-XXXXXX";
    int fd = mkstemp(tmpl);
    if (fd < 0) return -1;
    unlink(tmpl);
    if (initial_size > 0) {
        if (ftruncate(fd, (off_t)initial_size) < 0) {
            close(fd);
            return -1;
        }
    }
    int fl = fcntl(fd, F_GETFD);
    if (fl >= 0) fcntl(fd, F_SETFD, fl | FD_CLOEXEC);
    return fd;
}

static int make_synthetic_fd(const uint8_t *data, size_t len) {
    int fd = make_temp_backing_fd(0);
    if (fd < 0) return -1;
    if (len > 0) {
        size_t off = 0;
        while (off < len) {
            ssize_t n = write(fd, data + off, len - off);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) { close(fd); return -1; }
            off += (size_t)n;
        }
        if (lseek(fd, 0, SEEK_SET) < 0) { close(fd); return -1; }
    }
    return fd;
}

void hl_container_sync_binds(void) {
    if (!g_active || g_vpid <= 0) return;
    if (hl_vfs_mode() != HL_FS_ROOTED) return;
    if (hl_ns_in_private_mnt_ns()) return;
    wc_hl_bind_entry *entries = calloc(HL_VFS_MAX_MOUNTS, sizeof(*entries));
    if (!entries) return;
    size_t count = 0;
    int32_t rc = wc_hl_container_list_binds(g_vpid, entries, HL_VFS_MAX_MOUNTS, &count);
    if (rc == 0) {
        size_t n = (count < HL_VFS_MAX_MOUNTS) ? count : HL_VFS_MAX_MOUNTS;
        for (size_t i = 0; i < n; i++) {
            if (entries[i].guest_path[0] == '/' && entries[i].host_path[0] == '/') {
                (void)hl_vfs_upsert_bind(entries[i].guest_path, entries[i].host_path, 0);
            }
        }
    }
    free(entries);
}

void hl_container_init(const char *elf_path) {
    int32_t rc = wc_hl_container_connect(NULL);
    if (rc != 1) {
        g_active = 0;
        g_vpid = 0;
        return;
    }
    const char *exe = (elf_path && elf_path[0]) ? elf_path : "/bin/hl-guest";
    const char *slash = strrchr(exe, '/');
    const char *comm = (slash && slash[1]) ? slash + 1 : exe;
    int32_t parent_vpid = 0;
    const char *env_ppid = getenv("HL_CONTAINER_PARENT_VPID");
    if (env_ppid && env_ppid[0]) parent_vpid = atoi(env_ppid);
    int32_t vpid = wc_hl_container_register((int32_t)getpid(), parent_vpid, 0, comm, exe);
    if (vpid > 0) {
        g_active = 1;
        g_vpid = vpid;
        proc_set_identity((int64_t)vpid, vpid == 1 ? 0 : 1);
        hl_ns_republish_pid((int64_t)vpid);
        if (vpid == 1) {
            g_local_subreaper = 1;
            proc_set_subreaper(1);
        }
        while (proc_alloc_pid() <= vpid) {}
        hl_container_sync_binds();
        (void)hl_ns_restore_mnt_overlays();
        vcred_publish_to_manager();
    } else {
        wc_hl_container_disconnect();
        g_active = 0;
        g_vpid = 0;
    }
}

int32_t hl_container_register_thread(void) {
    int32_t tid = wc_hl_container_register((int32_t)getpid(), g_vpid, HL_CLONE_THREAD, "", "");
    /* Older managers deduplicate by host PID. Never retire the leader as a worker. */
    return tid == g_vpid ? -1 : tid;
}

void hl_container_unregister_thread(int32_t tid) {
    (void)wc_hl_container_exit(tid, 0);
}

int32_t hl_container_pre_register_child(pid_t child_host_pid, uint64_t clone_flags) {
    if (!g_active || g_vpid <= 0 || child_host_pid <= 0) return -1;
    const char *exe = proc_get_elf_path();
    if (!exe || !exe[0]) exe = "/bin/hl-child";
    const char *slash = strrchr(exe, '/');
    const char *comm = (slash && slash[1]) ? slash + 1 : exe;
    uint64_t eff_flags = clone_flags;
    if (!(eff_flags & HL_CLONE_NEWNS) && hl_ns_thread_private_mnt_ns()) {
        eff_flags |= HL_CLONE_NEWNS;
    }
    int32_t vpid = wc_hl_container_register((int32_t)child_host_pid, g_vpid, eff_flags, comm, exe);
    if (vpid < 0 && eff_flags != clone_flags && vpid == -EPERM) {
        vpid = wc_hl_container_register((int32_t)child_host_pid, g_vpid, clone_flags, comm, exe);
    }
    return vpid;
}

int64_t hl_container_unshare(uint64_t flags) {
    uint64_t ns_flags = flags & HL_CLONE_NEWNS_ANY;
    if (!ns_flags || !g_active || g_vpid <= 0) return 0;
    int32_t rc = wc_hl_container_unshare(g_vpid, ns_flags);
    return (rc < 0) ? host_err_to_linux(rc) : 0;
}

void hl_container_sync_proc_idmap(int32_t target_pid, int which,
                                  const uint8_t *data, size_t len) {
    if (!g_active || g_vpid <= 0 || !data || len == 0) return;
    const char *leaf = (which == HL_IDMAP_UID) ? "uid_map"
                     : (which == HL_IDMAP_GID) ? "gid_map"
                     : "setgroups";
    char path[64];
    if (target_pid <= 0) {
        snprintf(path, sizeof(path), "/proc/self/%s", leaf);
    } else {
        snprintf(path, sizeof(path), "/proc/%d/%s", target_pid, leaf);
    }
    (void)wc_hl_proc_write(g_vpid, path, data, len);
}

void hl_container_init_child(void) {
    if (g_active) return;
    int32_t rc = wc_hl_container_connect(NULL);
    if (rc != 1) {
        g_active = 0;
        g_vpid = 0;
        return;
    }
    const char *exe = proc_get_elf_path();
    if (!exe || !exe[0]) exe = "/bin/hl-child";
    const char *slash = strrchr(exe, '/');
    const char *comm = (slash && slash[1]) ? slash + 1 : exe;
    int32_t vpid = wc_hl_container_register((int32_t)getpid(), (int32_t)proc_get_ppid(), 0, comm, exe);
    if (vpid > 0) {
        g_active = 1;
        g_vpid = vpid;
    } else {
        wc_hl_container_disconnect();
        g_active = 0;
        g_vpid = 0;
    }
}

void hl_container_post_fork(void) {
    hl_container_init_child();
    hl_container_binder_detach_on_fork();
    if (!hl_ns_in_private_mnt_ns()) {
        hl_container_sync_binds();
    }
    hl_ns_post_fork_sync();
    vcred_publish_to_manager();
}

void hl_container_update_exec(const char *guest_path, const char *const *argv, int argc) {
    hl_container_overlay_flush_open_fds();
    if (!g_active || g_vpid <= 0 || !guest_path || !guest_path[0]) return;
    const char *slash = strrchr(guest_path, '/');
    const char *base = (slash && slash[1]) ? slash + 1 : guest_path;
    char comm[16];
    snprintf(comm, sizeof(comm), "%.15s", base);
    (void)wc_hl_container_update_exec(g_vpid, comm, guest_path, argv,
                                      (size_t)(argc > 0 ? argc : 0));
}

int hl_container_host_exec_prepare(const char *host_path, char *sbpl_out, size_t sbpl_cap) {
    if (!g_active || g_vpid <= 0) return WC_HL_HOST_EXEC_UNRESTRICTED;
    int32_t rc = wc_hl_container_host_exec_check(g_vpid, host_path);
    if (rc < 0) return host_err_to_linux(rc);
    if (rc == (int32_t)WC_HL_HOST_EXEC_UNRESTRICTED) {
        if (sbpl_out && sbpl_cap > 0) sbpl_out[0] = '\0';
        return (int)WC_HL_HOST_EXEC_UNRESTRICTED;
    }
    if (rc == (int32_t)WC_HL_HOST_EXEC_SANDBOXED) {
        if (!sbpl_out || sbpl_cap == 0) return -LINUX_EINVAL;
        size_t out_len = 0;
        int32_t src = wc_hl_container_host_exec_sbpl(g_vpid, host_path, sbpl_out, sbpl_cap, &out_len);
        if (src < 0) return host_err_to_linux(src);
        return (int)WC_HL_HOST_EXEC_SANDBOXED;
    }
    return -LINUX_EPERM;
}

static const char *find_rlimit_directive(const char *sbpl) {
    if (!sbpl) return NULL;
    static const char prefix[] = "; wc-hl-rlimit:";
    const size_t plen = sizeof(prefix) - 1;
    const char *p = sbpl;
    while (*p) {
        if (strncmp(p, prefix, plen) == 0)
            return p + plen;
        while (*p && *p != '\n') p++;
        if (*p == '\n') p++;
    }
    return NULL;
}

int hl_container_host_exec_has_rlimits(const char *sbpl);
void hl_container_apply_host_exec_rlimits(const char *sbpl);

int hl_container_host_exec_has_rlimits(const char *sbpl) {
    return find_rlimit_directive(sbpl) != NULL;
}

static void apply_one_host_rlimit(int resource, uint64_t val) {
    struct rlimit cur;
    rlim_t clamped = (rlim_t)val;
    if (getrlimit(resource, &cur) == 0 &&
        cur.rlim_max != RLIM_INFINITY &&
        clamped > cur.rlim_max) {
        clamped = cur.rlim_max;
    }
    struct rlimit rl;
    rl.rlim_cur = clamped;
    rl.rlim_max = clamped;
    (void)setrlimit(resource, &rl);
}

/* Async-signal-safe: parses `; wc-hl-rlimit: ...` from SBPL and applies
 * POSIX setrlimit() caps inside the pre-exec native Mach-O child process. */
void hl_container_apply_host_exec_rlimits(const char *sbpl) {
    const char *p = find_rlimit_directive(sbpl);
    if (!p) return;
    while (*p && *p != '\n') {
        while (*p == ' ' || *p == '\t') p++;
        if (!*p || *p == '\n') break;
        const char *kstart = p;
        while (*p && *p != '=' && *p != ' ' && *p != '\t' && *p != '\n') p++;
        size_t klen = (size_t)(p - kstart);
        if (*p != '=') {
            while (*p && *p != ' ' && *p != '\t' && *p != '\n') p++;
            continue;
        }
        p++; /* skip '=' */
        uint64_t val = 0;
        int any_digit = 0;
        while (*p >= '0' && *p <= '9') {
            uint64_t d = (uint64_t)(*p - '0');
            if (val <= (UINT64_MAX - d) / 10ULL)
                val = val * 10ULL + d;
            else
                val = UINT64_MAX;
            any_digit = 1;
            p++;
        }
        if (!any_digit) continue;
        if (klen == 6 && strncmp(kstart, "nofile", 6) == 0) {
            apply_one_host_rlimit(RLIMIT_NOFILE, val);
        } else if (klen == 2 && strncmp(kstart, "as", 2) == 0) {
            apply_one_host_rlimit(RLIMIT_AS, val);
        } else if (klen == 5 && strncmp(kstart, "nproc", 5) == 0) {
            apply_one_host_rlimit(RLIMIT_NPROC, val);
        } else if (klen == 3 && strncmp(kstart, "cpu", 3) == 0) {
            apply_one_host_rlimit(RLIMIT_CPU, val);
        } else if (klen == 5 && strncmp(kstart, "fsize", 5) == 0) {
            apply_one_host_rlimit(RLIMIT_FSIZE, val);
        } else if (klen == 4 && strncmp(kstart, "core", 4) == 0) {
            apply_one_host_rlimit(RLIMIT_CORE, val);
        }
    }
}

void hl_container_exit(int wait_status) {
    hl_container_overlay_flush_open_fds();
    if (g_active && g_vpid > 0) {
        (void)wc_hl_container_exit(g_vpid, wait_status);
        wc_hl_container_disconnect();
        g_active = 0;
        g_vpid = 0;
    }
}

int hl_container_active(void) { return g_active; }
int32_t hl_container_vpid(void) { return g_vpid; }

int32_t hl_container_vtid(void) {
    if (current_thread && current_thread->guest_tid > 0) {
        return (int32_t)current_thread->guest_tid;
    }
    int64_t p = proc_get_pid();
    if (p > 0) return (int32_t)p;
    return (g_vpid > 0) ? g_vpid : (int32_t)getpid();
}

int32_t hl_container_resolve_pid(int32_t vpid) {
    if (!g_active || vpid <= 0) return -LINUX_ESRCH;
    int32_t host_pid = wc_hl_container_resolve_pid(vpid);
    if (host_pid < 0) return (int32_t)host_err_to_linux(host_pid);
    if (host_pid == 0) return -LINUX_ESRCH;
    return host_pid;
}

int hl_container_pid_exists(int32_t vpid) {
    if (!g_active || vpid <= 0) return 0;
    return wc_hl_container_pid_exists(vpid) == 0 ? 1 : 0;
}

static int hl_container_query_proc_stat(int32_t target_vpid,
                                        int32_t *out_ppid,
                                        int32_t *out_pgid) {
    if (!g_active || g_vpid <= 0 || target_vpid <= 0) return -ESRCH;
    char path[48];
    char buf[1024];
    size_t len = 0;
    snprintf(path, sizeof(path), "/proc/%d/stat", target_vpid);
    int32_t rc = wc_hl_proc_read(g_vpid, path, (uint8_t *)buf, sizeof(buf) - 1, &len);
    if (rc < 0) return (int)rc;
    if (len >= sizeof(buf)) len = sizeof(buf) - 1;
    buf[len] = '\0';
    /* comm may contain spaces and ')'; parse fields starting after the last ')'. */
    const char *end = strrchr(buf, ')');
    int ppid = 0, pgid = 0;
    if (!end || sscanf(end + 1, " %*c %d %d", &ppid, &pgid) != 2) return -EIO;
    if (out_ppid) *out_ppid = (int32_t)ppid;
    if (out_pgid) *out_pgid = (int32_t)pgid;
    return 0;
}

int32_t hl_container_get_ppid(void) {
    if (!g_active || g_vpid <= 0) return -1;
    if (proc_get_pid() != (int64_t)g_vpid) return -1;
    int32_t ppid = 0;
    if (hl_container_query_proc_stat(g_vpid, &ppid, NULL) == 0 && ppid > 0) {
        return ppid;
    }
    return -1;
}

int32_t hl_container_get_pgid(int32_t target_vpid) {
    if (!g_active || g_vpid <= 0 || target_vpid <= 0) return -1;
    int32_t pgid = 0;
    if (hl_container_query_proc_stat(target_vpid, NULL, &pgid) == 0 && pgid > 0) {
        return pgid;
    }
    return -1;
}

static uint32_t hl_container_sender_uid(void) {
    if (hl_container_vcred_active()) {
        return hl_container_geteuid();
    }
    const char *ar = getenv("HL_ANDROID_ROOT");
    if (ar && ar[0] != '\0' && strcmp(ar, "0") != 0) {
        return 0;
    }
    return hl_ns_uid_from_native((uint32_t)geteuid());
}

int hl_container_rewrite_proc_root(const char *path, char *out_path, size_t out_cap) {
    if (!path || !out_path || out_cap < 2) return 0;
    if (strncmp(path, "/proc/", 6) != 0) return 0;
    const char *p = path + 6;
    if (strncmp(p, "self/", 5) == 0) {
        p += 5;
    } else {
        const char *q = p;
        while (*q >= '0' && *q <= '9') q++;
        if (q == p || *q != '/') return 0;
        p = q + 1;
    }
    if (strcmp(p, "root") == 0) {
        out_path[0] = '/';
        out_path[1] = '\0';
        return 1;
    }
    if (strncmp(p, "root/", 5) == 0) {
        const char *rest = p + 4; /* includes leading '/' */
        size_t len = strlen(rest);
        if (len >= out_cap) return 0;
        memcpy(out_path, rest, len + 1);
        return 1;
    }
    return 0;
}

/* =========================================================================
 * prctl / mount / umount2
 * ========================================================================= */

/* Bionic names the mapping before publishing the diagnostic text. */
typedef struct { uint64_t addr, len; } abort_vma_t;
static _Atomic(abort_vma_t) abort_vma;

void hl_abort_vma_reset(void) {
    atomic_store(&abort_vma, ((abort_vma_t){0}));
}

void hl_abort_vma_name(guest_t *g, uint64_t addr, uint64_t len, uint64_t name) {
    char label[sizeof("abort message") + 1];
    if (name && addr && len <= UINT64_MAX - addr &&
        guest_read_str(g, name, label, sizeof(label)) >= 0 &&
        strcmp(label, "abort message") == 0) {
        atomic_store(&abort_vma, ((abort_vma_t){addr, len}));
    } else {
        abort_vma_t old = atomic_load(&abort_vma);
        if (old.addr == addr)
            atomic_compare_exchange_strong(&abort_vma, &old, ((abort_vma_t){0}));
    }
}

void hl_abort_message(guest_t *g, char *out, size_t cap) {
    abort_vma_t vma = atomic_load(&abort_vma);
    if (!cap) return;
    out[0] = 0;
    if (vma.len <= 24) return;
    uint64_t addr = vma.addr + 24, avail = 0;
    if (!guest_ptr_avail(g, addr, &avail)) return;
    size_t n = vma.len - 24;
    if (n > avail) n = avail;
    if (n >= cap) n = cap - 1;
    /* guest_read also guards against faults on truncatable mappings. */
    if (!n || guest_read(g, addr, out, n) < 0) {
        out[0] = 0;
        return;
    }
    out[n] = 0;
    for (size_t i = 0; out[i]; i++) {
        unsigned char c = (unsigned char)out[i];
        if (c < 32 || c > 126 || c == '"' || c == '\\') out[i] = '?';
    }
}

int hl_container_prctl(guest_t *g, int option, uint64_t a2, int64_t *result) {
    if (option == LINUX_PR_SET_CHILD_SUBREAPER) {
        int en = (a2 != 0) ? 1 : 0;
        if (g_active && g_vpid > 0) {
            int32_t rc = wc_hl_container_set_subreaper(g_vpid, en);
            *result = (rc < 0) ? host_err_to_linux(rc) : 0;
        } else {
            *result = 0;
        }
        if (*result == 0) {
            g_local_subreaper = en;
            proc_set_subreaper((en || g_vpid == 1) && g_active ? g_vpid : 0);
        }
        return 1;
    }
    if (option == LINUX_PR_GET_CHILD_SUBREAPER) {
        int32_t val = g_local_subreaper;
        if (g_active && g_vpid > 0) {
            int32_t rc = wc_hl_container_get_subreaper(g_vpid);
            if (rc >= 0) val = rc;
        }
        if (!a2 || guest_write(g, a2, &val, sizeof(val)) < 0) {
            *result = -LINUX_EFAULT;
        } else {
            *result = 0;
        }
        return 1;
    }
    if (option == LINUX_PR_SET_VMA) {
        *result = (a2 == 0 /* PR_SET_VMA_ANON_NAME */) ? 0 : -LINUX_EINVAL;
        return 1;
    }
    if (option == 0x59616d61 /* PR_SET_PTRACER */) {
        *result = 0;
        return 1;
    }
    return 0;
}

/* ---------- Container backing directory creation helper ---------- */
static int container_make_backing_dir(const char *tag, char *out, size_t out_sz) {
    if (!tag || !tag[0] || strchr(tag, '/') != NULL || !out || out_sz == 0) {
        errno = EINVAL;
        return -1;
    }
    int under_sock_dir = 0;
    const char *sock = getenv("HL_CONTAINER_SOCKET");
    if (sock && sock[0] == '/') {
        const char *slash = strrchr(sock, '/');
        if (!slash || slash == sock) {
            errno = EINVAL;
            return -1;
        }
        size_t dlen = (size_t)(slash - sock);
        while (dlen > 1 && sock[dlen - 1] == '/') dlen--;
        char parent[HL_VFS_PATH_MAX];
        int pn = snprintf(parent, sizeof(parent), "%.*s/.hl-backing", (int)dlen, sock);
        if (pn < 0 || (size_t)pn >= sizeof(parent)) {
            errno = ENAMETOOLONG;
            return -1;
        }
        if (mkdir(parent, 0700) < 0 && errno != EEXIST) {
            return -1;
        }
        int pfd = open(parent, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (pfd < 0) return -1;
        struct stat pst;
        if (fstat(pfd, &pst) < 0) {
            int saved = errno;
            close(pfd);
            errno = saved;
            return -1;
        }
        if (!S_ISDIR(pst.st_mode) || pst.st_uid != geteuid() || (pst.st_mode & 0077) != 0) {
            close(pfd);
            errno = EPERM;
            return -1;
        }
        close(pfd);

        int n = snprintf(out, out_sz, "%s/hl-%s-XXXXXX", parent, tag);
        if (n < 0 || (size_t)n >= out_sz) {
            errno = ENAMETOOLONG;
            return -1;
        }
        if (!mkdtemp(out)) return -1;
        under_sock_dir = 1;
    } else {
        const char *tmp = getenv("TMPDIR");
        if (!tmp || tmp[0] != '/') tmp = "/tmp";
        size_t tlen = strlen(tmp);
        while (tlen > 1 && tmp[tlen - 1] == '/') tlen--;
        int n = snprintf(out, out_sz, "%.*s/hl-%s-XXXXXX", (int)tlen, tmp, tag);
        if (n < 0 || (size_t)n >= out_sz) {
            errno = ENAMETOOLONG;
            return -1;
        }
        if (!mkdtemp(out)) {
            if (strcmp(tmp, "/tmp") != 0) {
                n = snprintf(out, out_sz, "/tmp/hl-%s-XXXXXX", tag);
                if (n < 0 || (size_t)n >= out_sz) {
                    errno = ENAMETOOLONG;
                    return -1;
                }
                if (!mkdtemp(out)) return -1;
            } else {
                return -1;
            }
        }
    }
    int dfd = open(out, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0) return -1;
    struct stat dst;
    if (fstat(dfd, &dst) < 0) {
        int saved = errno;
        close(dfd);
        errno = saved;
        return -1;
    }
    if (!S_ISDIR(dst.st_mode) || dst.st_uid != geteuid()) {
        close(dfd);
        errno = EPERM;
        return -1;
    }
    /* Inside <sock_dir>/.hl-backing (0700 parent), guest tmpfs/devpts dirs may
     * carry sticky 01777 without exposing them to other host users; in /tmp
     * fallback (no HL_CONTAINER_SOCKET), keep strictly 0700. */
    (void)fchmod(dfd, under_sock_dir ? 01777 : 0700);
    close(dfd);
    char canon[HL_VFS_PATH_MAX];
    if (realpath(out, canon) && strlen(canon) < out_sz) {
        memcpy(out, canon, strlen(canon) + 1);
    }
    return 0;
}
/* ---------- End container backing directory creation helper ---------- */

static void container_set_fd_linux_flags(int gfd, const hl_open_file_t *of, int linux_flags) {
    if (gfd < 0 || gfd >= FD_TABLE_SIZE) return;
    pthread_mutex_lock(&fd_lock);
    if (fd_table[gfd].of == of)
        fd_table[gfd].linux_flags = linux_flags;
    pthread_mutex_unlock(&fd_lock);
}

/* =========================================================================
 * Userspace overlayfs mount support (APFS CoW clonefile + whiteout handling)
 * ========================================================================= */

#define HL_OVERLAY_MAX_LAYERS 32

/* ---------- Userspace overlayfs core state & copy-up helpers ---------- */
typedef struct {
    int      active;
    char     dst_key[HL_VFS_PATH_MAX];
    char     merged_dir[HL_VFS_PATH_MAX];
    char     upper_host[HL_VFS_PATH_MAX];
    int      ro;
    uint32_t owner_mnt_id;
} hl_overlay_mount_t;

static pthread_mutex_t g_overlay_lock = PTHREAD_MUTEX_INITIALIZER;
static hl_overlay_mount_t g_overlays[HL_OVERLAY_MAX_MOUNTS];
static _Atomic int g_overlay_active_count = 0;

static void overlay_str_copy(char *dst, size_t dst_sz, const char *src) {
    if (!dst || dst_sz == 0) return;
    if (!src) { dst[0] = '\0'; return; }
    size_t n = strnlen(src, dst_sz - 1);
    memcpy(dst, src, n);
    dst[n] = '\0';
}

int hl_container_overlay_has_active(void) {
    return atomic_load_explicit(&g_overlay_active_count, memory_order_acquire) > 0;
}

int hl_container_overlay_export(hl_overlay_record_t *out, int max_count) {
    if (!out || max_count <= 0) return 0;
    int n = 0;
    pthread_mutex_lock(&g_overlay_lock);
    for (int i = 0; i < HL_OVERLAY_MAX_MOUNTS && n < max_count; i++) {
        if (!g_overlays[i].active) continue;
        memset(&out[n], 0, sizeof(out[n]));
        out[n].active = 1;
        out[n].ro = g_overlays[i].ro ? 1 : 0;
        out[n].owner_mnt_id = g_overlays[i].owner_mnt_id;
        overlay_str_copy(out[n].dst_key, sizeof(out[n].dst_key), g_overlays[i].dst_key);
        overlay_str_copy(out[n].merged_dir, sizeof(out[n].merged_dir), g_overlays[i].merged_dir);
        overlay_str_copy(out[n].upper_host, sizeof(out[n].upper_host), g_overlays[i].upper_host);
        n++;
    }
    pthread_mutex_unlock(&g_overlay_lock);
    return n;
}

void hl_container_overlay_import(const hl_overlay_record_t *in, int count, int replace) {
    if (count < 0) count = 0;
    if (count > HL_OVERLAY_MAX_MOUNTS) count = HL_OVERLAY_MAX_MOUNTS;
    pthread_mutex_lock(&g_overlay_lock);
    int active_cnt = 0;
    if (replace) {
        memset(g_overlays, 0, sizeof(g_overlays));
    } else {
        for (int i = 0; i < HL_OVERLAY_MAX_MOUNTS; i++) {
            if (g_overlays[i].active) active_cnt++;
        }
    }
    for (int i = 0; in && i < count; i++) {
        if (!in[i].active || in[i].dst_key[0] != '/' || in[i].merged_dir[0] != '/')
            continue;
        int slot_idx = -1;
        if (!replace) {
            for (int j = 0; j < HL_OVERLAY_MAX_MOUNTS; j++) {
                if (g_overlays[j].active &&
                    (strcmp(g_overlays[j].merged_dir, in[i].merged_dir) == 0 ||
                     strcmp(g_overlays[j].dst_key, in[i].dst_key) == 0)) {
                    slot_idx = j;
                    break;
                }
            }
        }
        if (slot_idx < 0) {
            for (int j = 0; j < HL_OVERLAY_MAX_MOUNTS; j++) {
                if (!g_overlays[j].active) {
                    slot_idx = j;
                    break;
                }
            }
        }
        if (slot_idx < 0) break;
        int was_active = g_overlays[slot_idx].active;
        memset(&g_overlays[slot_idx], 0, sizeof(g_overlays[slot_idx]));
        g_overlays[slot_idx].active = 1;
        g_overlays[slot_idx].ro = in[i].ro ? 1 : 0;
        g_overlays[slot_idx].owner_mnt_id = in[i].owner_mnt_id;
        overlay_str_copy(g_overlays[slot_idx].dst_key, sizeof(g_overlays[slot_idx].dst_key),
                         in[i].dst_key);
        overlay_str_copy(g_overlays[slot_idx].merged_dir, sizeof(g_overlays[slot_idx].merged_dir),
                         in[i].merged_dir);
        overlay_str_copy(g_overlays[slot_idx].upper_host, sizeof(g_overlays[slot_idx].upper_host),
                         in[i].upper_host);
        if (!was_active) active_cnt++;
    }
    atomic_store_explicit(&g_overlay_active_count, active_cnt, memory_order_release);
    pthread_mutex_unlock(&g_overlay_lock);
}

static void overlay_mkdir_p(const char *dir) {
    if (!dir || dir[0] != '/') return;
    char tmp[HL_VFS_PATH_MAX];
    size_t len = strlen(dir);
    if (len >= sizeof(tmp)) return;
    memcpy(tmp, dir, len + 1);
    for (size_t i = 1; i < len; i++) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            (void)mkdir(tmp, 0755);
            tmp[i] = '/';
        }
    }
    (void)mkdir(tmp, 0755);
}

static void overlay_copy_xattrs(const char *src, const char *dst) {
#ifdef __APPLE__
    ssize_t lsz = listxattr(src, NULL, 0, XATTR_NOFOLLOW);
    if (lsz <= 0 || lsz > 65536) return;
    char *list = malloc((size_t)lsz);
    if (!list) return;
    lsz = listxattr(src, list, (size_t)lsz, XATTR_NOFOLLOW);
    if (lsz > 0) {
        size_t off = 0;
        while (off < (size_t)lsz) {
            const char *name = list + off;
            size_t nlen = strnlen(name, (size_t)lsz - off);
            off += nlen + 1;
            if (nlen == 0) continue;
            if (strncmp(name, "com.waycompose.hl.", 18) == 0) continue;
            if (strcmp(name, "trusted.overlay.metacopy") == 0 ||
                strcmp(name, "user.overlay.metacopy") == 0) continue;
            ssize_t vsz = getxattr(src, name, NULL, 0, 0, XATTR_NOFOLLOW);
            if (vsz < 0 || vsz > 65536) continue;
            void *val = (vsz > 0) ? malloc((size_t)vsz) : NULL;
            if (vsz > 0 && !val) continue;
            ssize_t got = getxattr(src, name, val, (size_t)vsz, 0, XATTR_NOFOLLOW);
            if (got >= 0) {
                (void)setxattr(dst, name, val ? val : "", (size_t)got, 0, XATTR_NOFOLLOW);
            }
            free(val);
        }
    }
    free(list);
#else
    (void)src;
    (void)dst;
#endif
}

static int overlay_dir_is_opaque(const char *path) {
#ifdef __APPLE__
    char obuf[8];
    ssize_t n = getxattr(path, "trusted.overlay.opaque", obuf, sizeof(obuf), 0, XATTR_NOFOLLOW);
    if (n > 0 && obuf[0] == 'y') return 1;
    n = getxattr(path, "user.overlay.opaque", obuf, sizeof(obuf), 0, XATTR_NOFOLLOW);
    if (n > 0 && obuf[0] == 'y') return 1;
#else
    (void)path;
#endif
    return 0;
}

static void overlay_rm_tree(const char *path) {
    struct stat st;
    if (lstat(path, &st) < 0) return;
    if (S_ISDIR(st.st_mode)) {
        DIR *d = opendir(path);
        if (d) {
            struct dirent *de;
            while ((de = readdir(d)) != NULL) {
                if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
                char child[HL_VFS_PATH_MAX];
                if (snprintf(child, sizeof(child), "%s/%s", path, de->d_name) < (int)sizeof(child))
                    overlay_rm_tree(child);
            }
            closedir(d);
        }
        (void)rmdir(path);
    } else {
        (void)unlink(path);
    }
}

static int overlay_copy_regular(const char *src, const char *dst, mode_t mode) {
    (void)unlink(dst);
#ifdef __APPLE__
    if (clonefile(src, dst, CLONE_NOFOLLOW) == 0) return 0;
#endif
    int sfd = open(src, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (sfd < 0) return -1;
    int dfd = open(dst, O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, mode & 07777);
    if (dfd < 0) { close(sfd); return -1; }
    uint8_t *buf = malloc(65536);
    if (!buf) { close(sfd); close(dfd); return -1; }
    ssize_t n;
    for (;;) {
        n = read(sfd, buf, 65536);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        ssize_t off = 0;
        while (off < n) {
            ssize_t w = write(dfd, buf + off, (size_t)(n - off));
            if (w < 0 && errno == EINTR) continue;
            if (w <= 0) { free(buf); close(sfd); close(dfd); return -1; }
            off += w;
        }
    }
    free(buf);
    close(sfd);
    close(dfd);
    return (n < 0) ? -1 : 0;
}

static int overlay_apply_layer(const char *src_dir, const char *dst_dir, int depth) {
    if (depth > 64) return 0;
    DIR *d = opendir(src_dir);
    if (!d) return -1;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char spath[HL_VFS_PATH_MAX], dpath[HL_VFS_PATH_MAX];
        if (snprintf(spath, sizeof(spath), "%s/%s", src_dir, de->d_name) >= (int)sizeof(spath))
            continue;
        struct stat st;
        if (lstat(spath, &st) < 0) continue;

        /* OverlayFS whiteout: char 0:0 or AUFS-style .wh.<name> removes target. */
        if (strncmp(de->d_name, ".wh.", 4) == 0) {
            const char *target = de->d_name + 4;
            if (strcmp(target, ".wh..opq") == 0) {
                /* Opaque directory: clear prior lower contents. */
                DIR *dd = opendir(dst_dir);
                if (dd) {
                    struct dirent *dde;
                    while ((dde = readdir(dd)) != NULL) {
                        if (strcmp(dde->d_name, ".") == 0 || strcmp(dde->d_name, "..") == 0)
                            continue;
                        char cpath[HL_VFS_PATH_MAX];
                        if (snprintf(cpath, sizeof(cpath), "%s/%s", dst_dir, dde->d_name) < (int)sizeof(cpath))
                            overlay_rm_tree(cpath);
                    }
                    closedir(dd);
                }
            } else if (snprintf(dpath, sizeof(dpath), "%s/%s", dst_dir, target) < (int)sizeof(dpath)) {
                overlay_rm_tree(dpath);
            }
            continue;
        }
        if (S_ISCHR(st.st_mode) && st.st_rdev == 0) {
            if (snprintf(dpath, sizeof(dpath), "%s/%s", dst_dir, de->d_name) < (int)sizeof(dpath))
                overlay_rm_tree(dpath);
            continue;
        }

        if (snprintf(dpath, sizeof(dpath), "%s/%s", dst_dir, de->d_name) >= (int)sizeof(dpath))
            continue;

        if (S_ISDIR(st.st_mode)) {
            struct stat dst_st;
            if (lstat(dpath, &dst_st) == 0 && !S_ISDIR(dst_st.st_mode))
                (void)unlink(dpath);
            if (overlay_dir_is_opaque(spath)) {
                DIR *dd = opendir(dpath);
                if (dd) {
                    struct dirent *dde;
                    while ((dde = readdir(dd)) != NULL) {
                        if (strcmp(dde->d_name, ".") == 0 || strcmp(dde->d_name, "..") == 0)
                            continue;
                        char cpath[HL_VFS_PATH_MAX];
                        if (snprintf(cpath, sizeof(cpath), "%s/%s", dpath, dde->d_name) < (int)sizeof(cpath))
                            overlay_rm_tree(cpath);
                    }
                    closedir(dd);
                }
            }
            (void)mkdir(dpath, (st.st_mode & 07777) | 0700);
            overlay_copy_xattrs(spath, dpath);
            (void)overlay_apply_layer(spath, dpath, depth + 1);
        } else if (S_ISLNK(st.st_mode)) {
            char linkbuf[HL_VFS_PATH_MAX];
            ssize_t lr = readlink(spath, linkbuf, sizeof(linkbuf) - 1);
            if (lr >= 0) {
                linkbuf[lr] = '\0';
                overlay_rm_tree(dpath);
                if (symlink(linkbuf, dpath) < 0) { /* best-effort layer replay */ }
            }
        } else if (S_ISREG(st.st_mode)) {
            struct stat dst_st;
            if (lstat(dpath, &dst_st) == 0 && S_ISDIR(dst_st.st_mode))
                overlay_rm_tree(dpath);
            (void)overlay_copy_regular(spath, dpath, st.st_mode);
            overlay_copy_xattrs(spath, dpath);
        }
    }
    closedir(d);
    return 0;
}

static void normalize_mount_key(const char *in, char *out, size_t out_sz) {
    if (!in || !out || out_sz == 0) return;
    size_t len = strlen(in);
    if (len >= out_sz) len = out_sz - 1;
    memcpy(out, in, len);
    out[len] = '\0';
    while (len > 1 && out[len - 1] == '/')
        out[--len] = '\0';
}

static int overlay_umount_sync(const char *dst_key, uint32_t cur_mnt_id) {
    char norm_key[HL_VFS_PATH_MAX];
    normalize_mount_key(dst_key, norm_key, sizeof(norm_key));
    char merged[HL_VFS_PATH_MAX] = "";
    char upper[HL_VFS_PATH_MAX] = "";
    int ro = 1;
    int matched = 0;
    uint32_t owner_mnt = 0;
    pthread_mutex_lock(&g_overlay_lock);
    for (int i = 0; i < HL_OVERLAY_MAX_MOUNTS; i++) {
        if (g_overlays[i].active && strcmp(g_overlays[i].dst_key, norm_key) == 0) {
            overlay_str_copy(merged, sizeof(merged), g_overlays[i].merged_dir);
            overlay_str_copy(upper, sizeof(upper), g_overlays[i].upper_host);
            ro = g_overlays[i].ro;
            owner_mnt = g_overlays[i].owner_mnt_id;
            g_overlays[i].active = 0;
            atomic_fetch_sub_explicit(&g_overlay_active_count, 1, memory_order_release);
            matched = 1;
            break;
        }
    }
    pthread_mutex_unlock(&g_overlay_lock);
    if (!ro && upper[0] && merged[0]) {
        (void)overlay_apply_layer(merged, upper, 0);
    }
    if (merged[0] && (owner_mnt == 0 || cur_mnt_id == 0 || owner_mnt == cur_mnt_id))
        overlay_rm_tree(merged);
    return matched;
}

static const char *overlay_strip_private(const char *p) {
    if (p && strncmp(p, "/private/", 9) == 0)
        return p + 8;
    return p;
}

static int overlay_find_rw_for_host_path(const char *host_path,
                                         char *merged_out, size_t merged_sz,
                                         char *upper_out, size_t upper_sz,
                                         char *rel_out, size_t rel_sz) {
    if (!host_path || host_path[0] != '/') return 0;
    const char *hp_alt = overlay_strip_private(host_path);
    int found = 0;
    pthread_mutex_lock(&g_overlay_lock);
    for (int i = 0; i < HL_OVERLAY_MAX_MOUNTS; i++) {
        if (!g_overlays[i].active || g_overlays[i].ro || !g_overlays[i].upper_host[0])
            continue;
        size_t mlen = strlen(g_overlays[i].merged_dir);
        if (mlen == 0) continue;
        const char *rel = NULL;
        if (strncmp(host_path, g_overlays[i].merged_dir, mlen) == 0 &&
            (host_path[mlen] == '/' || host_path[mlen] == '\0')) {
            rel = host_path + mlen;
        } else {
            const char *md_alt = overlay_strip_private(g_overlays[i].merged_dir);
            size_t alen = strlen(md_alt);
            if (alen > 0 && strncmp(hp_alt, md_alt, alen) == 0 &&
                (hp_alt[alen] == '/' || hp_alt[alen] == '\0')) {
                rel = hp_alt + alen;
            }
        }
        if (rel) {
            overlay_str_copy(merged_out, merged_sz, g_overlays[i].merged_dir);
            overlay_str_copy(upper_out, upper_sz, g_overlays[i].upper_host);
            overlay_str_copy(rel_out, rel_sz, rel);
            found = 1;
            break;
        }
    }
    pthread_mutex_unlock(&g_overlay_lock);
    return found;
}

/* Copy-up a single path modified in a mounted overlay's merged_dir into its
 * upperdir immediately (matching Linux overlayfs copy-up on chmod/chown/write/
 * create/rename, required by containers/storage doesMetacopy & doesSupportNativeDiff). */
void hl_container_overlay_on_mutate_host(const char *host_path) {
    if (!hl_container_overlay_has_active() || !host_path || host_path[0] != '/')
        return;
    char merged[HL_VFS_PATH_MAX], upper[HL_VFS_PATH_MAX], rel[HL_VFS_PATH_MAX];
    if (!overlay_find_rw_for_host_path(host_path, merged, sizeof(merged),
                                       upper, sizeof(upper), rel, sizeof(rel)))
        return;
    if (rel[0] != '/' || rel[1] == '\0') return;

    char upper_target[HL_VFS_PATH_MAX];
    if (snprintf(upper_target, sizeof(upper_target), "%s%s", upper, rel) >= (int)sizeof(upper_target))
        return;

    /* Ensure parent directories exist in upperdir and preserve any opaque xattr
     * from the corresponding merged parent directory. */
    char uparent[HL_VFS_PATH_MAX];
    const char *base = rel + 1;
    char *slash = strrchr(rel, '/');
    if (slash && slash > rel) {
        size_t plen = (size_t)(slash - rel);
        char mparent[HL_VFS_PATH_MAX];
        if (snprintf(uparent, sizeof(uparent), "%s%.*s", upper, (int)plen, rel) < (int)sizeof(uparent) &&
            snprintf(mparent, sizeof(mparent), "%s%.*s", merged, (int)plen, rel) < (int)sizeof(mparent)) {
            overlay_mkdir_p(uparent);
            overlay_copy_xattrs(mparent, uparent);
        }
        base = slash + 1;
    } else {
        overlay_str_copy(uparent, sizeof(uparent), upper);
    }
    if (base[0] && strncmp(base, ".wh.", 4) != 0) {
        char wh_path[HL_VFS_PATH_MAX];
        if (snprintf(wh_path, sizeof(wh_path), "%s/.wh.%s", uparent, base) < (int)sizeof(wh_path))
            (void)unlink(wh_path);
    }

    struct stat st;
    if (lstat(host_path, &st) < 0) return;
    if (S_ISDIR(st.st_mode)) {
        struct stat ust;
        if (lstat(upper_target, &ust) == 0 && !S_ISDIR(ust.st_mode))
            (void)unlink(upper_target);
        (void)mkdir(upper_target, (st.st_mode & 07777) | 0700);
        (void)chmod(upper_target, st.st_mode & 07777);
        overlay_copy_xattrs(host_path, upper_target);
    } else if (S_ISLNK(st.st_mode)) {
        char linkbuf[HL_VFS_PATH_MAX];
        ssize_t lr = readlink(host_path, linkbuf, sizeof(linkbuf) - 1);
        if (lr >= 0) {
            linkbuf[lr] = '\0';
            overlay_rm_tree(upper_target);
            if (symlink(linkbuf, upper_target) < 0) { /* best-effort copy-up */ }
        }
    } else if (S_ISREG(st.st_mode)) {
        struct stat ust;
        if (lstat(upper_target, &ust) == 0 && S_ISDIR(ust.st_mode))
            overlay_rm_tree(upper_target);
        if (overlay_copy_regular(host_path, upper_target, st.st_mode) == 0) {
            (void)chmod(upper_target, st.st_mode & 07777);
            overlay_copy_xattrs(host_path, upper_target);
#ifdef __APPLE__
            struct timespec ts[2] = { st.st_atimespec, st.st_mtimespec };
#else
            struct timespec ts[2] = { st.st_atim, st.st_mtim };
#endif
            (void)utimensat(AT_FDCWD, upper_target, ts, AT_SYMLINK_NOFOLLOW);
        }
    }
}

void hl_container_overlay_on_mutate_fd(int host_fd) {
    if (!hl_container_overlay_has_active() || host_fd < 0) return;
#ifdef __APPLE__
    char hpath[HL_VFS_PATH_MAX];
    if (fcntl(host_fd, F_GETPATH, hpath) == 0 && hpath[0] == '/')
        hl_container_overlay_on_mutate_host(hpath);
#else
    (void)host_fd;
#endif
}

void hl_container_overlay_on_unlink_host(const char *host_path) {
    if (!hl_container_overlay_has_active() || !host_path || host_path[0] != '/')
        return;
    char merged[HL_VFS_PATH_MAX], upper[HL_VFS_PATH_MAX], rel[HL_VFS_PATH_MAX];
    if (!overlay_find_rw_for_host_path(host_path, merged, sizeof(merged),
                                       upper, sizeof(upper), rel, sizeof(rel)))
        return;
    if (rel[0] != '/' || rel[1] == '\0') return;
    char upper_target[HL_VFS_PATH_MAX];
    if (snprintf(upper_target, sizeof(upper_target), "%s%s", upper, rel) >= (int)sizeof(upper_target))
        return;
    struct stat ust;
    if (lstat(upper_target, &ust) == 0) {
        overlay_rm_tree(upper_target);
        return;
    }
    /* Entry was not in upperdir, so it originated from a lower layer: emit an
     * AUFS/OCI whiteout (.wh.<name>) in upperdir so commit & future mounts hide it. */
    char uparent[HL_VFS_PATH_MAX];
    const char *base = rel + 1;
    char *slash = strrchr(rel, '/');
    if (slash && slash > rel) {
        size_t plen = (size_t)(slash - rel);
        if (snprintf(uparent, sizeof(uparent), "%s%.*s", upper, (int)plen, rel) >= (int)sizeof(uparent))
            return;
        base = slash + 1;
    } else {
        overlay_str_copy(uparent, sizeof(uparent), upper);
    }
    if (!base[0] || strcmp(base, ".") == 0 || strcmp(base, "..") == 0 ||
        strncmp(base, ".wh.", 4) == 0)
        return;
    overlay_mkdir_p(uparent);
    char wh_path[HL_VFS_PATH_MAX];
    if (snprintf(wh_path, sizeof(wh_path), "%s/.wh.%s", uparent, base) < (int)sizeof(wh_path)) {
        int wfd = open(wh_path, O_CREAT | O_WRONLY | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (wfd >= 0) close(wfd);
    }
}

void hl_container_overlay_on_rename_host(const char *old_host, const char *new_host) {
    if (!hl_container_overlay_has_active()) return;
    if (old_host) hl_container_overlay_on_unlink_host(old_host);
    if (new_host) {
        hl_container_overlay_on_mutate_host(new_host);
        struct stat st;
        if (lstat(new_host, &st) == 0 && S_ISDIR(st.st_mode)) {
            char merged[HL_VFS_PATH_MAX], upper[HL_VFS_PATH_MAX], rel[HL_VFS_PATH_MAX];
            if (overlay_find_rw_for_host_path(new_host, merged, sizeof(merged),
                                              upper, sizeof(upper), rel, sizeof(rel)) &&
                rel[0] == '/' && rel[1] != '\0') {
                char upper_target[HL_VFS_PATH_MAX];
                if (snprintf(upper_target, sizeof(upper_target), "%s%s", upper, rel) < (int)sizeof(upper_target))
                    (void)overlay_apply_layer(new_host, upper_target, 0);
            }
        }
    }
}
/* ---------- End userspace overlayfs core state & copy-up helpers ---------- */

static int parse_overlay_opt(const char *data, const char *key, char *out, size_t out_sz) {
    size_t klen = strlen(key);
    const char *p = data;
    while (*p) {
        if ((p == data || p[-1] == ',') && strncmp(p, key, klen) == 0 && p[klen] == '=') {
            p += klen + 1;
            size_t n = 0;
            while (*p && *p != ',' && n + 1 < out_sz) {
                if (*p == '\\' && p[1]) p++;
                out[n++] = *p++;
            }
            out[n] = '\0';
            return 1;
        }
        p++;
    }
    return 0;
}

static int split_lowerdirs(const char *spec, char layers[HL_OVERLAY_MAX_LAYERS][LINUX_PATH_MAX]) {
    int count = 0;
    const char *p = spec;
    while (*p && count < HL_OVERLAY_MAX_LAYERS) {
        size_t n = 0;
        while (*p && n + 1 < LINUX_PATH_MAX) {
            if (*p == '\\' && p[1] == ':') {
                layers[count][n++] = ':';
                p += 2;
                continue;
            }
            if (*p == ':') { p++; break; }
            layers[count][n++] = *p++;
        }
        layers[count][n] = '\0';
        if (layers[count][0] != '\0') count++;
    }
    return count;
}

void hl_container_overlay_on_guest_fd_retire(int gfd) {
    if (!hl_container_overlay_has_active() || gfd < 0 || gfd >= FD_TABLE_SIZE)
        return;
    int dup_fd = -1;
    pthread_mutex_lock(&fd_lock);
    if (fd_table[gfd].type == FD_REGULAR) {
        int hfd = fd_table[gfd].desc ? fd_table[gfd].desc->host_fd : fd_table[gfd].host_fd;
        if (hfd >= 0) {
            uint32_t lfl = (uint32_t)fd_table[gfd].linux_flags;
            uint32_t sfl = fd_table[gfd].of ? atomic_load(&fd_table[gfd].of->status_flags) : 0;
            int writable = ((lfl | sfl) & (LINUX_O_WRONLY | LINUX_O_RDWR)) != 0;
            if (!writable) {
                int hfl = fcntl(hfd, F_GETFL);
                if (hfl >= 0 && (hfl & O_ACCMODE) != O_RDONLY) writable = 1;
            }
            if (writable)
                dup_fd = fcntl(hfd, F_DUPFD_CLOEXEC, 3);
        }
    }
    pthread_mutex_unlock(&fd_lock);
    if (dup_fd >= 0) {
        hl_container_overlay_on_mutate_fd(dup_fd);
        close(dup_fd);
    }
}

void hl_container_overlay_flush_open_fds(void) {
    if (!hl_container_overlay_has_active()) return;
    int host_fds[64];
    int count = 0;
    pthread_mutex_lock(&fd_lock);
    for (int i = 0; i < FD_TABLE_SIZE && count < (int)(sizeof(host_fds) / sizeof(host_fds[0])); i++) {
        if (fd_table[i].type != FD_REGULAR) continue;
        int hfd = fd_table[i].desc ? fd_table[i].desc->host_fd : fd_table[i].host_fd;
        if (hfd < 0) continue;
        uint32_t lfl = (uint32_t)fd_table[i].linux_flags;
        uint32_t sfl = fd_table[i].of ? atomic_load(&fd_table[i].of->status_flags) : 0;
        int writable = ((lfl | sfl) & (LINUX_O_WRONLY | LINUX_O_RDWR)) != 0;
        if (!writable) {
            int hfl = fcntl(hfd, F_GETFL);
            if (hfl >= 0 && (hfl & O_ACCMODE) != O_RDONLY) writable = 1;
        }
        if (!writable) continue;
        int dup_fd = fcntl(hfd, F_DUPFD_CLOEXEC, 3);
        if (dup_fd >= 0)
            host_fds[count++] = dup_fd;
    }
    pthread_mutex_unlock(&fd_lock);
    for (int i = 0; i < count; i++) {
        hl_container_overlay_on_mutate_fd(host_fds[i]);
        close(host_fds[i]);
    }
}

void hl_container_register_fuse_mount(const char *src, const char *dst,
                                      const char *fstype, const char *data) {
    if (!g_active || !dst || dst[0] != '/') return;
    char norm_dst[LINUX_PATH_MAX];
    normalize_mount_key(dst, norm_dst, sizeof(norm_dst));
    const char *s = (src && src[0]) ? src : "fuse";
    const char *t = (fstype && fstype[0]) ? fstype : "fuse";
    uint32_t uid = hl_container_vcred_active() ? hl_container_geteuid() : hl_ns_uid();
    uint32_t gid = hl_container_vcred_active() ? hl_container_getegid() : hl_ns_gid();
    char opts[256];
    snprintf(opts, sizeof(opts), "rw,nosuid,nodev,relatime,user_id=%u,group_id=%u", uid, gid);
    (void)data;
    (void)wc_hl_container_mount(g_vpid, s, norm_dst, t, opts);
}

void hl_container_unregister_fuse_mount(const char *dst) {
    if (!g_active || !dst || dst[0] != '/') return;
    char norm_dst[LINUX_PATH_MAX];
    normalize_mount_key(dst, norm_dst, sizeof(norm_dst));
    (void)wc_hl_container_umount(g_vpid, norm_dst);
}

int64_t hl_container_mount(guest_t *g, uint64_t src_gva, uint64_t dst_gva,
                           uint64_t fstype_gva, uint64_t flags, uint64_t data_gva) {
    char src[LINUX_PATH_MAX] = "";
    char dst[LINUX_PATH_MAX] = "";
    char fstype[64] = "";
    char data[4096] = "";
    if (src_gva && guest_read_str(g, src_gva, src, sizeof(src)) < 0) return -LINUX_EFAULT;
    if (!dst_gva || guest_read_str(g, dst_gva, dst, sizeof(dst)) < 0) return -LINUX_EFAULT;
    if (fstype_gva && guest_read_str(g, fstype_gva, fstype, sizeof(fstype)) < 0) return -LINUX_EFAULT;
    if (data_gva && guest_read_str(g, data_gva, data, sizeof(data)) < 0) return -LINUX_EFAULT;

    /* Propagation-only updates (MS_PRIVATE/SLAVE/SHARED/UNBINDABLE without MS_BIND/MS_MOVE/MS_REMOUNT)
     * are no-ops and must not overwrite existing mount entries. */
    const uint64_t prop_mask = LINUX_MS_UNBINDABLE | LINUX_MS_PRIVATE |
                               LINUX_MS_SLAVE | LINUX_MS_SHARED;
    if ((flags & prop_mask) != 0 &&
        (flags & (LINUX_MS_BIND | LINUX_MS_MOVE | LINUX_MS_REMOUNT)) == 0) {
        return 0;
    }

    uint32_t ro_flag = (flags & LINUX_MS_RDONLY) ? HL_MOUNT_RO : 0;
    int rooted = (hl_vfs_mode() == HL_FS_ROOTED);
    int private_ns = hl_ns_in_private_mnt_ns();

    const char *dst_key = dst;
    hl_vfs_resolve_t rdst;
    char ct_dst_buf[LINUX_PATH_MAX];
    /* crun opens mount targets (including MS_BIND, MS_MOVE, MS_REMOUNT, procfs, /dev, and
     * devpts) beneath the new rootfs and passes /proc/self/fd/N as target.
     * Resolve the fd back to its guest path beneath the new root, otherwise
     * pivot_root discards the mount with OLDROOT leaving the target empty.
     * Use follow_final_symlink=0 so O_PATH|O_NOFOLLOW targets stay on the
     * mountpoint itself, and fall back to literal dst for non-VFS fds. */
    int proc_target = rooted ? parse_proc_self_fd_path(dst) : -1;
    if (proc_target >= 0) {
        if (hl_vfs_resolve_at(proc_target, ".", 0, 0, &rdst) == 0 &&
            rdst.guest_abs[0] == '/') {
            dst_key = rdst.guest_abs;
        } else if (hl_container_resolve_dirfd(proc_target, ".",
                                              ct_dst_buf, sizeof(ct_dst_buf)) &&
                   ct_dst_buf[0] == '/') {
            dst_key = ct_dst_buf;
        }
    } else if (rooted &&
        hl_vfs_resolve_at(LINUX_AT_FDCWD, dst, 1, 0, &rdst) == 0 &&
        rdst.guest_abs[0] == '/') {
        dst_key = rdst.guest_abs;
    }

    if ((flags & LINUX_MS_REMOUNT) != 0) {
        if (rooted && dst_key[0] == '/') {
            int want_ro = (flags & LINUX_MS_RDONLY) != 0;
            int want_noexec = (flags & LINUX_MS_NOEXEC) != 0;
            int want_nosuid = (flags & LINUX_MS_NOSUID) != 0;
            uint32_t set_flags = (want_ro ? HL_MOUNT_RO : 0) |
                                 (want_noexec ? HL_MOUNT_NOEXEC : 0) |
                                 (want_nosuid ? HL_MOUNT_NOSUID : 0);
            uint32_t clear_flags = (!want_ro ? HL_MOUNT_RO : 0) |
                                   (!want_noexec ? HL_MOUNT_NOEXEC : 0) |
                                   (!want_nosuid ? HL_MOUNT_NOSUID : 0);
            /* Check if an active read-only overlay (no upperdir) is being remounted rw. */
            char norm_dst[LINUX_PATH_MAX];
            normalize_mount_key(dst_key, norm_dst, sizeof(norm_dst));
            if (!want_ro) {
                int ov_ro_immutable = 0;
                pthread_mutex_lock(&g_overlay_lock);
                for (int i = 0; i < HL_OVERLAY_MAX_MOUNTS; i++) {
                    if (g_overlays[i].active &&
                        strcmp(g_overlays[i].dst_key, norm_dst) == 0 &&
                        !g_overlays[i].upper_host[0]) {
                        ov_ro_immutable = 1;
                        break;
                    }
                }
                pthread_mutex_unlock(&g_overlay_lock);
                if (ov_ro_immutable) return -LINUX_EROFS;
            }
            int bind_only = (flags & LINUX_MS_BIND) != 0;
            int rrc = hl_vfs_remount_bind(norm_dst, set_flags, clear_flags, bind_only);
            if (rrc < 0) return rrc;
            if (rrc == 0) {
                int ov_updated = 0;
                pthread_mutex_lock(&g_overlay_lock);
                for (int i = 0; i < HL_OVERLAY_MAX_MOUNTS; i++) {
                    if (g_overlays[i].active &&
                        strcmp(g_overlays[i].dst_key, norm_dst) == 0) {
                        g_overlays[i].ro = want_ro ? 1 : 0;
                        ov_updated = 1;
                        break;
                    }
                }
                pthread_mutex_unlock(&g_overlay_lock);
                if (private_ns || ov_updated) hl_ns_save_mnt_vfs();
            }
        }
        return 0;
    }

    if ((flags & LINUX_MS_MOVE) != 0) {
        const char *src_key = src;
        hl_vfs_resolve_t rsrc;
        int proc_src = (rooted && src[0] != '\0') ? parse_proc_self_fd_path(src) : -1;
        int src_ok = 0;
        if (proc_src >= 0) {
            src_ok = (hl_vfs_resolve_at(proc_src, ".", 0, 0, &rsrc) == 0);
        } else if (rooted && src[0] != '\0') {
            src_ok = (hl_vfs_resolve_at(LINUX_AT_FDCWD, src, 1, 0, &rsrc) == 0);
        }
        if (src_ok && rsrc.guest_abs[0] == '/') {
            src_key = rsrc.guest_abs;
        }
        if (g_active && !private_ns) {
            int32_t rc = wc_hl_container_mount(g_vpid, src_key, dst_key, "move", data);
            if (rc < 0) return host_err_to_linux(rc);
        }
        if (rooted && src_key[0] == '/' && dst_key[0] == '/') {
            if (hl_vfs_move_bind(src_key, dst_key) < 0 && src_ok &&
                !rsrc.is_virtual && rsrc.host_path[0] != '\0') {
                (void)hl_vfs_upsert_bind(dst_key, rsrc.host_path, ro_flag);
            }
            if (private_ns) hl_ns_save_mnt_vfs();
        }
        return 0;
    }

    if ((flags & LINUX_MS_BIND) != 0) {
        hl_vfs_resolve_t rsrc;
        memset(&rsrc, 0, sizeof(rsrc));
        char src_host_fallback[HL_VFS_PATH_MAX] = "";
        int proc_src = (rooted && src[0] != '\0') ? parse_proc_self_fd_path(src) : -1;
        int src_ok = 0;
        if (proc_src >= 0) {
            src_ok = (hl_vfs_resolve_at(proc_src, ".", 0, 0, &rsrc) == 0);
            if (!src_ok) {
                hl_fd_ref_t sref;
                if (hl_fd_get_pinned(proc_src, &sref) == 0) {
                    if (sref.host_fd >= 0 &&
                        fcntl(sref.host_fd, F_GETPATH, src_host_fallback) != 0) {
                        src_host_fallback[0] = '\0';
                    }
                    hl_fd_put(&sref);
                }
            }
        } else if (src[0] != '\0') {
            src_ok = (hl_vfs_resolve_at(LINUX_AT_FDCWD, src, 1, 0, &rsrc) == 0);
        }
        if (src_ok) {
            if (!rsrc.is_virtual && rsrc.host_path[0] != '\0') {
                if (g_active && !private_ns) {
                    int32_t rc = wc_hl_container_mount(g_vpid, src, dst_key, "bind", rsrc.host_path);
                    if (rc < 0) return host_err_to_linux(rc);
                }
                if (rooted && dst_key[0] == '/') {
                    (void)hl_vfs_upsert_bind(dst_key, rsrc.host_path, ro_flag);
                    if ((flags & LINUX_MS_REC) != 0 && rsrc.guest_abs[0] == '/')
                        (void)hl_vfs_bind_submounts(rsrc.guest_abs, dst_key, ro_flag);
                    if (private_ns) hl_ns_save_mnt_vfs();
                }
                return 0;
            }
            if (rsrc.is_virtual && rooted && dst_key[0] == '/') {
                if (g_active && !private_ns) {
                    int32_t rc = wc_hl_container_mount(g_vpid, src, dst_key,
                                                       fstype[0] ? fstype : "bind", data);
                    if (rc < 0) return host_err_to_linux(rc);
                }
                (void)hl_vfs_upsert_bind(dst_key, "", HL_MOUNT_VIRTUAL | ro_flag);
                if ((flags & LINUX_MS_REC) != 0 && rsrc.guest_abs[0] == '/')
                    (void)hl_vfs_bind_submounts(rsrc.guest_abs, dst_key, ro_flag);
                if (private_ns) hl_ns_save_mnt_vfs();
                return 0;
            }
        } else if (src_host_fallback[0] == '/' && rooted && dst_key[0] == '/') {
            if (g_active && !private_ns) {
                int32_t rc = wc_hl_container_mount(g_vpid, src, dst_key, "bind", src_host_fallback);
                if (rc < 0) return host_err_to_linux(rc);
            }
            (void)hl_vfs_upsert_bind(dst_key, src_host_fallback, ro_flag);
            if (private_ns) hl_ns_save_mnt_vfs();
            return 0;
        }
        if (!g_active || private_ns) return 0;
        int32_t rc = wc_hl_container_mount(g_vpid, src, dst_key,
                                           fstype[0] ? fstype : "bind", data);
        return (rc < 0) ? host_err_to_linux(rc) : 0;
    }

    if (strcmp(fstype, "overlay") == 0) {
        char mc_opt[32] = "";
        if (parse_overlay_opt(data, "metacopy", mc_opt, sizeof(mc_opt)) &&
            (strcmp(mc_opt, "on") == 0 || strcmp(mc_opt, "1") == 0)) {
            /* Reject metacopy=on with -EINVAL (matching Linux kernels without
             * CONFIG_OVERLAY_FS_METACOPY) so containers/storage disables
             * metacopy cleanly instead of failing trusted.overlay.metacopy xattr probes. */
            return -LINUX_EINVAL;
        }
        char lower_spec[3072] = "";
        char upper_guest[LINUX_PATH_MAX] = "";
        char work_guest[LINUX_PATH_MAX] = "";
        int has_lower = parse_overlay_opt(data, "lowerdir", lower_spec, sizeof(lower_spec));
        int has_upper = parse_overlay_opt(data, "upperdir", upper_guest, sizeof(upper_guest));
        int has_work  = parse_overlay_opt(data, "workdir", work_guest, sizeof(work_guest));
        if (!has_lower || !lower_spec[0]) return -LINUX_EINVAL;
        if (has_upper && !has_work) return -LINUX_EINVAL;

        static _Thread_local char layers[HL_OVERLAY_MAX_LAYERS][LINUX_PATH_MAX];
        int nlayers = split_lowerdirs(lower_spec, layers);
        if (nlayers <= 0) return -LINUX_EINVAL;

        char (*lower_hosts)[HL_VFS_PATH_MAX] = calloc(HL_OVERLAY_MAX_LAYERS, sizeof(*lower_hosts));
        if (!lower_hosts) return -LINUX_ENOMEM;
        for (int i = 0; i < nlayers; i++) {
            hl_vfs_resolve_t rl;
            int rrc = rooted ? hl_vfs_resolve_at(LINUX_AT_FDCWD, layers[i], 1, 0, &rl) : -1;
            if (rooted) {
                if (rrc < 0) { free(lower_hosts); return rrc; }
                if (rl.is_virtual || !rl.host_path[0]) { free(lower_hosts); return -LINUX_EINVAL; }
                snprintf(lower_hosts[i], sizeof(lower_hosts[i]), "%s", rl.host_path);
            } else {
                snprintf(lower_hosts[i], sizeof(lower_hosts[i]), "%s", layers[i]);
            }
            struct stat lst;
            if (stat(lower_hosts[i], &lst) < 0) { int err = linux_errno(); free(lower_hosts); return err; }
            if (!S_ISDIR(lst.st_mode)) { free(lower_hosts); return -LINUX_ENOTDIR; }
        }

        char upper_host[HL_VFS_PATH_MAX] = "";
        if (has_upper && upper_guest[0]) {
            hl_vfs_resolve_t ru;
            if (rooted) {
                int rrc = hl_vfs_resolve_at(LINUX_AT_FDCWD, upper_guest, 1, 0, &ru);
                if (rrc < 0) { free(lower_hosts); return rrc; }
                if (ru.is_virtual || !ru.host_path[0]) { free(lower_hosts); return -LINUX_EINVAL; }
                snprintf(upper_host, sizeof(upper_host), "%s", ru.host_path);
            } else {
                snprintf(upper_host, sizeof(upper_host), "%s", upper_guest);
            }
            struct stat ust;
            if (stat(upper_host, &ust) < 0) { int err = linux_errno(); free(lower_hosts); return err; }
            if (!S_ISDIR(ust.st_mode)) { free(lower_hosts); return -LINUX_ENOTDIR; }
            char canon_upper[HL_VFS_PATH_MAX];
            if (realpath(upper_host, canon_upper) && strlen(canon_upper) < sizeof(upper_host))
                memcpy(upper_host, canon_upper, strlen(canon_upper) + 1);
        }

        if (rooted && dst_key[0] == '/') {
            char norm_dst[LINUX_PATH_MAX];
            normalize_mount_key(dst_key, norm_dst, sizeof(norm_dst));
            char backing_dir[HL_VFS_PATH_MAX];
            if (container_make_backing_dir("overlay", backing_dir, sizeof(backing_dir)) < 0) {
                int err = linux_errno();
                free(lower_hosts);
                return err;
            }
            /* Overlay roots become container `/`: must be 0755 (not 01777
             * world-writable, which Nix sandbox=true rejects as insecure). */
            (void)chmod(backing_dir, 0755);
            /* Layer bottom-to-top: lowest lowerdir first, then upperdir last. */
            for (int i = nlayers - 1; i >= 0; i--)
                (void)overlay_apply_layer(lower_hosts[i], backing_dir, 0);
            if (upper_host[0])
                (void)overlay_apply_layer(upper_host, backing_dir, 0);

            uint32_t eff_ro = ro_flag | (upper_host[0] ? 0 : HL_MOUNT_RO);
            if (hl_vfs_upsert_bind(norm_dst, backing_dir, eff_ro) < 0) {
                overlay_rm_tree(backing_dir);
                free(lower_hosts);
                return -LINUX_ENOSPC;
            }
            char old_merged[HL_VFS_PATH_MAX] = "";
            int slot_idx = -1;
            pthread_mutex_lock(&g_overlay_lock);
            for (int i = 0; i < HL_OVERLAY_MAX_MOUNTS; i++) {
                if (g_overlays[i].active && strcmp(g_overlays[i].dst_key, norm_dst) == 0) {
                    slot_idx = i;
                    snprintf(old_merged, sizeof(old_merged), "%s", g_overlays[i].merged_dir);
                    break;
                }
            }
            if (slot_idx < 0) {
                for (int i = 0; i < HL_OVERLAY_MAX_MOUNTS; i++) {
                    if (!g_overlays[i].active) {
                        slot_idx = i;
                        break;
                    }
                }
            }
            if (slot_idx >= 0) {
                int was_active = g_overlays[slot_idx].active;
                g_overlays[slot_idx].active = 1;
                snprintf(g_overlays[slot_idx].dst_key, sizeof(g_overlays[slot_idx].dst_key), "%s", norm_dst);
                snprintf(g_overlays[slot_idx].merged_dir, sizeof(g_overlays[slot_idx].merged_dir), "%s", backing_dir);
                snprintf(g_overlays[slot_idx].upper_host, sizeof(g_overlays[slot_idx].upper_host), "%s", upper_host);
                g_overlays[slot_idx].ro = (eff_ro & HL_MOUNT_RO) ? 1 : 0;
                g_overlays[slot_idx].owner_mnt_id = hl_ns_active_mnt_id();
                if (!was_active)
                    atomic_fetch_add_explicit(&g_overlay_active_count, 1, memory_order_release);
            }
            pthread_mutex_unlock(&g_overlay_lock);
            if (slot_idx < 0) {
                (void)hl_vfs_remove_bind(norm_dst, 0);
                overlay_rm_tree(backing_dir);
                free(lower_hosts);
                return -LINUX_ENOSPC;
            }
            if (old_merged[0] && strcmp(old_merged, backing_dir) != 0)
                overlay_rm_tree(old_merged);
            hl_ns_save_mnt_vfs();
        }
        free(lower_hosts);
        return 0;
    }

    if (strcmp(fstype, "bpf") == 0) {
        if (rooted && dst_key[0] == '/') {
            char norm_dst[LINUX_PATH_MAX];
            normalize_mount_key(dst_key, norm_dst, sizeof(norm_dst));
            char backing_dir[HL_VFS_PATH_MAX];
            if (container_make_backing_dir("bpffs", backing_dir, sizeof(backing_dir)) < 0)
                return linux_errno();
            if (g_active && !private_ns) {
                int32_t rc = wc_hl_container_mount(g_vpid, src[0] ? src : "bpffs",
                                                   norm_dst, "bind", backing_dir);
                if (rc < 0) {
                    (void)rmdir(backing_dir);
                    return host_err_to_linux(rc);
                }
            }
            (void)hl_vfs_upsert_bind(norm_dst, backing_dir, ro_flag);
            if (private_ns) hl_ns_save_mnt_vfs();
        }
        return 0;
    }

    if (strcmp(fstype, "tmpfs") == 0) {
        if (g_active && !private_ns) {
            int32_t rc = wc_hl_container_mount(g_vpid, src, dst_key, fstype, data);
            if (rc < 0) return host_err_to_linux(rc);
        }
        if (rooted && dst_key[0] == '/') {
            char backing_dir[HL_VFS_PATH_MAX];
            if (container_make_backing_dir("tmpfs", backing_dir, sizeof(backing_dir)) < 0)
                return linux_errno();
            (void)hl_vfs_upsert_bind(dst_key, backing_dir, ro_flag);
            if (private_ns) hl_ns_save_mnt_vfs();
        }
        return 0;
    }

    if (strcmp(fstype, "proc") == 0 ||
        strcmp(fstype, "sysfs") == 0 ||
        strcmp(fstype, "cgroup2") == 0) {
        if (g_active && !private_ns) {
            int32_t rc = wc_hl_container_mount(g_vpid, src, dst_key, fstype, data);
            if (rc < 0) return host_err_to_linux(rc);
        }
        if (rooted && dst_key[0] == '/') {
            uint32_t mount_flags = HL_MOUNT_VIRTUAL;
            /* crun reopens the mountpoint through rootfsfd before pivot.
             * Keep the underlying directory visible until it becomes /proc. */
            if (!strcmp(fstype, "proc") && !strcmp(strrchr(dst_key, '/'), "/proc"))
                mount_flags |= HL_MOUNT_PROCFS;
            if (hl_vfs_upsert_bind(dst_key, "", mount_flags) < 0 &&
                (mount_flags & HL_MOUNT_PROCFS))
                return -LINUX_ENOSPC;
            if (private_ns) hl_ns_save_mnt_vfs();
        }
        return 0;
    }

    if (strcmp(fstype, "devpts") == 0) {
        if (g_active && !private_ns) {
            int32_t rc = wc_hl_container_mount(g_vpid, src, dst_key, fstype, data);
            if (rc < 0) return host_err_to_linux(rc);
        }
        if (rooted && dst_key[0] == '/') {
            char backing_dir[HL_VFS_PATH_MAX];
            if (container_make_backing_dir("devpts", backing_dir, sizeof(backing_dir)) < 0)
                return linux_errno();
            char ptmx_path[HL_VFS_PATH_MAX];
            int pn = snprintf(ptmx_path, sizeof(ptmx_path), "%s/ptmx", backing_dir);
            if (pn < 0 || (size_t)pn >= sizeof(ptmx_path)) return -LINUX_ENAMETOOLONG;
            int pfd = open(ptmx_path, O_CREAT | O_WRONLY | O_CLOEXEC, 0666);
            if (pfd < 0) return linux_errno();
            if (hl_mark_chrdev(pfd, 0x0502) < 0) {
                int err = linux_errno();
                close(pfd);
                return err;
            }
            close(pfd);
            if (hl_vfs_upsert_bind(dst_key, backing_dir, ro_flag) < 0)
                return -LINUX_ENOSPC;
            if (private_ns) hl_ns_save_mnt_vfs();
        }
        return 0;
    }

    if (!g_active || private_ns) return 0;
    int32_t rc = wc_hl_container_mount(g_vpid, src, dst_key, fstype, data);
    return (rc < 0) ? host_err_to_linux(rc) : 0;
}

int64_t hl_container_umount2(guest_t *g, uint64_t dst_gva, int flags) {
    /* Linux MNT_FORCE(1) | MNT_DETACH(2) | MNT_EXPIRE(4) | UMOUNT_NOFOLLOW(8). */
    if (flags & ~0x0f) return -LINUX_EINVAL;
    char dst[LINUX_PATH_MAX] = "";
    if (!dst_gva || guest_read_str(g, dst_gva, dst, sizeof(dst)) < 0) return -LINUX_EFAULT;
    int private_ns = hl_ns_in_private_mnt_ns();

    char norm_key[LINUX_PATH_MAX] = "";
    int vfs_removed = 0;
    int was_overlay = 0;
    if (hl_vfs_mode() == HL_FS_ROOTED) {
        const char *dst_key = dst;
        hl_vfs_resolve_t rdst;
        int follow = (flags & 8 /* UMOUNT_NOFOLLOW */) ? 0 : 1;
        int proc_umount = parse_proc_self_fd_path(dst);
        if (proc_umount >= 0 &&
            hl_vfs_resolve_at(proc_umount, ".", 1, 0, &rdst) == 0 &&
            rdst.guest_abs[0] == '/') {
            dst_key = rdst.guest_abs;
        } else if (hl_vfs_resolve_at(LINUX_AT_FDCWD, dst, follow, 0, &rdst) == 0 &&
            rdst.guest_abs[0] == '/') {
            dst_key = rdst.guest_abs;
        }
        normalize_mount_key(dst_key, norm_key, sizeof(norm_key));
        if (strcmp(norm_key, HL_VFS_OLDROOT_PREFIX) == 0 ||
            ((flags & LINUX_MNT_DETACH) != 0 &&
             (strcmp(dst, ".") == 0 || strcmp(norm_key, "/") == 0) &&
             hl_vfs_has_oldroot())) {
            int removed = hl_vfs_detach_oldroot();
            if (private_ns) return removed > 0 ? 0 : -LINUX_EINVAL;
        } else if (norm_key[0] == '/' && norm_key[1] != '\0') {
            was_overlay = overlay_umount_sync(norm_key, hl_ns_active_mnt_id());
            int rc = hl_vfs_remove_bind(norm_key, (flags & LINUX_MNT_DETACH) != 0);
            if (rc == 0) vfs_removed = 1;
            if (private_ns) {
                if (was_overlay || vfs_removed) hl_ns_save_mnt_vfs();
                return (was_overlay || vfs_removed) ? 0 : rc;
            }
            if (was_overlay) {
                hl_ns_save_mnt_vfs();
                return 0;
            }
        }
    }

    /* crun retries MNT_DETACH on "." until the old root is gone. */
    if (private_ns) return -LINUX_EINVAL;
    if (!g_active) return 0;
    const char *umount_target = norm_key[0] ? norm_key : dst;
    int32_t rc = wc_hl_container_umount(g_vpid, umount_target);
    if (rc < 0 && vfs_removed && rc == -EINVAL)
        return 0;
    return (rc < 0) ? host_err_to_linux(rc) : 0;
}

/* =========================================================================
 * cgroupfs v2 & container /proc VFS (files, dirs, getdents64, statfs, inotify)
 * ========================================================================= */

typedef struct {
    int is_cgroup;
    int is_dir;
    int is_sysfs;
    int is_net_sink;
    int is_backlight;
    int is_rfkill;
    int rfkill_idx;
    char rfkill_leaf[16];
    size_t file_size;
    uint64_t ino;
    uid_t uid;
    gid_t gid;
    int has_owner;
    char path[LINUX_PATH_MAX];
    /* Directory iteration state (populated when is_dir == 1). */
    pthread_mutex_t lock;
    size_t count;
    size_t pos;
    wc_hl_dir_entry *entries;
} container_file_t;

static hl_fd_ops_t container_file_ops;
static pthread_once_t container_file_ops_once = PTHREAD_ONCE_INIT;
static int64_t container_file_write(hl_open_file_t *of, int host_fd, guest_t *g,
                                    uint64_t buf_gva, uint64_t count);
static void container_file_destroy(hl_open_file_t *of);

static void container_file_ops_init(void) {
    container_file_ops = hl_fd_ops_host_file;
    container_file_ops.write = container_file_write;
    container_file_ops.destroy = container_file_destroy;
}

static const hl_fd_ops_t *get_container_file_ops(void) {
    pthread_once(&container_file_ops_once, container_file_ops_init);
    return &container_file_ops;
}

static container_file_t *container_file_alloc(void) {
    container_file_t *cf = calloc(1, sizeof(*cf));
    if (!cf) return NULL;
    if (pthread_mutex_init(&cf->lock, NULL) != 0) {
        free(cf);
        return NULL;
    }
    return cf;
}

static void container_file_free(container_file_t *cf) {
    if (!cf) return;
    pthread_mutex_destroy(&cf->lock);
    free(cf->entries);
    free(cf);
}
static int net_vfs_stat(const char *norm, struct stat *st);
static int64_t net_vfs_open(const char *norm, int linux_flags);
static int join_normalize_guest_path(const char *base, const char *rel,
                                     char *out, size_t out_sz);

/* =========================================================================
 * Virtual /sys/class/backlight/apple-panel-bl/ -> macOS DisplayServices
 * ========================================================================= */

#define HL_BACKLIGHT_MAX 1000U

typedef uint32_t (*bl_cg_main_display_fn)(void);
typedef int32_t (*bl_ds_get_fn)(uint32_t, float *);
typedef int32_t (*bl_ds_set_fn)(uint32_t, float);
typedef double (*bl_cd_get_fn)(uint32_t);
typedef void (*bl_cd_set_fn)(uint32_t, double);

static pthread_once_t g_bl_once = PTHREAD_ONCE_INIT;
static bl_cg_main_display_fn g_bl_cg_main_display = NULL;
static bl_ds_get_fn g_bl_ds_get = NULL;
static bl_ds_set_fn g_bl_ds_set = NULL;
static bl_cd_get_fn g_bl_cd_get = NULL;
static bl_cd_set_fn g_bl_cd_set = NULL;
static _Atomic uint32_t g_bl_cached = 750U;

static void backlight_init_once(void) {
#ifdef __APPLE__
    void *cg = dlopen("/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics", RTLD_LAZY);
    if (cg) {
        g_bl_cg_main_display = (bl_cg_main_display_fn)dlsym(cg, "CGMainDisplayID");
    }
    void *ds = dlopen("/System/Library/PrivateFrameworks/DisplayServices.framework/DisplayServices", RTLD_LAZY);
    if (ds) {
        g_bl_ds_get = (bl_ds_get_fn)dlsym(ds, "DisplayServicesGetBrightness");
        g_bl_ds_set = (bl_ds_set_fn)dlsym(ds, "DisplayServicesSetBrightness");
    }
    void *cd = dlopen("/System/Library/PrivateFrameworks/CoreDisplay.framework/CoreDisplay", RTLD_LAZY);
    if (cd) {
        g_bl_cd_get = (bl_cd_get_fn)dlsym(cd, "CoreDisplay_Display_GetUserBrightness");
        g_bl_cd_set = (bl_cd_set_fn)dlsym(cd, "CoreDisplay_Display_SetUserBrightness");
    }
#endif
}

static uint32_t backlight_get_brightness(void) {
    pthread_once(&g_bl_once, backlight_init_once);
    uint32_t display = g_bl_cg_main_display ? g_bl_cg_main_display() : 0U;
    if (g_bl_ds_get) {
        float val = 0.0f;
        if (g_bl_ds_get(display, &val) == 0 && val >= 0.0f && val <= 1.0f) {
            uint32_t scaled = (uint32_t)(val * (float)HL_BACKLIGHT_MAX + 0.5f);
            if (scaled > HL_BACKLIGHT_MAX) scaled = HL_BACKLIGHT_MAX;
            atomic_store(&g_bl_cached, scaled);
            return scaled;
        }
    }
    if (g_bl_cd_get) {
        double val = g_bl_cd_get(display);
        if (val >= 0.0 && val <= 1.0) {
            uint32_t scaled = (uint32_t)(val * (double)HL_BACKLIGHT_MAX + 0.5);
            if (scaled > HL_BACKLIGHT_MAX) scaled = HL_BACKLIGHT_MAX;
            atomic_store(&g_bl_cached, scaled);
            return scaled;
        }
    }
    return atomic_load(&g_bl_cached);
}

static void backlight_set_brightness(uint32_t val) {
    if (val > HL_BACKLIGHT_MAX) val = HL_BACKLIGHT_MAX;
    pthread_once(&g_bl_once, backlight_init_once);
    atomic_store(&g_bl_cached, val);
    float f = (float)val / (float)HL_BACKLIGHT_MAX;
    uint32_t display = g_bl_cg_main_display ? g_bl_cg_main_display() : 0U;
    if (g_bl_ds_set && g_bl_ds_set(display, f) == 0) {
        return;
    }
    if (g_bl_cd_set) {
        g_bl_cd_set(display, (double)f);
    }
}

/* Returns 1 for writable `brightness`, 2 for read-only `actual_brightness`, 0 otherwise. */
static int backlight_classify_path(const char *norm) {
    if (!norm) return 0;
    if (strcmp(norm, "/sys/class/backlight/apple-panel-bl/brightness") == 0 ||
        strcmp(norm, "/sys/devices/platform/apple-panel-bl/backlight/apple-panel-bl/brightness") == 0) {
        return 1;
    }
    if (strcmp(norm, "/sys/class/backlight/apple-panel-bl/actual_brightness") == 0 ||
        strcmp(norm, "/sys/devices/platform/apple-panel-bl/backlight/apple-panel-bl/actual_brightness") == 0) {
        return 2;
    }
    return 0;
}

static int backlight_vfs_stat(const char *norm, struct stat *st) {
    int kind = backlight_classify_path(norm);
    if (kind == 0) return -2;
    char buf[32];
    int n = snprintf(buf, sizeof(buf), "%u\n", backlight_get_brightness());
    memset(st, 0, sizeof(*st));
    st->st_ino = (kind == 1) ? 0x53000001ULL : 0x53000002ULL;
    st->st_dev = (dev_t)3;
    st->st_mode = S_IFREG | (kind == 1 ? 0666 : 0444);
    st->st_size = (off_t)(n > 0 ? n : 2);
    st->st_nlink = 1;
    return 0;
}

static int64_t backlight_vfs_open(const char *norm, int linux_flags) {
    int kind = backlight_classify_path(norm);
    if (kind == 0) return INT64_MIN;
    if (linux_flags & LINUX_O_DIRECTORY) return -LINUX_ENOTDIR;
    if (kind == 2 && (linux_flags & (LINUX_O_WRONLY | LINUX_O_RDWR))) return -LINUX_EACCES;
    char buf[32];
    int n = snprintf(buf, sizeof(buf), "%u\n", backlight_get_brightness());
    size_t len = (n > 0 && (size_t)n < sizeof(buf)) ? (size_t)n : 2U;
    int host = make_synthetic_fd((const uint8_t *)buf, len);
    if (host < 0) return linux_errno();
    container_file_t *cf = container_file_alloc();
    if (!cf) { close(host); return -LINUX_ENOMEM; }
    cf->is_dir = 0;
    cf->is_sysfs = 1;
    cf->is_backlight = kind;
    cf->file_size = len;
    cf->ino = (kind == 1) ? 0x53000001ULL : 0x53000002ULL;
    snprintf(cf->path, sizeof(cf->path), "%s", norm);
    hl_open_file_t *of = hl_open_file_create(FD_REGULAR, get_container_file_ops(),
        (uint32_t)(linux_flags & ~LINUX_O_CLOEXEC), cf);
    if (!of) { container_file_free(cf); close(host); return -LINUX_ENOMEM; }
    int gfd = hl_fd_install(of, host, (linux_flags & LINUX_O_CLOEXEC) ? LINUX_O_CLOEXEC : 0);
    if (gfd < 0) return -LINUX_EMFILE;
    container_set_fd_linux_flags(gfd, of, linux_flags);
    return gfd;
}

static int parse_backlight_u32(const uint8_t *buf, size_t len, uint32_t *out) {
    if (!buf || !out) return -1;
    size_t i = 0;
    while (i < len && (buf[i] == ' ' || buf[i] == '\t' || buf[i] == '\r' || buf[i] == '\n')) i++;
    if (i >= len || buf[i] < '0' || buf[i] > '9') return -1;
    uint64_t acc = 0;
    while (i < len && buf[i] >= '0' && buf[i] <= '9') {
        acc = acc * 10ULL + (uint64_t)(buf[i] - '0');
        if (acc > HL_BACKLIGHT_MAX) acc = HL_BACKLIGHT_MAX;
        i++;
    }
    while (i < len && (buf[i] == ' ' || buf[i] == '\t' || buf[i] == '\r' || buf[i] == '\n' || buf[i] == '\0')) i++;
    if (i != len) return -1;
    *out = (uint32_t)acc;
    return 0;
}

/* =========================================================================
 * Virtual DRM GPU sysfs (/sys/class/drm/card0/device/*) -> wc-hl-manager
 * Exposed ONLY when the virtual GPU is attached (SV_SOCKET / SV_DRM_NODE).
 * ========================================================================= */

static int drm_gpu_attached(void) {
    const char *sv_sock = getenv("SV_SOCKET");
    if (sv_sock && sv_sock[0] != '\0') return 1;
    const char *sv_drm = getenv("SV_DRM_NODE");
    if (sv_drm && sv_drm[0] != '\0') return 1;
    return 0;
}

static int drm_sysfs_classify_path(const char *norm) {
    if (!norm || !g_active || !drm_gpu_attached()) return 0;
    const char *leaf = NULL;
    if (strncmp(norm, "/sys/class/drm/card0/device/", 28) == 0) {
        leaf = norm + 28;
    } else if (strncmp(norm, "/sys/devices/pci0000:00/0000:00:02.0/", 37) == 0) {
        leaf = norm + 37;
    } else {
        return 0;
    }
    if (strcmp(leaf, "gpu_busy_percent") == 0) return 1;
    if (strcmp(leaf, "mem_info_vram_used") == 0) return 2;
    if (strcmp(leaf, "mem_info_vram_total") == 0) return 3;
    if (strcmp(leaf, "product_name") == 0) return 4;
    return 0;
}

static int drm_sysfs_vfs_stat(const char *norm, struct stat *st) {
    int kind = drm_sysfs_classify_path(norm);
    if (kind == 0) return -2;
    uint8_t buf[256];
    size_t len = 0;
    int32_t rc = wc_hl_proc_read(g_vpid, norm, buf, sizeof(buf), &len);
    if (rc < 0) {
        errno = -rc;
        return -1;
    }
    memset(st, 0, sizeof(*st));
    st->st_ino = 0x53000100ULL + (uint64_t)kind;
    st->st_dev = (dev_t)3;
    st->st_mode = S_IFREG | 0444;
    st->st_size = (off_t)len;
    st->st_nlink = 1;
    return 0;
}

static int64_t drm_sysfs_vfs_open(const char *norm, int linux_flags) {
    int kind = drm_sysfs_classify_path(norm);
    if (kind == 0) return INT64_MIN;
    if (linux_flags & LINUX_O_DIRECTORY) return -LINUX_ENOTDIR;
    if (linux_flags & (LINUX_O_WRONLY | LINUX_O_RDWR)) return -LINUX_EACCES;
    uint8_t buf[256];
    size_t len = 0;
    int32_t rc = wc_hl_proc_read(g_vpid, norm, buf, sizeof(buf), &len);
    if (rc < 0) return host_err_to_linux(rc);
    if (len > sizeof(buf)) len = sizeof(buf);
    int host = make_synthetic_fd(buf, len);
    if (host < 0) return linux_errno();
    container_file_t *cf = container_file_alloc();
    if (!cf) { close(host); return -LINUX_ENOMEM; }
    cf->is_dir = 0;
    cf->is_sysfs = 1;
    cf->file_size = len;
    cf->ino = 0x53000100ULL + (uint64_t)kind;
    snprintf(cf->path, sizeof(cf->path), "%s", norm);
    hl_open_file_t *of = hl_open_file_create(FD_REGULAR, get_container_file_ops(),
        (uint32_t)(linux_flags & ~LINUX_O_CLOEXEC), cf);
    if (!of) { container_file_free(cf); close(host); return -LINUX_ENOMEM; }
    int gfd = hl_fd_install(of, host, (linux_flags & LINUX_O_CLOEXEC) ? LINUX_O_CLOEXEC : 0);
    if (gfd < 0) return -LINUX_EMFILE;
    container_set_fd_linux_flags(gfd, of, linux_flags);
    return gfd;
}

/* =========================================================================
 * Virtual /sys/class/rfkill/rfkill{0,1}/{type,name,soft,hard,state}
 * Backed by shared persistent JSON state ($WC_RFKILL_STATE_FILE).
 * ========================================================================= */
extern int hl_rfkill_sysfs_read(int idx, const char *leaf, char *buf, size_t cap);
extern int hl_rfkill_sysfs_write(int idx, const char *leaf, const char *data, size_t len);

/* Returns: 0 = not rfkill, 1 = /sys/class/rfkill dir, 2 = rfkill0 dir,
 * 3 = rfkill1 dir, 10..14 = rfkill0 leaf, 20..24 = rfkill1 leaf. */
static int rfkill_sysfs_classify_path(const char *norm, int *idx_out, const char **leaf_out) {
    if (!norm || strncmp(norm, "/sys/class/rfkill", 17) != 0) return 0;
    const char *rest = norm + 17;
    if (*rest == '\0') return 1;
    if (*rest != '/') return 0;
    rest++;
    int idx = -1;
    if (strncmp(rest, "rfkill0", 7) == 0) {
        idx = 0;
        rest += 7;
    } else if (strncmp(rest, "rfkill1", 7) == 0) {
        idx = 1;
        rest += 7;
    } else {
        return 0;
    }
    if (idx_out) *idx_out = idx;
    if (*rest == '\0') return idx == 0 ? 2 : 3;
    if (*rest != '/') return 0;
    rest++;
    if (leaf_out) *leaf_out = rest;
    int base = idx == 0 ? 10 : 20;
    if (strcmp(rest, "type") == 0) return base + 0;
    if (strcmp(rest, "name") == 0) return base + 1;
    if (strcmp(rest, "soft") == 0) return base + 2;
    if (strcmp(rest, "hard") == 0) return base + 3;
    if (strcmp(rest, "state") == 0) return base + 4;
    return 0;
}

static int rfkill_sysfs_vfs_stat(const char *norm, struct stat *st) {
    int idx = 0;
    const char *leaf = NULL;
    int kind = rfkill_sysfs_classify_path(norm, &idx, &leaf);
    if (kind == 0) return -2;
    memset(st, 0, sizeof(*st));
    st->st_dev = (dev_t)3;
    if (kind <= 3) {
        st->st_ino = 0x54000000ULL + (uint64_t)kind;
        st->st_mode = S_IFDIR | 0555;
        st->st_nlink = (kind == 1) ? 4 : 2;
        return 0;
    }
    char buf[64];
    int n = hl_rfkill_sysfs_read(idx, leaf, buf, sizeof(buf));
    if (n < 0) { errno = -n; return -1; }
    int writable = (strcmp(leaf, "soft") == 0 || strcmp(leaf, "state") == 0);
    st->st_ino = 0x54000100ULL + (uint64_t)kind;
    st->st_mode = S_IFREG | (writable ? 0644 : 0444);
    st->st_size = (off_t)n;
    st->st_nlink = 1;
    return 0;
}

static int64_t rfkill_sysfs_vfs_open(const char *norm, int linux_flags) {
    int idx = 0;
    const char *leaf = NULL;
    int kind = rfkill_sysfs_classify_path(norm, &idx, &leaf);
    if (kind == 0) return INT64_MIN;
    const hl_fd_ops_t *cf_ops = get_container_file_ops();
    if (kind <= 3) {
        if ((linux_flags & 3) != 0 && !(linux_flags & LINUX_O_PATH))
            return -LINUX_EISDIR;
        wc_hl_dir_entry *ents = calloc(8, sizeof(*ents));
        if (!ents) return -LINUX_ENOMEM;
        size_t cnt = 0;
        if (kind == 1) {
            ents[0].ino = 0x54000002ULL; ents[0].is_dir = 1; snprintf(ents[0].name, sizeof(ents[0].name), "rfkill0");
            ents[1].ino = 0x54000003ULL; ents[1].is_dir = 1; snprintf(ents[1].name, sizeof(ents[1].name), "rfkill1");
            cnt = 2;
        } else {
            static const char *const names[5] = { "type", "name", "soft", "hard", "state" };
            uint64_t base = (kind == 2) ? 0x5400010aULL : 0x54000114ULL;
            for (size_t i = 0; i < 5; i++) {
                ents[i].ino = base + i;
                ents[i].is_dir = 0;
                snprintf(ents[i].name, sizeof(ents[i].name), "%s", names[i]);
            }
            cnt = 5;
        }
        int host = make_synthetic_fd(NULL, 0);
        if (host < 0) { free(ents); return linux_errno(); }
        container_file_t *cf = container_file_alloc();
        if (!cf) { free(ents); close(host); return -LINUX_ENOMEM; }
        cf->is_dir = 1;
        cf->is_sysfs = 1;
        cf->ino = 0x54000000ULL + (uint64_t)kind;
        cf->count = cnt;
        cf->pos = 0;
        cf->entries = ents;
        snprintf(cf->path, sizeof(cf->path), "%s", norm);
        hl_open_file_t *of = hl_open_file_create(FD_REGULAR, cf_ops,
            (uint32_t)(linux_flags & ~LINUX_O_CLOEXEC), cf);
        if (!of) { container_file_free(cf); close(host); return -LINUX_ENOMEM; }
        int gfd = hl_fd_install(of, host, (linux_flags & LINUX_O_CLOEXEC) ? LINUX_O_CLOEXEC : 0);
        if (gfd < 0) return -LINUX_EMFILE;
        container_set_fd_linux_flags(gfd, of, linux_flags);
        return gfd;
    }
    if (linux_flags & LINUX_O_DIRECTORY) return -LINUX_ENOTDIR;
    int writable = (strcmp(leaf, "soft") == 0 || strcmp(leaf, "state") == 0);
    if (!writable && (linux_flags & (LINUX_O_WRONLY | LINUX_O_RDWR)))
        return -LINUX_EACCES;
    char buf[64];
    int n = hl_rfkill_sysfs_read(idx, leaf, buf, sizeof(buf));
    if (n < 0) return n;
    int host = make_synthetic_fd((const uint8_t *)buf, (size_t)n);
    if (host < 0) return linux_errno();
    container_file_t *cf = container_file_alloc();
    if (!cf) { close(host); return -LINUX_ENOMEM; }
    cf->is_dir = 0;
    cf->is_sysfs = 1;
    cf->is_rfkill = 1;
    cf->rfkill_idx = idx;
    snprintf(cf->rfkill_leaf, sizeof(cf->rfkill_leaf), "%s", leaf);
    cf->file_size = (size_t)n;
    cf->ino = 0x54000100ULL + (uint64_t)kind;
    snprintf(cf->path, sizeof(cf->path), "%s", norm);
    hl_open_file_t *of = hl_open_file_create(FD_REGULAR, cf_ops,
        (uint32_t)(linux_flags & ~LINUX_O_CLOEXEC), cf);
    if (!of) { container_file_free(cf); close(host); return -LINUX_ENOMEM; }
    int gfd = hl_fd_install(of, host, (linux_flags & LINUX_O_CLOEXEC) ? LINUX_O_CLOEXEC : 0);
    if (gfd < 0) return -LINUX_EMFILE;
    container_set_fd_linux_flags(gfd, of, linux_flags);
    return gfd;
}

/* =========================================================================
 * Virtual /sys/devices/system/cpu topology & identification (for Chromium
 * cpuinfo, XNNPACK, PyTorch, Wine, etc. in both standalone and container mode).
 * ========================================================================= */
static int cpu_sysfs_ncpu(void) {
    int ncpu = 0;
#ifdef __APPLE__
    size_t sz = sizeof(ncpu);
    if (sysctlbyname("hw.ncpu", &ncpu, &sz, NULL, 0) != 0) ncpu = 0;
#endif
    if (ncpu < 1) {
        long sc = sysconf(_SC_NPROCESSORS_ONLN);
        if (sc > 0) ncpu = (int)sc;
    }
    if (ncpu < 1) ncpu = 1;
    if (ncpu > 64) ncpu = 64;
    return ncpu;
}

/* Returns:
 *   0  = not /sys/devices/system[/cpu...]
 *   1  = /sys/devices/system (dir)
 *   2  = /sys/devices/system/cpu (dir)
 *   3  = /sys/devices/system/cpu/cpu<i> (dir)
 *   4  = /sys/devices/system/cpu/cpu<i>/topology (dir)
 *   5  = /sys/devices/system/cpu/cpu<i>/regs (dir)
 *   6  = /sys/devices/system/cpu/cpu<i>/regs/identification (dir)
 *   7  = /sys/devices/system/cpu/cpu<i>/cpufreq (dir)
 *   10 = /sys/devices/system/cpu/{possible,present,online,kernel_max,offline,isolated}
 *   11 = /sys/devices/system/cpu/cpu<i>/online
 *   12 = /sys/devices/system/cpu/cpu<i>/topology/<leaf>
 *   13 = /sys/devices/system/cpu/cpu<i>/regs/identification/midr_el1
 *   14 = /sys/devices/system/cpu/cpu<i>/cpufreq/<leaf>
 */
static int cpu_sysfs_classify_path(const char *norm, int *cpu_idx_out, const char **leaf_out) {
    if (!norm || strncmp(norm, "/sys/devices/system", 19) != 0) return 0;
    const char *p = norm + 19;
    if (*p == '\0') return 1;
    if (strncmp(p, "/cpu", 4) != 0) return 0;
    p += 4;
    if (*p == '\0') return 2;
    if (*p != '/') return 0;
    p++;

    if (strcmp(p, "possible") == 0 || strcmp(p, "present") == 0 ||
        strcmp(p, "online") == 0 || strcmp(p, "kernel_max") == 0 ||
        strcmp(p, "offline") == 0 || strcmp(p, "isolated") == 0) {
        if (leaf_out) *leaf_out = p;
        return 10;
    }

    if (strncmp(p, "cpu", 3) != 0 || p[3] < '0' || p[3] > '9') return 0;
    const char *num = p + 3;
    if (num[0] == '0' && num[1] >= '0' && num[1] <= '9') return 0;
    char *end = NULL;
    unsigned long idx = strtoul(num, &end, 10);
    if (!end || end == num || (*end != '\0' && *end != '/')) return 0;
    int ncpu = cpu_sysfs_ncpu();
    if (idx >= (unsigned long)ncpu) return 0;
    if (cpu_idx_out) *cpu_idx_out = (int)idx;

    if (*end == '\0') return 3;
    const char *sub = end + 1;
    if (strcmp(sub, "online") == 0) {
        if (leaf_out) *leaf_out = sub;
        return 11;
    }
    if (strcmp(sub, "topology") == 0) return 4;
    if (strncmp(sub, "topology/", 9) == 0) {
        const char *leaf = sub + 9;
        if (strcmp(leaf, "physical_package_id") == 0 ||
            strcmp(leaf, "core_id") == 0 ||
            strcmp(leaf, "cluster_id") == 0 ||
            strcmp(leaf, "core_siblings_list") == 0 ||
            strcmp(leaf, "core_siblings") == 0 ||
            strcmp(leaf, "thread_siblings_list") == 0 ||
            strcmp(leaf, "thread_siblings") == 0 ||
            strcmp(leaf, "package_cpus_list") == 0 ||
            strcmp(leaf, "package_cpus") == 0 ||
            strcmp(leaf, "cluster_cpus_list") == 0 ||
            strcmp(leaf, "cluster_cpus") == 0) {
            if (leaf_out) *leaf_out = leaf;
            return 12;
        }
        return 0;
    }
    if (strcmp(sub, "regs") == 0) return 5;
    if (strcmp(sub, "regs/identification") == 0) return 6;
    if (strcmp(sub, "regs/identification/midr_el1") == 0) {
        if (leaf_out) *leaf_out = "midr_el1";
        return 13;
    }
    if (strcmp(sub, "cpufreq") == 0) return 7;
    if (strncmp(sub, "cpufreq/", 8) == 0) {
        const char *leaf = sub + 8;
        if (strcmp(leaf, "cpuinfo_max_freq") == 0 ||
            strcmp(leaf, "cpuinfo_min_freq") == 0 ||
            strcmp(leaf, "scaling_cur_freq") == 0) {
            if (leaf_out) *leaf_out = leaf;
            return 14;
        }
        return 0;
    }
    return 0;
}

static int cpu_sysfs_format_mask(uint64_t mask, int ncpu, char *buf, size_t cap) {
    if (ncpu <= 32) {
        return snprintf(buf, cap, "%08x\n", (unsigned)(mask & 0xffffffffU));
    }
    return snprintf(buf, cap, "%08x,%08x\n",
                    (unsigned)(mask >> 32), (unsigned)(mask & 0xffffffffU));
}

static int cpu_sysfs_format_file(int kind, int idx, const char *leaf, char *buf, size_t cap) {
    int ncpu = cpu_sysfs_ncpu();
    uint64_t all_mask = (ncpu >= 64) ? ~0ULL : ((1ULL << ncpu) - 1ULL);
    int n = -1;
    if (kind == 10) {
        if (strcmp(leaf, "possible") == 0 || strcmp(leaf, "present") == 0 ||
            strcmp(leaf, "online") == 0) {
            n = (ncpu == 1) ? snprintf(buf, cap, "0\n")
                            : snprintf(buf, cap, "0-%d\n", ncpu - 1);
        } else if (strcmp(leaf, "kernel_max") == 0) {
            n = snprintf(buf, cap, "%d\n", ncpu - 1);
        } else {
            n = snprintf(buf, cap, "\n");
        }
    } else if (kind == 11) {
        n = snprintf(buf, cap, "1\n");
    } else if (kind == 12) {
        if (strcmp(leaf, "physical_package_id") == 0 || strcmp(leaf, "cluster_id") == 0) {
            n = snprintf(buf, cap, "0\n");
        } else if (strcmp(leaf, "core_id") == 0 || strcmp(leaf, "thread_siblings_list") == 0) {
            n = snprintf(buf, cap, "%d\n", idx);
        } else if (strcmp(leaf, "thread_siblings") == 0) {
            n = cpu_sysfs_format_mask(1ULL << idx, ncpu, buf, cap);
        } else if (strcmp(leaf, "core_siblings_list") == 0 ||
                   strcmp(leaf, "package_cpus_list") == 0 ||
                   strcmp(leaf, "cluster_cpus_list") == 0) {
            n = (ncpu == 1) ? snprintf(buf, cap, "0\n")
                            : snprintf(buf, cap, "0-%d\n", ncpu - 1);
        } else {
            n = cpu_sysfs_format_mask(all_mask, ncpu, buf, cap);
        }
    } else if (kind == 13) {
        /* Matches /proc/cpuinfo: Apple (0x61), variant 1, arch 0xf, part 0x022, rev 1. */
        n = snprintf(buf, cap, "0x00000000611f0221\n");
    } else if (kind == 14) {
        if (strcmp(leaf, "cpuinfo_min_freq") == 0) {
            n = snprintf(buf, cap, "600000\n");
        } else {
            n = snprintf(buf, cap, "3200000\n");
        }
    }
    if (n < 0) return -LINUX_ENOENT;
    if ((size_t)n >= cap) n = (int)(cap - 1);
    return n;
}

static uint64_t cpu_sysfs_ino(int kind, int idx, const char *leaf) {
    uint64_t h = 0x55000000ULL + ((uint64_t)kind << 16) + ((uint64_t)(idx + 1) << 8);
    if (leaf) {
        for (const char *p = leaf; *p; p++) h = (h * 31ULL) ^ (uint8_t)*p;
    }
    return 0x55000000ULL | (h & 0x00ffffffULL);
}

static int cpu_sysfs_vfs_stat(const char *norm, struct stat *st) {
    int idx = -1;
    const char *leaf = NULL;
    int kind = cpu_sysfs_classify_path(norm, &idx, &leaf);
    if (kind == 0) return -2;
    memset(st, 0, sizeof(*st));
    st->st_dev = (dev_t)3;
    st->st_ino = (ino_t)cpu_sysfs_ino(kind, idx, leaf);
    if (kind <= 7) {
        st->st_mode = S_IFDIR | 0555;
        if (kind == 1) st->st_nlink = 3;
        else if (kind == 2) st->st_nlink = (nlink_t)(2 + cpu_sysfs_ncpu());
        else if (kind == 3) st->st_nlink = 5;
        else if (kind == 5) st->st_nlink = 3;
        else st->st_nlink = 2;
        return 0;
    }
    char buf[64];
    int n = cpu_sysfs_format_file(kind, idx, leaf, buf, sizeof(buf));
    if (n < 0) { errno = ENOENT; return -1; }
    st->st_mode = S_IFREG | 0444;
    st->st_size = (off_t)n;
    st->st_nlink = 1;
    return 0;
}

static int64_t cpu_sysfs_vfs_open(const char *norm, int linux_flags) {
    int idx = -1;
    const char *leaf = NULL;
    int kind = cpu_sysfs_classify_path(norm, &idx, &leaf);
    if (kind == 0) return INT64_MIN;
    const hl_fd_ops_t *cf_ops = get_container_file_ops();
    if (kind <= 7) {
        if ((linux_flags & 3) != 0 && !(linux_flags & LINUX_O_PATH))
            return -LINUX_EISDIR;
        int ncpu = cpu_sysfs_ncpu();
        size_t cap = (kind == 2) ? (size_t)(ncpu + 8) : 16;
        wc_hl_dir_entry *ents = calloc(cap, sizeof(*ents));
        if (!ents) return -LINUX_ENOMEM;
        size_t cnt = 0;
        if (kind == 1) {
            ents[cnt].ino = cpu_sysfs_ino(2, -1, NULL); ents[cnt].is_dir = 1;
            snprintf(ents[cnt].name, sizeof(ents[cnt].name), "cpu"); cnt++;
        } else if (kind == 2) {
            static const char *const top_files[] = {
                "possible", "present", "online", "kernel_max", "offline", "isolated"
            };
            for (size_t i = 0; i < sizeof(top_files) / sizeof(top_files[0]); i++) {
                ents[cnt].ino = cpu_sysfs_ino(10, -1, top_files[i]);
                ents[cnt].is_dir = 0;
                snprintf(ents[cnt].name, sizeof(ents[cnt].name), "%s", top_files[i]);
                cnt++;
            }
            for (int i = 0; i < ncpu; i++) {
                ents[cnt].ino = cpu_sysfs_ino(3, i, NULL);
                ents[cnt].is_dir = 1;
                snprintf(ents[cnt].name, sizeof(ents[cnt].name), "cpu%d", i);
                cnt++;
            }
        } else if (kind == 3) {
            ents[cnt].ino = cpu_sysfs_ino(11, idx, "online"); ents[cnt].is_dir = 0;
            snprintf(ents[cnt].name, sizeof(ents[cnt].name), "online"); cnt++;
            ents[cnt].ino = cpu_sysfs_ino(4, idx, NULL); ents[cnt].is_dir = 1;
            snprintf(ents[cnt].name, sizeof(ents[cnt].name), "topology"); cnt++;
            ents[cnt].ino = cpu_sysfs_ino(5, idx, NULL); ents[cnt].is_dir = 1;
            snprintf(ents[cnt].name, sizeof(ents[cnt].name), "regs"); cnt++;
            ents[cnt].ino = cpu_sysfs_ino(7, idx, NULL); ents[cnt].is_dir = 1;
            snprintf(ents[cnt].name, sizeof(ents[cnt].name), "cpufreq"); cnt++;
        } else if (kind == 4) {
            static const char *const topo_files[] = {
                "physical_package_id", "core_id", "cluster_id",
                "core_siblings_list", "core_siblings",
                "thread_siblings_list", "thread_siblings",
                "package_cpus_list", "package_cpus",
                "cluster_cpus_list", "cluster_cpus"
            };
            for (size_t i = 0; i < sizeof(topo_files) / sizeof(topo_files[0]); i++) {
                ents[cnt].ino = cpu_sysfs_ino(12, idx, topo_files[i]);
                ents[cnt].is_dir = 0;
                snprintf(ents[cnt].name, sizeof(ents[cnt].name), "%s", topo_files[i]);
                cnt++;
            }
        } else if (kind == 5) {
            ents[cnt].ino = cpu_sysfs_ino(6, idx, NULL); ents[cnt].is_dir = 1;
            snprintf(ents[cnt].name, sizeof(ents[cnt].name), "identification"); cnt++;
        } else if (kind == 6) {
            ents[cnt].ino = cpu_sysfs_ino(13, idx, "midr_el1"); ents[cnt].is_dir = 0;
            snprintf(ents[cnt].name, sizeof(ents[cnt].name), "midr_el1"); cnt++;
        } else if (kind == 7) {
            static const char *const freq_files[] = {
                "cpuinfo_max_freq", "cpuinfo_min_freq", "scaling_cur_freq"
            };
            for (size_t i = 0; i < sizeof(freq_files) / sizeof(freq_files[0]); i++) {
                ents[cnt].ino = cpu_sysfs_ino(14, idx, freq_files[i]);
                ents[cnt].is_dir = 0;
                snprintf(ents[cnt].name, sizeof(ents[cnt].name), "%s", freq_files[i]);
                cnt++;
            }
        }
        int host = make_synthetic_fd(NULL, 0);
        if (host < 0) { free(ents); return linux_errno(); }
        container_file_t *cf = container_file_alloc();
        if (!cf) { free(ents); close(host); return -LINUX_ENOMEM; }
        cf->is_dir = 1;
        cf->is_sysfs = 1;
        cf->ino = cpu_sysfs_ino(kind, idx, leaf);
        cf->count = cnt;
        cf->pos = 0;
        cf->entries = ents;
        snprintf(cf->path, sizeof(cf->path), "%s", norm);
        hl_open_file_t *of = hl_open_file_create(FD_REGULAR, cf_ops,
            (uint32_t)(linux_flags & ~LINUX_O_CLOEXEC), cf);
        if (!of) { container_file_free(cf); close(host); return -LINUX_ENOMEM; }
        int gfd = hl_fd_install(of, host, (linux_flags & LINUX_O_CLOEXEC) ? LINUX_O_CLOEXEC : 0);
        if (gfd < 0) return -LINUX_EMFILE;
        container_set_fd_linux_flags(gfd, of, linux_flags);
        return gfd;
    }

    if (linux_flags & LINUX_O_DIRECTORY) return -LINUX_ENOTDIR;
    if (linux_flags & (LINUX_O_WRONLY | LINUX_O_RDWR)) return -LINUX_EACCES;
    char buf[64];
    int n = cpu_sysfs_format_file(kind, idx, leaf, buf, sizeof(buf));
    if (n < 0) return n;
    int host = make_synthetic_fd((const uint8_t *)buf, (size_t)n);
    if (host < 0) return linux_errno();
    container_file_t *cf = container_file_alloc();
    if (!cf) { close(host); return -LINUX_ENOMEM; }
    cf->is_dir = 0;
    cf->is_sysfs = 1;
    cf->file_size = (size_t)n;
    cf->ino = cpu_sysfs_ino(kind, idx, leaf);
    snprintf(cf->path, sizeof(cf->path), "%s", norm);
    hl_open_file_t *of = hl_open_file_create(FD_REGULAR, cf_ops,
        (uint32_t)(linux_flags & ~LINUX_O_CLOEXEC), cf);
    if (!of) { container_file_free(cf); close(host); return -LINUX_ENOMEM; }
    int gfd = hl_fd_install(of, host, (linux_flags & LINUX_O_CLOEXEC) ? LINUX_O_CLOEXEC : 0);
    if (gfd < 0) return -LINUX_EMFILE;
    container_set_fd_linux_flags(gfd, of, linux_flags);
    return gfd;
}

/* Normalize /proc paths: collapse duplicate slashes, strip trailing '/' and '/.'. */
static int normalize_proc_path(const char *path, char *out, size_t cap) {
    if (!path || path[0] != '/' || cap < 2) return 0;
    size_t o = 0;
    for (size_t i = 0; path[i] && o + 1 < cap; i++) {
        if (path[i] == '/' && o > 0 && out[o - 1] == '/') continue;
        out[o++] = path[i];
    }
    out[o] = '\0';
    for (;;) {
        if (o > 1 && out[o - 1] == '/') {
            out[--o] = '\0';
            continue;
        }
        if (o >= 2 && out[o - 2] == '/' && out[o - 1] == '.') {
            o -= 2;
            if (o == 0) out[o++] = '/';
            out[o] = '\0';
            continue;
        }
        break;
    }
    return 1;
}

/* Parse "/proc/<pid>[/<rest>]" (and exact "/proc/self" or "/proc/thread-self"
 * directory paths) where <pid> is strictly positive digits.
 * Returns 1 on match with *pid_out > 0 and *rest_out pointing to "" or suffix
 * after the slash (without leading '/'). */
static int parse_proc_pid_path(const char *norm, int32_t *pid_out, const char **rest_out) {
    if (!norm || strncmp(norm, "/proc/", 6) != 0) return 0;
    const char *p = norm + 6;
    if (strcmp(p, "self") == 0 || strcmp(p, "thread-self") == 0) {
        *pid_out = (g_active && g_vpid > 0) ? g_vpid : (int32_t)getpid();
        *rest_out = "";
        return 1;
    }
    if (p[0] < '1' || p[0] > '9') return 0;
    char *end = NULL;
    long v = strtol(p, &end, 10);
    if (!end || end == p || v <= 0 || v > INT32_MAX) return 0;
    if (*end == '\0') {
        *pid_out = (int32_t)v;
        *rest_out = "";
        return 1;
    }
    if (*end == '/') {
        *pid_out = (int32_t)v;
        *rest_out = end + 1;
        return 1;
    }
    return 0;
}

/* ---------- Parallel macOS host /proc synthesis (uncontained mode) ---------- */

typedef struct {
    int32_t pid;
    int32_t ppid;
    int32_t pgid;
    int32_t sid;
    uid_t ruid, euid, suid;
    gid_t rgid, egid, sgid;
    char comm[32];
    char state;
    int32_t nice;
    int32_t num_threads;
    uint64_t utime_ticks;
    uint64_t stime_ticks;
    uint64_t starttime_ticks;
    uint64_t vsize_bytes;
    uint64_t rss_bytes;
    uint64_t read_bytes;
    uint64_t write_bytes;
} host_proc_info_t;

static struct timeval host_boottime_cached(void) {
    static _Atomic int ready = 0;
    static struct timeval bt = {0, 0};
    if (!atomic_load(&ready)) {
        struct timeval tmp = {0, 0};
        size_t len = sizeof(tmp);
        int mib[2] = { CTL_KERN, KERN_BOOTTIME };
        if (sysctl(mib, 2, &tmp, &len, NULL, 0) == 0) bt = tmp;
        atomic_store(&ready, 1);
    }
    return bt;
}

static uint64_t mach_ticks_to_jiffies(uint64_t ticks) {
    static _Atomic int ready = 0;
    static mach_timebase_info_data_t tb = {1, 1};
    if (!atomic_load(&ready)) {
        mach_timebase_info_data_t tmp = {1, 1};
        if (mach_timebase_info(&tmp) == KERN_SUCCESS && tmp.denom > 0) tb = tmp;
        atomic_store(&ready, 1);
    }
    uint64_t ns = (ticks / tb.denom) * tb.numer + ((ticks % tb.denom) * tb.numer) / tb.denom;
    return ns / 10000000ULL; /* Linux USER_HZ = 100 */
}

static void sanitize_comm(char *dst, size_t cap, const char *src) {
    size_t j = 0;
    if (src) {
        for (size_t i = 0; src[i] && j + 1 < cap; i++) {
            unsigned char c = (unsigned char)src[i];
            if (c < 0x20 || c == '(' || c == ')') dst[j++] = '_';
            else dst[j++] = (char)c;
        }
    }
    dst[j] = '\0';
    if (j == 0) snprintf(dst, cap, "unknown");
}

static int host_query_proc(int32_t pid, host_proc_info_t *out) {
    if (pid <= 0 || !out) return 0;
    memset(out, 0, sizeof(*out));
    out->pid = pid;
    out->num_threads = 1;
    out->state = 'S';

    struct timeval bt = host_boottime_cached();
    struct proc_bsdinfo bsd;
    memset(&bsd, 0, sizeof(bsd));
    int got_bsd = (proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bsd, (int)sizeof(bsd)) == (int)sizeof(bsd));
    if (got_bsd) {
        out->ppid = (int32_t)bsd.pbi_ppid;
        out->pgid = (int32_t)bsd.pbi_pgid;
        out->sid = (int32_t)bsd.pbi_pgid;
        out->ruid = bsd.pbi_ruid;
        out->euid = bsd.pbi_uid;
        out->suid = bsd.pbi_svuid;
        out->rgid = bsd.pbi_rgid;
        out->egid = bsd.pbi_gid;
        out->sgid = bsd.pbi_svgid;
        out->nice = bsd.pbi_nice;
        const char *nm = bsd.pbi_name[0] ? bsd.pbi_name : bsd.pbi_comm;
        sanitize_comm(out->comm, sizeof(out->comm), nm);
        if (bsd.pbi_status == SZOMB) out->state = 'Z';
        else if (bsd.pbi_status == SSTOP) out->state = 'T';
        int64_t ssec = (int64_t)bsd.pbi_start_tvsec - (int64_t)bt.tv_sec;
        int64_t susec = (int64_t)bsd.pbi_start_tvusec - (int64_t)bt.tv_usec;
        if (ssec < 0) { ssec = 0; susec = 0; }
        if (susec < 0 && ssec > 0) { ssec--; susec += 1000000; }
        out->starttime_ticks = (uint64_t)ssec * 100ULL + (uint64_t)(susec > 0 ? susec / 10000 : 0);

        struct proc_taskinfo ti;
        memset(&ti, 0, sizeof(ti));
        if (proc_pidinfo(pid, PROC_PIDTASKINFO, 0, &ti, (int)sizeof(ti)) == (int)sizeof(ti)) {
            out->vsize_bytes = ti.pti_virtual_size;
            out->rss_bytes = ti.pti_resident_size;
            out->utime_ticks = mach_ticks_to_jiffies(ti.pti_total_user);
            out->stime_ticks = mach_ticks_to_jiffies(ti.pti_total_system);
            out->num_threads = ti.pti_threadnum > 0 ? ti.pti_threadnum : 1;
            if (out->state == 'S' && ti.pti_numrunning > 0) out->state = 'R';
        }
        struct rusage_info_v2 ri;
        memset(&ri, 0, sizeof(ri));
        if (proc_pid_rusage(pid, RUSAGE_INFO_V2, (rusage_info_t *)&ri) == 0) {
            out->read_bytes = ri.ri_diskio_bytesread;
            out->write_bytes = ri.ri_diskio_byteswritten;
        }
    } else {
        /* Fallback for root/other-user processes where proc_pidinfo returns EPERM. */
        struct kinfo_proc kp;
        memset(&kp, 0, sizeof(kp));
        size_t sz = sizeof(kp);
        int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, pid };
        if (sysctl(mib, 4, &kp, &sz, NULL, 0) != 0 || sz < sizeof(kp)) return 0;
        out->ppid = (int32_t)kp.kp_eproc.e_ppid;
        out->pgid = (int32_t)kp.kp_eproc.e_pgid;
        out->sid = (int32_t)kp.kp_eproc.e_pgid;
        out->ruid = kp.kp_eproc.e_pcred.p_ruid;
        out->euid = kp.kp_eproc.e_ucred.cr_uid;
        out->suid = kp.kp_eproc.e_pcred.p_svuid;
        out->rgid = kp.kp_eproc.e_pcred.p_rgid;
        out->egid = kp.kp_eproc.e_ucred.cr_ngroups > 0 ? kp.kp_eproc.e_ucred.cr_groups[0] : kp.kp_eproc.e_pcred.p_rgid;
        out->sgid = kp.kp_eproc.e_pcred.p_svgid;
        out->nice = (int32_t)kp.kp_proc.p_nice;
        sanitize_comm(out->comm, sizeof(out->comm), kp.kp_proc.p_comm);
        if (kp.kp_proc.p_stat == SZOMB) out->state = 'Z';
        else if (kp.kp_proc.p_stat == SSTOP) out->state = 'T';
        else if (kp.kp_proc.p_stat == SRUN) out->state = 'R';
        int64_t ssec = (int64_t)kp.kp_proc.p_starttime.tv_sec - (int64_t)bt.tv_sec;
        int64_t susec = (int64_t)kp.kp_proc.p_starttime.tv_usec - (int64_t)bt.tv_usec;
        if (ssec < 0) { ssec = 0; susec = 0; }
        if (susec < 0 && ssec > 0) { ssec--; susec += 1000000; }
        out->starttime_ticks = (uint64_t)ssec * 100ULL + (uint64_t)(susec > 0 ? susec / 10000 : 0);
    }

    if (pid == (int32_t)proc_get_pid()) {
        const char *exe = proc_get_elf_path();
        if (exe && exe[0]) {
            const char *slash = strrchr(exe, '/');
            sanitize_comm(out->comm, sizeof(out->comm), (slash && slash[1]) ? slash + 1 : exe);
        }
        int tc = thread_active_count();
        if (tc > 0) out->num_threads = tc;
    }
    return 1;
}

static void host_query_cmdline(int32_t pid, uint8_t *out, size_t cap, size_t *out_len) {
    *out_len = 0;
    if (!out || cap == 0) return;
    if (pid == (int32_t)proc_get_pid()) {
        size_t clen = 0;
        const char *cdata = proc_get_cmdline(&clen);
        if (cdata && clen > 0) {
            size_t n = clen < cap ? clen : cap;
            memcpy(out, cdata, n);
            *out_len = n;
            return;
        }
    }
    int mib[3] = { CTL_KERN, KERN_PROCARGS2, pid };
    size_t sz = 0;
    if (sysctl(mib, 3, NULL, &sz, NULL, 0) == 0 && sz > sizeof(int32_t)) {
        if (sz > 65536) sz = 65536;
        uint8_t *raw = malloc(sz);
        if (raw) {
            if (sysctl(mib, 3, raw, &sz, NULL, 0) == 0 && sz > sizeof(int32_t)) {
                int32_t argc = 0;
                memcpy(&argc, raw, sizeof(argc));
                size_t p = sizeof(argc);
                /* Skip exec_path */
                while (p < sz && raw[p] != '\0') p++;
                /* Skip trailing NUL padding between exec_path and argv[0] */
                while (p < sz && raw[p] == '\0') p++;
                size_t pos = 0;
                for (int32_t i = 0; i < argc && p < sz && pos < cap; i++) {
                    size_t start = p;
                    while (p < sz && raw[p] != '\0') p++;
                    size_t alen = p - start;
                    if (pos + alen + 1 > cap) break;
                    memcpy(out + pos, raw + start, alen);
                    pos += alen;
                    out[pos++] = '\0';
                    if (p < sz) p++;
                }
                *out_len = pos;
                free(raw);
                return;
            }
            free(raw);
        }
    }
    char pathbuf[PROC_PIDPATHINFO_MAXSIZE];
    int plen = proc_pidpath(pid, pathbuf, sizeof(pathbuf));
    if (plen > 0) {
        size_t n = (size_t)plen + 1;
        if (n > cap) n = cap;
        memcpy(out, pathbuf, n);
        out[n - 1] = '\0';
        *out_len = n;
    }
}

static int cmp_pid_t(const void *a, const void *b) {
    pid_t pa = *(const pid_t *)a;
    pid_t pb = *(const pid_t *)b;
    return (pa > pb) - (pa < pb);
}

static int host_populate_proc_root_entries(wc_hl_dir_entry **entries_out, size_t *count_out) {
    static const char *static_names[] = {
        "self", "stat", "meminfo", "uptime", "loadavg", "cpuinfo",
        "cmdline", "mounts", "filesystems", "cgroups", "version"
    };
    const size_t nstatic = sizeof(static_names) / sizeof(static_names[0]);

    int est = proc_listallpids(NULL, 0);
    if (est < 16) est = 256;
    int cap_pids = est + 128;
    pid_t *pids = malloc((size_t)cap_pids * sizeof(pid_t));
    int npids = 0;
    if (pids) {
        npids = proc_listallpids(pids, cap_pids * (int)sizeof(pid_t));
        if (npids < 0) npids = 0;
        if (npids > cap_pids) npids = cap_pids;
        if (npids > 1) qsort(pids, (size_t)npids, sizeof(pid_t), cmp_pid_t);
    }

    size_t max_entries = nstatic + (size_t)npids + 1;
    wc_hl_dir_entry *ents = calloc(max_entries, sizeof(*ents));
    if (!ents) { free(pids); return -LINUX_ENOMEM; }

    size_t idx = 0;
    for (size_t i = 0; i < nstatic; i++) {
        ents[idx].ino = 0x10000001ULL + i;
        ents[idx].is_dir = 0;
        snprintf(ents[idx].name, sizeof(ents[idx].name), "%s", static_names[i]);
        idx++;
    }
    pid_t prev = 0;
    int saw_self = 0;
    pid_t self_pid = (pid_t)proc_get_pid();
    for (int i = 0; i < npids; i++) {
        pid_t p = pids[i];
        if (p <= 0 || p == prev) continue;
        prev = p;
        if (p == self_pid) saw_self = 1;
        ents[idx].ino = 0x20000000ULL + (uint64_t)p;
        ents[idx].is_dir = 1;
        snprintf(ents[idx].name, sizeof(ents[idx].name), "%d", (int)p);
        idx++;
    }
    if (!saw_self && self_pid > 0) {
        ents[idx].ino = 0x20000000ULL + (uint64_t)self_pid;
        ents[idx].is_dir = 1;
        snprintf(ents[idx].name, sizeof(ents[idx].name), "%d", (int)self_pid);
        idx++;
    }
    free(pids);
    *entries_out = ents;
    *count_out = idx;
    return 0;
}

static int host_populate_pid_dir_entries(int32_t pid, int is_task_dir,
                                         wc_hl_dir_entry **entries_out, size_t *count_out) {
    if (is_task_dir) {
        wc_hl_dir_entry *ents = calloc(1, sizeof(*ents));
        if (!ents) return -LINUX_ENOMEM;
        ents[0].ino = 0x28000000ULL + (uint64_t)pid;
        ents[0].is_dir = 1;
        snprintf(ents[0].name, sizeof(ents[0].name), "%d", pid);
        *entries_out = ents;
        *count_out = 1;
        return 0;
    }
    static const struct { const char *name; uint8_t is_dir; } items[] = {
        { "stat", 0 }, { "status", 0 }, { "cmdline", 0 }, { "comm", 0 },
        { "statm", 0 }, { "io", 0 }, { "exe", 0 }, { "maps", 0 },
        { "smaps", 0 }, { "limits", 0 },
        { "mounts", 0 }, { "mountinfo", 0 }, { "fd", 1 }, { "task", 1 },
    };
    const size_t n = sizeof(items) / sizeof(items[0]);
    wc_hl_dir_entry *ents = calloc(n, sizeof(*ents));
    if (!ents) return -LINUX_ENOMEM;
    uint64_t base_ino = 0x24000000ULL + (((uint64_t)pid) << 8);
    for (size_t i = 0; i < n; i++) {
        ents[i].ino = base_ino + i + 1;
        ents[i].is_dir = items[i].is_dir;
        snprintf(ents[i].name, sizeof(ents[i].name), "%s", items[i].name);
    }
    *entries_out = ents;
    *count_out = n;
    return 0;
}

static int host_format_pid_file(int32_t pid, const char *leaf,
                                uint8_t *buf, size_t cap, size_t *out_len) {
    if (!leaf || !buf || cap == 0 || !out_len) return -LINUX_EINVAL;
    host_proc_info_t info;
    if (!host_query_proc(pid, &info)) return -LINUX_ENOENT;

    if (strcmp(leaf, "comm") == 0) {
        int n = snprintf((char *)buf, cap, "%.15s\n", info.comm);
        *out_len = (n > 0) ? ((size_t)n < cap ? (size_t)n : cap - 1) : 0;
        return 0;
    }
    if (strcmp(leaf, "cmdline") == 0) {
        host_query_cmdline(pid, buf, cap, out_len);
        return 0;
    }
    if (strcmp(leaf, "statm") == 0) {
        uint64_t vsz_pg = info.vsize_bytes / 4096ULL;
        uint64_t rss_pg = info.rss_bytes / 4096ULL;
        int n = snprintf((char *)buf, cap, "%llu %llu 0 0 0 0 0\n",
                         (unsigned long long)vsz_pg, (unsigned long long)rss_pg);
        *out_len = (n > 0) ? ((size_t)n < cap ? (size_t)n : cap - 1) : 0;
        return 0;
    }
    if (strcmp(leaf, "io") == 0) {
        int n = snprintf((char *)buf, cap,
            "rchar: %llu\n"
            "wchar: %llu\n"
            "syscr: 0\n"
            "syscw: 0\n"
            "read_bytes: %llu\n"
            "write_bytes: %llu\n"
            "cancelled_write_bytes: 0\n",
            (unsigned long long)info.read_bytes,
            (unsigned long long)info.write_bytes,
            (unsigned long long)info.read_bytes,
            (unsigned long long)info.write_bytes);
        *out_len = (n > 0) ? ((size_t)n < cap ? (size_t)n : cap - 1) : 0;
        return 0;
    }
    if (strcmp(leaf, "stat") == 0) {
        uint64_t rss_pg = info.rss_bytes / 4096ULL;
        int32_t prio = 20 + info.nice;
        int n = snprintf((char *)buf, cap,
            "%d (%.15s) %c %d %d %d 0 -1 4194304 "
            "0 0 0 0 %llu %llu 0 0 "
            "%d %d %d 0 %llu %llu %llu "
            "18446744073709551615 0 0 0 0 0 0 "
            "0 0 0 0 0 0 17 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n",
            info.pid, info.comm, info.state, info.ppid, info.pgid, info.sid,
            (unsigned long long)info.utime_ticks,
            (unsigned long long)info.stime_ticks,
            prio, info.nice, info.num_threads,
            (unsigned long long)info.starttime_ticks,
            (unsigned long long)info.vsize_bytes,
            (unsigned long long)rss_pg);
        *out_len = (n > 0) ? ((size_t)n < cap ? (size_t)n : cap - 1) : 0;
        return 0;
    }
    if (strcmp(leaf, "status") == 0) {
        const char *st_str = (info.state == 'R') ? "R (running)"
                           : (info.state == 'Z') ? "Z (zombie)"
                           : (info.state == 'T') ? "T (stopped)"
                           : "S (sleeping)";
        uint64_t vsz_kb = info.vsize_bytes / 1024ULL;
        uint64_t rss_kb = info.rss_bytes / 1024ULL;
        int n = snprintf((char *)buf, cap,
            "Name:\t%.15s\n"
            "State:\t%s\n"
            "Tgid:\t%d\n"
            "Pid:\t%d\n"
            "PPid:\t%d\n"
            "Uid:\t%u\t%u\t%u\t%u\n"
            "Gid:\t%u\t%u\t%u\t%u\n"
            "VmPeak:\t%llu kB\n"
            "VmSize:\t%llu kB\n"
            "VmRSS:\t%llu kB\n"
            "Threads:\t%d\n",
            info.comm, st_str, info.pid, info.pid, info.ppid,
            (unsigned)info.ruid, (unsigned)info.euid, (unsigned)info.suid, (unsigned)info.euid,
            (unsigned)info.rgid, (unsigned)info.egid, (unsigned)info.sgid, (unsigned)info.egid,
            (unsigned long long)vsz_kb, (unsigned long long)vsz_kb,
            (unsigned long long)rss_kb, info.num_threads);
        *out_len = (n > 0) ? ((size_t)n < cap ? (size_t)n : cap - 1) : 0;
        return 0;
    }
    if (strcmp(leaf, "limits") == 0) {
        int n = snprintf((char *)buf, cap,
            "%-25s %-20s %-20s %-10s\n"
            "%-25s %-20s %-20s %-10s\n"
            "%-25s %-20s %-20s %-10s\n"
            "%-25s %-20s %-20s %-10s\n",
            "Limit", "Soft Limit", "Hard Limit", "Units",
            "Max cpu time", "unlimited", "unlimited", "seconds",
            "Max stack size", "8388608", "unlimited", "bytes",
            "Max open files", "1024", "1048576", "files");
        *out_len = (n > 0) ? ((size_t)n < cap ? (size_t)n : cap - 1) : 0;
        return 0;
    }
    if (strcmp(leaf, "smaps") == 0) {
        uint64_t vsz_kb = info.vsize_bytes / 1024ULL;
        uint64_t rss_kb = info.rss_bytes / 1024ULL;
        int n = snprintf((char *)buf, cap,
            "00000000-00001000 r-xp 00000000 00:00 0\n"
            "Size:           %8llu kB\n"
            "KernelPageSize:        4 kB\n"
            "MMUPageSize:           4 kB\n"
            "Rss:            %8llu kB\n"
            "Pss:            %8llu kB\n"
            "Shared_Clean:          0 kB\n"
            "Shared_Dirty:          0 kB\n"
            "Private_Clean:  %8llu kB\n"
            "Private_Dirty:         0 kB\n"
            "Referenced:     %8llu kB\n"
            "Anonymous:      %8llu kB\n"
            "Swap:                  0 kB\n",
            (unsigned long long)vsz_kb,
            (unsigned long long)rss_kb,
            (unsigned long long)rss_kb,
            (unsigned long long)rss_kb,
            (unsigned long long)rss_kb,
            (unsigned long long)rss_kb);
        *out_len = (n > 0) ? ((size_t)n < cap ? (size_t)n : cap - 1) : 0;
        return 0;
    }
    return -LINUX_ENOENT;
}

static int is_host_pid_file_leaf(const char *leaf) {
    return leaf && (strcmp(leaf, "stat") == 0 ||
                    strcmp(leaf, "status") == 0 ||
                    strcmp(leaf, "cmdline") == 0 ||
                    strcmp(leaf, "comm") == 0 ||
                    strcmp(leaf, "statm") == 0 ||
                    strcmp(leaf, "io") == 0 ||
                    strcmp(leaf, "limits") == 0 ||
                    strcmp(leaf, "smaps") == 0);
}

static int64_t container_file_write(hl_open_file_t *of, int host_fd, guest_t *g,
                                    uint64_t buf_gva, uint64_t count) {
    (void)host_fd;
    container_file_t *cf = of->state;
    if (!cf) return -LINUX_EBADF;
    if (cf->is_dir) return -LINUX_EISDIR;
    uint32_t sflags = atomic_load(&of->status_flags);
    if ((sflags & LINUX_O_PATH) || (sflags & 3) == 0) return -LINUX_EBADF;
    if (count > 4096) return -LINUX_EINVAL;
    uint8_t kbuf[4096];
    if (count > 0 && guest_read(g, buf_gva, kbuf, count) < 0) return -LINUX_EFAULT;
    if (cf->is_net_sink) {
        return (int64_t)count;
    }
    if (cf->is_backlight) {
        if (cf->is_backlight != 1) return -LINUX_EACCES;
        uint32_t val = 0;
        if (parse_backlight_u32(kbuf, (size_t)count, &val) < 0) {
            return -LINUX_EINVAL;
        }
        backlight_set_brightness(val);
        char updated[32];
        int n = snprintf(updated, sizeof(updated), "%u\n", val);
        if (host_fd >= 0 && n > 0 && (size_t)n < sizeof(updated)) {
            if (lseek(host_fd, 0, SEEK_SET) == 0 && ftruncate(host_fd, 0) == 0) {
                (void)write(host_fd, updated, (size_t)n);
                (void)lseek(host_fd, 0, SEEK_SET);
                cf->file_size = (size_t)n;
            }
        }
        return (int64_t)count;
    }
    if (cf->is_rfkill) {
        int rc = hl_rfkill_sysfs_write(cf->rfkill_idx, cf->rfkill_leaf,
                                       (const char *)kbuf, (size_t)count);
        if (rc < 0) return rc;
        char updated[64];
        int n = hl_rfkill_sysfs_read(cf->rfkill_idx, cf->rfkill_leaf, updated, sizeof(updated));
        if (host_fd >= 0 && n > 0 && (size_t)n < sizeof(updated)) {
            if (lseek(host_fd, 0, SEEK_SET) == 0 && ftruncate(host_fd, 0) == 0) {
                (void)write(host_fd, updated, (size_t)n);
                (void)lseek(host_fd, 0, SEEK_SET);
                cf->file_size = (size_t)n;
            }
        }
        return (int64_t)count;
    }
    if (cf->is_cgroup) {
        int32_t kill_pids[64];
        size_t kill_count = 0;
        int32_t rc = wc_hl_cgroup_write(g_vpid, cf->path, kbuf, (size_t)count,
                                        kill_pids, 64, &kill_count);
        if (rc < 0) return host_err_to_linux(rc);
        for (size_t i = 0; i < kill_count && i < 64; i++) {
            if (kill_pids[i] > 0) (void)kill((pid_t)kill_pids[i], SIGKILL);
        }
        return (int64_t)count;
    }
    int32_t rc = wc_hl_proc_write(g_vpid, cf->path, kbuf, (size_t)count);
    return (rc < 0) ? host_err_to_linux(rc) : (int64_t)count;
}

static void container_file_destroy(hl_open_file_t *of) {
    if (of && of->state) {
        container_file_t *cf = of->state;
        container_file_free(cf);
        of->state = NULL;
    }
    if (hl_fd_ops_host_file.destroy) hl_fd_ops_host_file.destroy(of);
}

int hl_container_resolve_dirfd(int dirfd, const char *rel_path, char *out_path, size_t out_cap) {
    if (!out_path || out_cap < 2 || !rel_path || rel_path[0] == '/')
        return 0;
    if (dirfd == LINUX_AT_FDCWD) {
        if (hl_vfs_mode() == HL_FS_ROOTED) {
            char cwd[LINUX_PATH_MAX];
            char candidate[LINUX_PATH_MAX];
            hl_vfs_cwd_copy(cwd, sizeof(cwd));
            if (cwd[0] == '/' &&
                join_normalize_guest_path(cwd, rel_path, candidate, sizeof(candidate)) &&
                (backlight_classify_path(candidate) != 0 ||
                 drm_sysfs_classify_path(candidate) != 0 ||
                 rfkill_sysfs_classify_path(candidate, NULL, NULL) != 0 ||
                 cpu_sysfs_classify_path(candidate, NULL, NULL) != 0)) {
                if ((size_t)snprintf(out_path, out_cap, "%s", candidate) < out_cap) {
                    return 1;
                }
            }
        }
        return 0;
    }
    if (dirfd < 0 || dirfd >= FD_TABLE_SIZE)
        return 0;
    hl_fd_ref_t ref;
    if (hl_fd_get(dirfd, &ref) < 0) return 0;
    int hit = 0;
    if (ref.of && ref.of->ops == &container_file_ops && ref.of->state) {
        container_file_t *cf = ref.of->state;
        if (cf->is_dir) {
            size_t rlen = strlen(rel_path);
            int want_trailing_slash = (rlen > 0 && rel_path[rlen - 1] == '/');
            char base_buf[LINUX_PATH_MAX];
            const char *base = NULL;
            if (cf->is_cgroup) {
                if (strcmp(cf->path, "/") == 0) {
                    snprintf(base_buf, sizeof(base_buf), "/sys/fs/cgroup");
                } else {
                    snprintf(base_buf, sizeof(base_buf), "/sys/fs/cgroup%s", cf->path);
                }
                base = base_buf;
            } else if (cf->path[0] == '/') {
                base = cf->path;
            }
            if (base) {
                char candidate[LINUX_PATH_MAX];
                if (join_normalize_guest_path(base, rel_path, candidate, sizeof(candidate))) {
                    int base_is_proc = (strcmp(base, "/proc") == 0 ||
                                        strncmp(base, "/proc/", 6) == 0);
                    int out_is_proc = (strcmp(candidate, "/proc") == 0 ||
                                       strncmp(candidate, "/proc/", 6) == 0);
                    if (!base_is_proc || out_is_proc || !hl_ns_path_confined()) {
                        int n = (want_trailing_slash && strcmp(candidate, "/") != 0)
                            ? snprintf(out_path, out_cap, "%s/", candidate)
                            : snprintf(out_path, out_cap, "%s", candidate);
                        if (n > 0 && (size_t)n < out_cap)
                            hit = 1;
                    }
                }
            }
        }
    } else if (hl_vfs_mode() == HL_FS_ROOTED && ref.host_fd >= 0) {
        char hpath[LINUX_PATH_MAX];
        char base_gpath[LINUX_PATH_MAX];
        char candidate[LINUX_PATH_MAX];
        if (fcntl(ref.host_fd, F_GETPATH, hpath) == 0 &&
            hl_vfs_host_to_guest(hpath, base_gpath, sizeof(base_gpath)) == 0 &&
            join_normalize_guest_path(base_gpath, rel_path, candidate, sizeof(candidate)) &&
            (backlight_classify_path(candidate) != 0 ||
             drm_sysfs_classify_path(candidate) != 0 ||
             rfkill_sysfs_classify_path(candidate, NULL, NULL) != 0 ||
             cpu_sysfs_classify_path(candidate, NULL, NULL) != 0)) {
            if ((size_t)snprintf(out_path, out_cap, "%s", candidate) < out_cap) {
                hit = 1;
            }
        }
    }
    hl_fd_put(&ref);
    return hit;
}

int64_t hl_container_mkdir(const char *path) {
    if (!g_active) return INT64_MIN;
    const char *rel = cgroup_rel(path);
    if (!rel) return INT64_MIN;
    int32_t rc = wc_hl_cgroup_mkdir(rel);
    return (rc < 0) ? host_err_to_linux(rc) : 0;
}

int64_t hl_container_rmdir(const char *path, int linux_flags) {
    if (!g_active) return INT64_MIN;
    const char *rel = cgroup_rel(path);
    if (!rel) return INT64_MIN;
    if (!(linux_flags & LINUX_AT_REMOVEDIR)) return -LINUX_EISDIR;
    int32_t rc = wc_hl_cgroup_rmdir(rel);
    return (rc < 0) ? host_err_to_linux(rc) : 0;
}

/* Only translate an exact devpts number. Never pass guest path components
 * to the host, or allow an overflowing number to alias another terminal. */
static int devpts_slave_path(const char *path, char *out, size_t size) {
    if (strncmp(path, "/dev/pts/", 9) || path[9] < '0' || path[9] > '9') return 0;
    char *end;
    unsigned long n = strtoul(path + 9, &end, 10);
    if (*end || n > UINT32_MAX) return 0;
    int len = snprintf(out, size, "/dev/ttys%03lu", n);
    return len > 0 && (size_t)len < size;
}

int hl_container_stat(const char *path, struct stat *st) {
    if (!path || !st) return -2;
    char slave[64];
    if (devpts_slave_path(path, slave, sizeof(slave))) return stat(slave, st);
    char norm[LINUX_PATH_MAX];
    if (!normalize_proc_path(path, norm, sizeof(norm))) return -2;

    if (strcmp(norm, "/proc/cmdline") == 0) {
        const char *env_cmd = getenv("HL_PROC_CMDLINE");
        if (env_cmd && env_cmd[0] != '\0') {
            size_t elen = strlen(env_cmd);
            int has_nl = (env_cmd[elen - 1] == '\n');
            memset(st, 0, sizeof(*st));
            st->st_mode = S_IFREG | 0444;
            st->st_size = (off_t)(elen + (has_nl ? 0U : 1U));
            st->st_nlink = 1;
            return 0;
        }
    }
    if (strcmp(norm, "/proc") == 0) {
        memset(st, 0, sizeof(*st));
        st->st_ino = 1;
        st->st_dev = (dev_t)2;
        st->st_mode = S_IFDIR | 0555;
        st->st_nlink = 2;
        return 0;
    }
    {
        int brc = backlight_vfs_stat(norm, st);
        if (brc != -2) return brc;
    }
    {
        int drc = drm_sysfs_vfs_stat(norm, st);
        if (drc != -2) return drc;
    }
    {
        int rrc = rfkill_sysfs_vfs_stat(norm, st);
        if (rrc != -2) return rrc;
    }
    {
        int crc = cpu_sysfs_vfs_stat(norm, st);
        if (crc != -2) return crc;
    }
    {
        int nrc = net_vfs_stat(norm, st);
        if (nrc != -2) return nrc;
    }

    if (!g_active) {
        /* Uncontained parallel macOS mode: stat /proc/<pid>, /proc/<pid>/task,
         * and /proc/<pid>/{stat,status,cmdline,comm,statm,io}. */
        int32_t pid = 0;
        const char *rest = NULL;
        if (parse_proc_pid_path(norm, &pid, &rest)) {
            host_proc_info_t info;
            if (!host_query_proc(pid, &info)) {
                errno = ENOENT;
                return -1;
            }
            if (rest[0] == '\0' || strcmp(rest, "task") == 0) {
                memset(st, 0, sizeof(*st));
                st->st_ino = (ino_t)(rest[0] ? (0x28000000ULL + (uint64_t)pid)
                                             : (0x20000000ULL + (uint64_t)pid));
                st->st_dev = (dev_t)2;
                st->st_mode = S_IFDIR | 0555;
                if (strcmp(rest, "task") == 0) {
                    int nt = (pid == (int32_t)proc_get_pid())
                        ? thread_active_count() : info.num_threads;
                    if (nt < 1) nt = 1;
                    st->st_nlink = (nlink_t)(2 + nt);
                } else {
                    st->st_nlink = 2;
                }
                st->st_uid = info.euid;
                st->st_gid = info.egid;
                return 0;
            }
            const char *leaf = rest;
            if (strncmp(rest, "task/", 5) == 0) {
                const char *tslash = strchr(rest + 5, '/');
                if (!tslash) {
                    /* /proc/<pid>/task/<tid> directory */
                    memset(st, 0, sizeof(*st));
                    st->st_ino = (ino_t)(0x29000000ULL + (uint64_t)pid);
                    st->st_dev = (dev_t)2;
                    st->st_mode = S_IFDIR | 0555;
                    st->st_nlink = 2;
                    st->st_uid = info.euid;
                    st->st_gid = info.egid;
                    return 0;
                }
                leaf = tslash + 1;
            }
            if (is_host_pid_file_leaf(leaf)) {
                if (pid == (int32_t)proc_get_pid() &&
                    (strcmp(leaf, "smaps") == 0 || strcmp(leaf, "limits") == 0))
                    return -2;
                memset(st, 0, sizeof(*st));
                st->st_ino = (ino_t)(0x30000000ULL + (uint64_t)pid);
                st->st_dev = (dev_t)2;
                st->st_mode = S_IFREG | 0444;
                st->st_nlink = 1;
                st->st_size = 256;
                st->st_uid = info.euid;
                st->st_gid = info.egid;
                return 0;
            }
        }
        return -2;
    }

    const char *rel = cgroup_rel(norm);
    if (rel) {
        wc_hl_vfs_stat vst;
        int32_t rc = cgroup_stat_compat(rel, &vst);
        if (rc < 0) {
            errno = -rc;
            return -1;
        }
        memset(st, 0, sizeof(*st));
        st->st_ino = (ino_t)vst.ino;
        st->st_mode = (mode_t)vst.mode;
        st->st_size = (off_t)vst.size;
        st->st_nlink = (nlink_t)vst.nlink;
        return 0;
    }
    /* Container /proc/<vpid> and /proc/<vpid>/task directories. */
    {
        int32_t vpid = 0;
        const char *rest = NULL;
        if (parse_proc_pid_path(norm, &vpid, &rest)) {
            int is_pid_dir = (rest[0] == '\0' || strcmp(rest, "task") == 0);
            int is_tid_dir = (!is_pid_dir && strncmp(rest, "task/", 5) == 0 && strchr(rest + 5, '/') == NULL);
            if (is_pid_dir || is_tid_dir) {
                char probe[64];
                snprintf(probe, sizeof(probe), "/proc/%d/comm", vpid);
                uint8_t tmp[64];
                size_t out_len = 0;
                int32_t rc = wc_hl_proc_read(g_vpid, probe, tmp, sizeof(tmp), &out_len);
                if (rc < 0) {
                    errno = -rc;
                    return -1;
                }
                memset(st, 0, sizeof(*st));
                st->st_ino = (ino_t)(0x20000000ULL + (uint64_t)vpid);
                st->st_dev = (dev_t)2;
                st->st_mode = S_IFDIR | 0555;
                if (strcmp(rest, "task") == 0) {
                    int nt = (vpid == (int32_t)proc_get_pid()) ? thread_active_count() : 1;
                    if (nt < 1) nt = 1;
                    st->st_nlink = (nlink_t)(2 + nt);
                } else {
                    st->st_nlink = 2;
                }
                return 0;
            }
        }
    }
    if (is_container_proc_path(norm)) {
        uint8_t tmp[16384];
        size_t out_len = 0;
        int32_t rc = wc_hl_proc_read(g_vpid, norm, tmp, sizeof(tmp), &out_len);
        if (rc < 0) {
            if ((rc == -ENOENT || rc == -ESRCH) && proc_is_oom_score_adj(norm))
                return -2;
            errno = -rc;
            return -1;
        }
        if (out_len > sizeof(tmp)) out_len = sizeof(tmp);
        if (strcmp(norm, "/proc/mounts") == 0 ||
            strcmp(norm, "/proc/self/mounts") == 0 ||
            strcmp(norm, "/proc/self/mountinfo") == 0) {
            int is_mi = (strcmp(norm, "/proc/self/mountinfo") == 0);
            out_len = hl_fuse_append_mounts((char *)tmp, out_len, sizeof(tmp), is_mi);
            out_len = hl_vfs_append_mounts((char *)tmp, out_len, sizeof(tmp), is_mi);
        }
        memset(st, 0, sizeof(*st));
        st->st_mode = S_IFREG | 0444;
        st->st_size = (off_t)out_len;
        st->st_nlink = 1;
        return 0;
    }
    return -2;
}

typedef struct container_pidfd {
    dispatch_source_t exit_watch;
    int64_t target_pid;
    int write_fd;
    int slot;
} container_pidfd_t;
static const hl_fd_ops_t container_pidfd_ops;

int hl_container_is_pidfd(const hl_open_file_t *of) {
    return of && of->ops == &container_pidfd_ops;
}

int hl_container_fstat_meta(int guest_fd, struct stat *st) {
    if (!st || guest_fd < 0 || guest_fd >= FD_TABLE_SIZE) return 0;
    hl_fd_ref_t ref;
    if (hl_fd_get(guest_fd, &ref) < 0) return 0;
    int hit = 0;
    if (ref.of && ref.of->ops == &container_file_ops && ref.of->state) {
        container_file_t *cf = ref.of->state;
        memset(st, 0, sizeof(*st));
        if (cf->is_cgroup) {
            wc_hl_vfs_stat vst;
            if (cgroup_stat_compat(cf->path, &vst) == 0) {
                st->st_ino = (ino_t)vst.ino;
                st->st_mode = (mode_t)vst.mode;
                st->st_size = (off_t)vst.size;
                st->st_nlink = (nlink_t)vst.nlink;
            } else {
                st->st_ino = 1;
                st->st_mode = cf->is_dir ? (S_IFDIR | 0755) : (S_IFREG | 0644);
                st->st_nlink = cf->is_dir ? 2 : 1;
            }
            st->st_dev = (dev_t)4;
        } else {
            st->st_ino = cf->ino ? (ino_t)cf->ino : (ino_t)1;
            st->st_mode = cf->is_dir ? (S_IFDIR | 0555)
                : (S_IFREG | (cf->is_backlight == 1 ? 0666 : (cf->is_net_sink ? 0644 : 0444)));
            st->st_size = cf->is_dir ? 0 : (off_t)cf->file_size;
            st->st_nlink = cf->is_dir ? 2 : 1;
            st->st_dev = (dev_t)(cf->is_sysfs ? 3 : 2);
            if (cf->has_owner) {
                st->st_uid = cf->uid;
                st->st_gid = cf->gid;
            }
        }
        hit = 1;
    } else if (ref.of && ref.of->ops == &container_pidfd_ops && ref.of->state) {
        container_pidfd_t *pst = ref.of->state;
        memset(st, 0, sizeof(*st));
        st->st_ino = (ino_t)(100000ULL + (uint64_t)(pst->target_pid > 0 ? pst->target_pid : 1));
        st->st_mode = S_IFREG | 0600;
        st->st_nlink = 1;
        st->st_dev = (dev_t)10;
        hit = 1;
    }
    hl_fd_put(&ref);
    return hit;
}

static uint8_t mount_id_for_abs_path(const char *path) {
    if (!path || path[0] != '/') return 0;
    if (strcmp(path, "/") == 0) return 1;
    if (strcmp(path, "/proc") == 0 || strncmp(path, "/proc/", 6) == 0) return 2;
    if (cgroup_rel(path) != NULL) return 4;
    if (strcmp(path, "/sys/fs/bpf") == 0 || strncmp(path, "/sys/fs/bpf/", 12) == 0) return 11;
    if (strcmp(path, "/sys") == 0 || strncmp(path, "/sys/", 5) == 0) return 3;
    if (strcmp(path, "/run") == 0 || strncmp(path, "/run/", 5) == 0) return 5;
    if (strcmp(path, "/dev/shm") == 0 || strncmp(path, "/dev/shm/", 9) == 0) return 7;
    if (strcmp(path, "/dev/binderfs") == 0 || strncmp(path, "/dev/binderfs/", 14) == 0) return 9;
    if (strcmp(path, "/dev") == 0 || strncmp(path, "/dev/", 5) == 0) return 6;
    if (strcmp(path, "/tmp") == 0 || strncmp(path, "/tmp/", 5) == 0) return 8;
    return 1;
}

static uint8_t parent_mount_id(uint8_t mnt) {
    switch (mnt) {
    case 4: return 3;  /* /sys/fs/cgroup -> /sys */
    case 11: return 3; /* /sys/fs/bpf -> /sys */
    case 7: return 6;  /* /dev/shm -> /dev */
    case 9: return 6;  /* /dev/binderfs -> /dev */
    default: return 1;
    }
}

static int join_normalize_guest_path(const char *base, const char *rel,
                                     char *out, size_t out_sz) {
    if (!base || base[0] != '/' || !out || out_sz < 2) return 0;
    const char *parts[2] = { base, (rel && rel[0]) ? rel : NULL };
    size_t out_len = 0;
    for (int pi = 0; pi < 2; pi++) {
        const char *p = parts[pi];
        if (!p) continue;
        while (*p) {
            while (*p == '/') p++;
            if (!*p) break;
            const char *seg = p;
            while (*p && *p != '/') p++;
            size_t seg_len = (size_t)(p - seg);
            if (seg_len == 1 && seg[0] == '.') {
                continue;
            }
            if (seg_len == 2 && seg[0] == '.' && seg[1] == '.') {
                while (out_len > 0 && out[out_len - 1] != '/') out_len--;
                if (out_len > 0) out_len--;
                continue;
            }
            if (out_len + 1 + seg_len >= out_sz) return 0;
            out[out_len++] = '/';
            memcpy(out + out_len, seg, seg_len);
            out_len += seg_len;
        }
    }
    if (out_len == 0) {
        out[0] = '/';
        out[1] = '\0';
    } else {
        out[out_len] = '\0';
    }
    return 1;
}

/* Resolve the live guest absolute path for an open guest_fd without consulting
 * cached g_fd_mnt_id[] (which can be stale across close/dup/fd reuse).
 * Returns:
 *   1: gpath holds an authoritative live guest path (do not fall back to cache)
 *  -1: known virtual dir without a usable path (do not fall back to cache)
 *   0: no live path available (caller may fall back to cached metadata) */
static int resolve_live_fd_guest_path(int guest_fd, char *gpath, size_t gpath_sz) {
    if (guest_fd < 0 || guest_fd >= FD_TABLE_SIZE || !gpath || gpath_sz < 2) return 0;
    int is_vdir = 0;
    gpath[0] = '\0';
    pthread_mutex_lock(&fd_lock);
    if (fd_table[guest_fd].type == FD_VIRTUAL_DIR) {
        is_vdir = 1;
        const char *vp = hl_vdir_path(fd_table[guest_fd].dir);
        if (vp && vp[0] == '/') {
            snprintf(gpath, gpath_sz, "%s", vp);
        }
    }
    pthread_mutex_unlock(&fd_lock);
    if (is_vdir) {
        return gpath[0] ? 1 : -1;
    }

    hl_fd_ref_t ref = {0};
    if (hl_fd_get_pinned(guest_fd, &ref) < 0) return 0;
    int rc = 0;
    if (ref.of && ref.of->ops == &container_file_ops && ref.of->state) {
        container_file_t *cf = ref.of->state;
        if (cf->is_cgroup) {
            if (strcmp(cf->path, "/") == 0) {
                snprintf(gpath, gpath_sz, "/sys/fs/cgroup");
            } else {
                snprintf(gpath, gpath_sz, "/sys/fs/cgroup%s", cf->path);
            }
            rc = 1;
        } else if (strcmp(cf->path, "/proc") == 0 || strncmp(cf->path, "/proc/", 6) == 0) {
            snprintf(gpath, gpath_sz, "%s", cf->path);
            rc = 1;
        } else if (cf->is_sysfs && strncmp(cf->path, "/sys/", 5) == 0) {
            snprintf(gpath, gpath_sz, "%s", cf->path);
            rc = 1;
        } else if (cf->path[0] == '/') {
            snprintf(gpath, gpath_sz, "/proc%s", cf->path);
            rc = 1;
        } else {
            snprintf(gpath, gpath_sz, "/proc");
            rc = 1;
        }
    } else if (hl_vfs_mode() == HL_FS_ROOTED && ref.host_fd >= 0) {
        char hpath[LINUX_PATH_MAX];
        if (fcntl(ref.host_fd, F_GETPATH, hpath) == 0 &&
            hl_vfs_host_to_guest(hpath, gpath, gpath_sz) == 0) {
            rc = 1;
        }
    }
    hl_fd_put(&ref);
    return rc;
}

uint64_t hl_container_mount_id(int dirfd, const char *path) {
    if (!g_active) return 0;
    if (path && path[0] == '/') {
        char norm[LINUX_PATH_MAX];
        if (join_normalize_guest_path("/", path, norm, sizeof(norm))) {
            return (uint64_t)mount_id_for_abs_path(norm);
        }
        return (uint64_t)mount_id_for_abs_path(path);
    }
    if (dirfd >= 0 && dirfd < FD_TABLE_SIZE) {
        char base_gpath[LINUX_PATH_MAX];
        int live = resolve_live_fd_guest_path(dirfd, base_gpath, sizeof(base_gpath));
        if (live == 1) {
            char full_gpath[LINUX_PATH_MAX];
            if (join_normalize_guest_path(base_gpath, path, full_gpath, sizeof(full_gpath))) {
                return (uint64_t)mount_id_for_abs_path(full_gpath);
            }
            return (uint64_t)mount_id_for_abs_path(base_gpath);
        }
    } else if (dirfd == LINUX_AT_FDCWD && hl_vfs_mode() == HL_FS_ROOTED) {
        char cwd[LINUX_PATH_MAX];
        char full_gpath[LINUX_PATH_MAX];
        hl_vfs_cwd_copy(cwd, sizeof(cwd));
        if (cwd[0] == '/' &&
            join_normalize_guest_path(cwd, path, full_gpath, sizeof(full_gpath))) {
            return (uint64_t)mount_id_for_abs_path(full_gpath);
        }
    }
    uint8_t base = 1;
    if (dirfd >= 0 && dirfd < FD_TABLE_SIZE) {
        if (g_fd_mnt_id[dirfd] != 0) {
            base = g_fd_mnt_id[dirfd];
        } else {
            struct stat dummy;
            if (hl_container_fstat_meta(dirfd, &dummy)) {
                base = (uint8_t)dummy.st_dev;
            }
        }
    }
    if (!path || path[0] == '\0' || strcmp(path, ".") == 0) {
        return (uint64_t)base;
    }
    if (strcmp(path, "..") == 0) {
        int is_root = (dirfd >= 0 && dirfd < FD_TABLE_SIZE) ? (g_fd_is_mnt_root[dirfd] != 0) : 1;
        return (uint64_t)(is_root ? parent_mount_id(base) : base);
    }
    if (base == 1) {
        char full[LINUX_PATH_MAX];
        snprintf(full, sizeof(full), "/%s", path);
        return (uint64_t)mount_id_for_abs_path(full);
    }
    if (base == 3 && (strcmp(path, "fs/cgroup") == 0 || strncmp(path, "fs/cgroup/", 10) == 0)) {
        return 4;
    }
    if (base == 6 && (strcmp(path, "shm") == 0 || strncmp(path, "shm/", 4) == 0)) {
        return 7;
    }
    if (base == 6 && (strcmp(path, "binderfs") == 0 || strncmp(path, "binderfs/", 9) == 0)) {
        return 9;
    }
    return (uint64_t)base;
}

static int is_mount_root_abs_path(const char *path) {
    if (!path || path[0] != '/') return 0;
    char norm[LINUX_PATH_MAX];
    size_t len = strlen(path);
    if (len >= sizeof(norm)) return 0;
    memcpy(norm, path, len + 1);
    while (len > 1 && norm[len - 1] == '/') {
        norm[--len] = '\0';
    }
    return strcmp(norm, "/") == 0 ||
           strcmp(norm, "/proc") == 0 ||
           strcmp(norm, "/sys") == 0 ||
           strcmp(norm, "/sys/fs/cgroup") == 0 ||
           strcmp(norm, "/sys/fs/bpf") == 0 ||
           strcmp(norm, "/run") == 0 ||
           strcmp(norm, "/dev") == 0 ||
           strcmp(norm, "/dev/shm") == 0 ||
           strcmp(norm, "/dev/binderfs") == 0 ||
           strcmp(norm, "/tmp") == 0;
}

int hl_container_is_mount_root(int dirfd, const char *path) {
    if (!g_active) return 0;
    if (path && path[0] == '/') {
        char norm[LINUX_PATH_MAX];
        if (join_normalize_guest_path("/", path, norm, sizeof(norm))) {
            return is_mount_root_abs_path(norm);
        }
        return is_mount_root_abs_path(path);
    }
    if (dirfd >= 0 && dirfd < FD_TABLE_SIZE) {
        char base_gpath[LINUX_PATH_MAX];
        int live = resolve_live_fd_guest_path(dirfd, base_gpath, sizeof(base_gpath));
        if (live == 1) {
            char full_gpath[LINUX_PATH_MAX];
            if (join_normalize_guest_path(base_gpath, path, full_gpath, sizeof(full_gpath))) {
                return is_mount_root_abs_path(full_gpath);
            }
            return is_mount_root_abs_path(base_gpath);
        }
    } else if (dirfd == LINUX_AT_FDCWD && hl_vfs_mode() == HL_FS_ROOTED) {
        char cwd[LINUX_PATH_MAX];
        char full_gpath[LINUX_PATH_MAX];
        hl_vfs_cwd_copy(cwd, sizeof(cwd));
        if (cwd[0] == '/' &&
            join_normalize_guest_path(cwd, path, full_gpath, sizeof(full_gpath))) {
            return is_mount_root_abs_path(full_gpath);
        }
    }
    uint8_t base = 1;
    uint8_t base_root = 1;
    if (dirfd >= 0 && dirfd < FD_TABLE_SIZE) {
        if (g_fd_mnt_id[dirfd] != 0) {
            base = g_fd_mnt_id[dirfd];
            base_root = g_fd_is_mnt_root[dirfd];
        } else {
            hl_fd_ref_t ref = {0};
            if (hl_fd_get_pinned(dirfd, &ref) == 0) {
                if (ref.of && ref.of->ops == &container_file_ops && ref.of->state) {
                    container_file_t *cf = ref.of->state;
                    if (cf->is_cgroup && cf->is_dir) {
                        base = 4;
                        base_root = (strcmp(cf->path, "/") == 0) ? 1 : 0;
                    }
                }
                hl_fd_put(&ref);
            }
        }
    }
    if (!path || path[0] == '\0' || strcmp(path, ".") == 0) {
        return (int)base_root;
    }
    if (strcmp(path, "..") == 0) {
        return base_root ? 1 : 0;
    }
    if (base == 1 && base_root) {
        char full[LINUX_PATH_MAX];
        snprintf(full, sizeof(full), "/%s", path);
        return is_mount_root_abs_path(full);
    }
    if (base == 3 && base_root && (strcmp(path, "fs/cgroup") == 0 || strcmp(path, "fs/cgroup/") == 0)) {
        return 1;
    }
    if (base == 3 && !base_root && (strcmp(path, "cgroup") == 0 || strcmp(path, "cgroup/") == 0)) {
        return 1;
    }
    if (base == 6 && base_root &&
        (strcmp(path, "shm") == 0 || strcmp(path, "shm/") == 0 ||
         strcmp(path, "binderfs") == 0 || strcmp(path, "binderfs/") == 0)) {
        return 1;
    }
    return 0;
}

void hl_container_record_fd_mnt(int guest_fd, int dirfd, const char *path) {
    if (guest_fd < 0 || guest_fd >= FD_TABLE_SIZE) return;
    if (!g_active) {
        g_fd_mnt_id[guest_fd] = 0;
        g_fd_is_mnt_root[guest_fd] = 0;
        return;
    }
    char gpath[LINUX_PATH_MAX];
    if (resolve_live_fd_guest_path(guest_fd, gpath, sizeof(gpath)) == 1) {
        g_fd_mnt_id[guest_fd] = mount_id_for_abs_path(gpath);
        g_fd_is_mnt_root[guest_fd] = (uint8_t)is_mount_root_abs_path(gpath);
        return;
    }
    g_fd_mnt_id[guest_fd] = (uint8_t)hl_container_mount_id(dirfd, path);
    g_fd_is_mnt_root[guest_fd] = (uint8_t)hl_container_is_mount_root(dirfd, path);
}

int hl_container_statfs(const char *path, uint64_t *fs_type_out) {
    if (!path || !fs_type_out) return 0;
    if (cgroup_rel(path) != NULL) {
        *fs_type_out = LINUX_CGROUP2_SUPER_MAGIC;
        return 1;
    }
    if (strcmp(path, "/proc") == 0 || strncmp(path, "/proc/", 6) == 0) {
        *fs_type_out = LINUX_PROC_SUPER_MAGIC;
        return 1;
    }
    if (strcmp(path, "/sys/fs/bpf") == 0 || strncmp(path, "/sys/fs/bpf/", 12) == 0) {
        *fs_type_out = LINUX_BPF_FS_MAGIC;
        return 1;
    }
    if (strcmp(path, "/sys") == 0 || strncmp(path, "/sys/", 5) == 0) {
        *fs_type_out = LINUX_SYSFS_MAGIC;
        return 1;
    }
    if (strcmp(path, "/run") == 0 || strncmp(path, "/run/", 5) == 0 ||
        strcmp(path, "/tmp") == 0 || strncmp(path, "/tmp/", 5) == 0 ||
        strcmp(path, "/dev/shm") == 0 || strncmp(path, "/dev/shm/", 9) == 0) {
        *fs_type_out = LINUX_TMPFS_MAGIC;
        return 1;
    }
    if (strcmp(path, "/dev/binderfs") == 0 || strncmp(path, "/dev/binderfs/", 14) == 0) {
        *fs_type_out = LINUX_BINDERFS_SUPER_MAGIC;
        return 1;
    }
    return 0;
}

int hl_container_fstatfs(int guest_fd, uint64_t *fs_type_out) {
    if (!fs_type_out || guest_fd < 0 || guest_fd >= FD_TABLE_SIZE) return 0;

    /* Prefer the live guest path (FD_VIRTUAL_DIR, container_file_ops, or rooted
     * F_GETPATH -> hl_vfs_host_to_guest) over g_fd_mnt_id[] so a closed/reused
     * or dup'd fd slot can never report a stale filesystem magic. */
    char gpath[LINUX_PATH_MAX];
    int live = resolve_live_fd_guest_path(guest_fd, gpath, sizeof(gpath));
    if (live == 1) {
        return hl_container_statfs(gpath, fs_type_out);
    }
    if (live < 0) {
        return 0;
    }

    int fd_type = FD_CLOSED;
    pthread_mutex_lock(&fd_lock);
    fd_type = fd_table[guest_fd].type;
    pthread_mutex_unlock(&fd_lock);
    if (!g_active || (fd_type != FD_REGULAR && fd_type != FD_DIR)) {
        return 0;
    }

    switch (g_fd_mnt_id[guest_fd]) {
    case 2: *fs_type_out = LINUX_PROC_SUPER_MAGIC; return 1;
    case 3: *fs_type_out = LINUX_SYSFS_MAGIC; return 1;
    case 4: *fs_type_out = LINUX_CGROUP2_SUPER_MAGIC; return 1;
    case 5:
    case 7:
    case 8: *fs_type_out = LINUX_TMPFS_MAGIC; return 1;
    case 9: *fs_type_out = LINUX_BINDERFS_SUPER_MAGIC; return 1;
    case 11: *fs_type_out = LINUX_BPF_FS_MAGIC; return 1;
    default: return 0;
    }
}

int64_t hl_container_getdents64(guest_t *g, int fd, uint64_t buf_gva, uint64_t count) {
    if (fd < 0 || fd >= FD_TABLE_SIZE) return INT64_MIN;
    hl_fd_ref_t ref;
    if (hl_fd_get(fd, &ref) < 0) return INT64_MIN;
    if (!ref.of || ref.of->ops != &container_file_ops || !ref.of->state) {
        hl_fd_put(&ref);
        return INT64_MIN;
    }
    container_file_t *cf = ref.of->state;
    if (!cf->is_dir) {
        hl_fd_put(&ref);
        return -LINUX_ENOTDIR;
    }
    pthread_mutex_lock(&cf->lock);
    size_t pos = 0;
    uint8_t ent[304];
    size_t total = cf->count + 2;
    while (cf->pos < total) {
        const char *name;
        uint64_t ino;
        uint8_t dtype;
        if (cf->pos == 0) {
            name = "."; ino = 1; dtype = DT_DIR;
        } else if (cf->pos == 1) {
            name = ".."; ino = 1; dtype = DT_DIR;
        } else {
            const wc_hl_dir_entry *de = &cf->entries[cf->pos - 2];
            name = de->name;
            ino = de->ino;
            if (!cf->is_cgroup && (strcmp(name, "self") == 0 || strcmp(name, "exe") == 0))
                dtype = DT_LNK;
            else
                dtype = de->is_dir ? DT_DIR : DT_REG;
        }
        size_t nl = (cf->pos < 2)
            ? strlen(name)
            : strnlen(name, sizeof(cf->entries[0].name) - 1);
        size_t reclen = (19 + nl + 1 + 7) & ~7ULL;
        if (reclen > sizeof(ent)) { cf->pos++; continue; }
        if (reclen > count - pos) break;
        struct __attribute__((packed)) {
            uint64_t d_ino;
            int64_t d_off;
            uint16_t d_reclen;
            uint8_t d_type;
        } lde;
        lde.d_ino = ino;
        lde.d_off = (int64_t)(cf->pos + 1);
        lde.d_reclen = (uint16_t)reclen;
        lde.d_type = dtype;
        memcpy(ent, &lde, sizeof(lde));
        memcpy(ent + 19, name, nl);
        ent[19 + nl] = '\0';
        if (19 + nl + 1 < reclen) memset(ent + 19 + nl + 1, 0, reclen - (19 + nl + 1));
        if (guest_write(g, buf_gva + pos, ent, reclen) < 0) {
            pthread_mutex_unlock(&cf->lock);
            hl_fd_put(&ref);
            return pos > 0 ? (int64_t)pos : -LINUX_EFAULT;
        }
        pos += reclen;
        cf->pos++;
    }
    pthread_mutex_unlock(&cf->lock);
    hl_fd_put(&ref);
    return (int64_t)pos;
}

int64_t hl_container_lseek_dir(int fd, int64_t offset, int whence) {
    if (fd < 0 || fd >= FD_TABLE_SIZE) return INT64_MIN;
    hl_fd_ref_t ref;
    if (hl_fd_get(fd, &ref) < 0) return INT64_MIN;
    if (!ref.of || ref.of->ops != &container_file_ops || !ref.of->state) {
        hl_fd_put(&ref);
        return INT64_MIN;
    }
    container_file_t *cf = ref.of->state;
    if (!cf->is_dir) {
        hl_fd_put(&ref);
        return INT64_MIN;
    }
    pthread_mutex_lock(&cf->lock);
    int64_t ret = -LINUX_EINVAL;
    if (whence == SEEK_SET && offset == 0) {
        cf->pos = 0;
        if (!cf->is_cgroup && strcmp(cf->path, "/proc") == 0) {
            wc_hl_dir_entry *new_ents = NULL;
            size_t new_cnt = 0;
            if (g_active) {
                new_ents = calloc(2048, sizeof(*new_ents));
                if (new_ents && wc_hl_proc_readdir("/proc", new_ents, 2048, &new_cnt) == 0) {
                    if (new_cnt > 2048) new_cnt = 2048;
                    free(cf->entries);
                    cf->entries = new_ents;
                    cf->count = new_cnt;
                } else {
                    free(new_ents);
                }
            } else if (host_populate_proc_root_entries(&new_ents, &new_cnt) == 0) {
                free(cf->entries);
                cf->entries = new_ents;
                cf->count = new_cnt;
            }
        }
        ret = 0;
    } else if (whence == SEEK_CUR && offset == 0) {
        ret = (int64_t)cf->pos;
    } else if (whence == SEEK_SET && offset >= 0) {
        cf->pos = (size_t)offset;
        ret = offset;
    }
    pthread_mutex_unlock(&cf->lock);
    hl_fd_put(&ref);
    return ret;
}

int hl_container_readlink(const char *path, char *buf, size_t bufsiz) {
    if (!g_active || !path || !buf || bufsiz == 0) return -2;
    char norm[LINUX_PATH_MAX];
    if (!normalize_proc_path(path, norm, sizeof(norm))) return -2;
    if (strcmp(norm, "/proc/self") == 0 || strcmp(norm, "/proc/thread-self") == 0) {
        size_t out_len = 0;
        int32_t rc = wc_hl_proc_readlink(g_vpid, norm, (uint8_t *)buf, bufsiz, &out_len);
        if (rc < 0) { errno = -rc; return -1; }
        return (int)(out_len < bufsiz ? out_len : bufsiz);
    }
    int32_t vpid = 0;
    const char *rest = NULL;
    if (parse_proc_pid_path(norm, &vpid, &rest)) {
        if (strcmp(rest, "exe") == 0 || strncmp(rest, "ns/", 3) == 0) {
            size_t out_len = 0;
            int32_t rc = wc_hl_proc_readlink(g_vpid, norm, (uint8_t *)buf, bufsiz, &out_len);
            if (rc < 0) { errno = -rc; return -1; }
            return (int)(out_len < bufsiz ? out_len : bufsiz);
        }
    }
    return -2;
}

int hl_container_inotify_watch(const char *path, int *pipe_fd_out) {
    if (!g_active || !path || !pipe_fd_out) return 0;
    const char *rel = cgroup_rel(path);
    if (!rel) return 0;
    char dir_rel[LINUX_PATH_MAX];
    snprintf(dir_rel, sizeof(dir_rel), "%s", rel);
    /* Strip trailing "/cgroup.events" so we watch the owning cgroup node. */
    size_t len = strlen(dir_rel);
    const char *suffix = "/cgroup.events";
    size_t slen = strlen(suffix);
    if (len >= slen && strcmp(dir_rel + len - slen, suffix) == 0) {
        dir_rel[len - slen] = '\0';
        if (dir_rel[0] == '\0') strcpy(dir_rel, "/");
    }
    int32_t fd = -1;
    int32_t rc = wc_hl_cgroup_watch(dir_rel, &fd);
    if (rc < 0) {
        errno = -rc;
        return -1;
    }
    *pipe_fd_out = fd;
    return 1;
}

static int proc_mounts_kind(const char *norm) {
    if (!norm || strncmp(norm, "/proc/", 6) != 0) return 0;
    const char *rest = norm + 6;
    if (strcmp(rest, "mounts") == 0 ||
        strcmp(rest, "self/mounts") == 0 ||
        strcmp(rest, "thread-self/mounts") == 0)
        return 1;
    if (strcmp(rest, "self/mountinfo") == 0 ||
        strcmp(rest, "thread-self/mountinfo") == 0)
        return 2;
    if (rest[0] >= '1' && rest[0] <= '9') {
        const char *p = rest;
        while (*p >= '0' && *p <= '9') p++;
        if (strcmp(p, "/mounts") == 0) return 1;
        if (strcmp(p, "/mountinfo") == 0) return 2;
    }
    return 0;
}

/* Forward declaration used by hl_container_stat below. */
static int container_proc_read_with_fuse(const char *norm, uint8_t *buf, size_t cap, size_t *len_out) {
    int32_t rc = wc_hl_proc_read(g_vpid, norm, buf, cap, len_out);
    if (rc < 0) return rc;
    if (*len_out > cap) *len_out = cap;
    int mkind = proc_mounts_kind(norm);
    if (mkind != 0 && *len_out < cap) {
        *len_out = hl_fuse_append_mounts((char *)buf, *len_out, cap, mkind == 2);
        *len_out = hl_vfs_append_mounts((char *)buf, *len_out, cap, mkind == 2);
    }
    return 0;
}
static int64_t binder_open_domain(uint8_t domain, int flags);
static int64_t pidfd_try_open_fdinfo(const char *path, int linux_flags);

int64_t hl_container_open(const char *path, int linux_flags) {
    if (!path) return INT64_MIN;
    {
        int64_t pfd_info = pidfd_try_open_fdinfo(path, linux_flags);
        if (pfd_info != INT64_MIN) return pfd_info;
    }
    /* /dev/binderfs/{binder,hwbinder,vndbinder} aliases for Lepton / Waydroid. */
    if (strcmp(path, "/dev/binderfs/binder") == 0) return binder_open_domain(0, linux_flags);
    if (strcmp(path, "/dev/binderfs/hwbinder") == 0) return binder_open_domain(1, linux_flags);
    if (strcmp(path, "/dev/binderfs/vndbinder") == 0) return binder_open_domain(2, linux_flags);

    /* The device registry owns both ptmx aliases and their fd identity. */
    char slave[64];
    if (devpts_slave_path(path, slave, sizeof(slave))) {
        if (linux_flags & LINUX_O_DIRECTORY) return -LINUX_ENOTDIR;
        int oflags = (linux_flags & 3) | O_NOCTTY | O_CLOEXEC;
        if (linux_flags & LINUX_O_NONBLOCK) oflags |= O_NONBLOCK;
        int sfd = open(slave, oflags);
        if (sfd < 0) return linux_errno();
        unsigned long pnum = strtoul(path + 9, NULL, 10);
        hl_open_file_t *of = hl_open_file_create(FD_REGULAR, hl_pts_slave_ops(),
            (uint32_t)(linux_flags & ~LINUX_O_CLOEXEC),
            (void *)(uintptr_t)(pnum + 1UL));
        if (!of) { close(sfd); return -LINUX_ENOMEM; }
        hl_pts_slave_acquire((unsigned)pnum);
        int gfd = hl_fd_install(of, sfd, (linux_flags & LINUX_O_CLOEXEC) ? LINUX_O_CLOEXEC : 0);
        if (gfd < 0) return -LINUX_EMFILE;
        container_set_fd_linux_flags(gfd, of, linux_flags);
        return gfd;
    }

    char norm[LINUX_PATH_MAX];
    if (!normalize_proc_path(path, norm, sizeof(norm))) return INT64_MIN;

    /* /proc/cmdline override via HL_PROC_CMDLINE (e.g. androidboot.hardware=waydroid). */
    if (strcmp(norm, "/proc/cmdline") == 0) {
        const char *env_cmd = getenv("HL_PROC_CMDLINE");
        if (env_cmd && env_cmd[0] != '\0') {
            size_t elen = strlen(env_cmd);
            int has_nl = (env_cmd[elen - 1] == '\n');
            size_t total = elen + (has_nl ? 0U : 1U);
            uint8_t *cbuf = malloc(total);
            if (!cbuf) return -LINUX_ENOMEM;
            memcpy(cbuf, env_cmd, elen);
            if (!has_nl) cbuf[elen] = '\n';
            int host = make_synthetic_fd(cbuf, total);
            free(cbuf);
            if (host < 0) return linux_errno();
            hl_open_file_t *of = hl_open_file_create(FD_REGULAR, &hl_fd_ops_host_file,
                (uint32_t)(linux_flags & ~LINUX_O_CLOEXEC), NULL);
            if (!of) { close(host); return -LINUX_ENOMEM; }
            int gfd = hl_fd_install(of, host, (linux_flags & LINUX_O_CLOEXEC) ? LINUX_O_CLOEXEC : 0);
            if (gfd < 0) return -LINUX_EMFILE;
            container_set_fd_linux_flags(gfd, of, linux_flags);
            return gfd;
        }
    }

    const hl_fd_ops_t *cf_ops = get_container_file_ops();

    {
        int64_t bl_fd = backlight_vfs_open(norm, linux_flags);
        if (bl_fd != INT64_MIN) return bl_fd;
    }
    {
        int64_t drm_fd = drm_sysfs_vfs_open(norm, linux_flags);
        if (drm_fd != INT64_MIN) return drm_fd;
    }
    {
        int64_t rf_fd = rfkill_sysfs_vfs_open(norm, linux_flags);
        if (rf_fd != INT64_MIN) return rf_fd;
    }
    {
        int64_t cpu_fd = cpu_sysfs_vfs_open(norm, linux_flags);
        if (cpu_fd != INT64_MIN) return cpu_fd;
    }
    {
        int64_t net_fd = net_vfs_open(norm, linux_flags);
        if (net_fd != INT64_MIN) return net_fd;
    }

    /* /proc directory listing (both container mode and uncontained parallel macOS mode). */
    if (strcmp(norm, "/proc") == 0) {
        wc_hl_dir_entry *ents = NULL;
        size_t cnt = 0;
        if (g_active) {
            ents = calloc(2048, sizeof(*ents));
            if (!ents) return -LINUX_ENOMEM;
            int32_t rrc = wc_hl_proc_readdir("/proc", ents, 2048, &cnt);
            if (rrc < 0) { free(ents); return host_err_to_linux(rrc); }
            if (cnt > 2048) cnt = 2048;
        } else {
            int rrc = host_populate_proc_root_entries(&ents, &cnt);
            if (rrc < 0) return rrc;
        }
        int host = make_synthetic_fd(NULL, 0);
        if (host < 0) { free(ents); return linux_errno(); }
        container_file_t *cf = container_file_alloc();
        if (!cf) { free(ents); close(host); return -LINUX_ENOMEM; }
        cf->is_cgroup = 0;
        cf->is_dir = 1;
        cf->ino = 1;
        cf->count = cnt;
        cf->pos = 0;
        cf->entries = ents;
        snprintf(cf->path, sizeof(cf->path), "/proc");
        hl_open_file_t *of = hl_open_file_create(FD_REGULAR, cf_ops,
            (uint32_t)(linux_flags & ~LINUX_O_CLOEXEC), cf);
        if (!of) { container_file_free(cf); close(host); return -LINUX_ENOMEM; }
        int gfd = hl_fd_install(of, host, (linux_flags & LINUX_O_CLOEXEC) ? LINUX_O_CLOEXEC : 0);
        if (gfd < 0) return -LINUX_EMFILE;
        container_set_fd_linux_flags(gfd, of, linux_flags);
        return gfd;
    }

    if (!g_active) {
        /* Uncontained parallel macOS mode: /proc/<pid>, /proc/<pid>/task,
         * and /proc/<pid>[/task/<tid>]/{stat,status,cmdline,comm,statm,io}. */
        int32_t pid = 0;
        const char *rest = NULL;
        if (!parse_proc_pid_path(norm, &pid, &rest)) return INT64_MIN;

        int is_pid_root = (rest[0] == '\0');
        int is_task_dir = (strcmp(rest, "task") == 0);
        int is_tid_dir = (strncmp(rest, "task/", 5) == 0 && strchr(rest + 5, '/') == NULL);
        if (is_task_dir && pid == (int32_t)proc_get_pid()) {
            /* Let proc_listing_open enumerate all live guest threads for self. */
            return INT64_MIN;
        }
        if (is_pid_root || is_task_dir || is_tid_dir) {
            int32_t query_pid = (pid == (int32_t)proc_get_pid()) ? (int32_t)getpid() : pid;
            host_proc_info_t info;
            if (!host_query_proc(query_pid, &info)) return -LINUX_ENOENT;
            wc_hl_dir_entry *ents = NULL;
            size_t cnt = 0;
            int rrc = host_populate_pid_dir_entries(query_pid, is_task_dir, &ents, &cnt);
            if (rrc < 0) return rrc;
            int host = make_synthetic_fd(NULL, 0);
            if (host < 0) { free(ents); return linux_errno(); }
            container_file_t *cf = container_file_alloc();
            if (!cf) { free(ents); close(host); return -LINUX_ENOMEM; }
            cf->is_cgroup = 0;
            cf->is_dir = 1;
            cf->ino = is_task_dir ? (0x28000000ULL + (uint64_t)pid)
                                  : (0x20000000ULL + (uint64_t)pid);
            cf->uid = info.euid;
            cf->gid = info.egid;
            cf->has_owner = 1;
            cf->count = cnt;
            cf->pos = 0;
            cf->entries = ents;
            snprintf(cf->path, sizeof(cf->path), "%s", norm);
            hl_open_file_t *of = hl_open_file_create(FD_REGULAR, cf_ops,
                (uint32_t)(linux_flags & ~LINUX_O_CLOEXEC), cf);
            if (!of) { container_file_free(cf); close(host); return -LINUX_ENOMEM; }
            int gfd = hl_fd_install(of, host, (linux_flags & LINUX_O_CLOEXEC) ? LINUX_O_CLOEXEC : 0);
            if (gfd < 0) return -LINUX_EMFILE;
            container_set_fd_linux_flags(gfd, of, linux_flags);
            return gfd;
        }

        const char *leaf = rest;
        if (strncmp(rest, "task/", 5) == 0) {
            const char *tslash = strchr(rest + 5, '/');
            if (tslash) leaf = tslash + 1;
        }
        if (!is_host_pid_file_leaf(leaf)) return INT64_MIN;
        if (pid == (int32_t)proc_get_pid() &&
            (strcmp(leaf, "smaps") == 0 || strcmp(leaf, "limits") == 0))
            return INT64_MIN;

        uint8_t buf[16384];
        size_t len = 0;
        int frc = host_format_pid_file(pid, leaf, buf, sizeof(buf), &len);
        if (frc < 0) return frc;
        int host = make_synthetic_fd(buf, len);
        if (host < 0) return linux_errno();
        hl_open_file_t *of = hl_open_file_create(FD_REGULAR, &hl_fd_ops_host_file,
            (uint32_t)(linux_flags & ~LINUX_O_CLOEXEC), NULL);
        if (!of) { close(host); return -LINUX_ENOMEM; }
        int gfd = hl_fd_install(of, host, (linux_flags & LINUX_O_CLOEXEC) ? LINUX_O_CLOEXEC : 0);
        if (gfd < 0) return -LINUX_EMFILE;
        container_set_fd_linux_flags(gfd, of, linux_flags);
        return gfd;
    }

    /* Container mode: /proc/<vpid>, /proc/<vpid>/task, /proc/<vpid>/task/<tid> dirs. */
    {
        int32_t vpid = 0;
        const char *rest = NULL;
        if (parse_proc_pid_path(norm, &vpid, &rest)) {
            int is_pid_root = (rest[0] == '\0');
            int is_task_dir = (strcmp(rest, "task") == 0);
            int is_tid_dir = (strncmp(rest, "task/", 5) == 0 && strchr(rest + 5, '/') == NULL);
            if (is_task_dir && vpid == (int32_t)proc_get_pid()) {
                return INT64_MIN;
            }
            if (is_pid_root || is_task_dir || is_tid_dir) {
                char query_path[128];
                if (is_tid_dir) snprintf(query_path, sizeof(query_path), "/proc/%d", vpid);
                else snprintf(query_path, sizeof(query_path), "%s", norm);
                size_t cap = is_task_dir ? MAX_THREADS : 64;
                wc_hl_dir_entry *ents = calloc(cap, sizeof(*ents));
                if (!ents) return -LINUX_ENOMEM;
                size_t cnt = 0;
                int32_t rrc = wc_hl_proc_readdir(query_path, ents, cap, &cnt);
                if (rrc < 0) { free(ents); return host_err_to_linux(rrc); }
                if (cnt > cap) { free(ents); return -LINUX_EOVERFLOW; }
                int host = make_synthetic_fd(NULL, 0);
                if (host < 0) { free(ents); return linux_errno(); }
                container_file_t *cf = container_file_alloc();
                if (!cf) { free(ents); close(host); return -LINUX_ENOMEM; }
                cf->is_cgroup = 0;
                cf->is_dir = 1;
                cf->ino = 0x20000000ULL + (uint64_t)vpid;
                cf->count = cnt;
                cf->pos = 0;
                cf->entries = ents;
                snprintf(cf->path, sizeof(cf->path), "%s", norm);
                hl_open_file_t *of = hl_open_file_create(FD_REGULAR, cf_ops,
                    (uint32_t)(linux_flags & ~LINUX_O_CLOEXEC), cf);
                if (!of) { container_file_free(cf); close(host); return -LINUX_ENOMEM; }
                int gfd = hl_fd_install(of, host, (linux_flags & LINUX_O_CLOEXEC) ? LINUX_O_CLOEXEC : 0);
                if (gfd < 0) return -LINUX_EMFILE;
                container_set_fd_linux_flags(gfd, of, linux_flags);
                return gfd;
            }
        }
    }

    const char *rel = cgroup_rel(norm);
    int is_cg = (rel != NULL);
    if (!is_cg && !is_container_proc_path(norm)) return INT64_MIN;

    if (is_cg) {
        if (cgroup_is_pressure_rel(rel)) {
            wc_hl_vfs_stat pvst;
            if (cgroup_stat_compat(rel, &pvst) == 0)
                return proc_psi_open(norm, linux_flags);
        }
        wc_hl_vfs_stat vst;
        int32_t src = cgroup_stat_compat(rel, &vst);
        if (src < 0) return host_err_to_linux(src);
        if (vst.is_dir) {
            wc_hl_dir_entry *ents = calloc(256, sizeof(*ents));
            if (!ents) return -LINUX_ENOMEM;
            size_t cnt = 0;
            int32_t rrc = wc_hl_cgroup_readdir(rel, ents, 256, &cnt);
            if (rrc < 0) { free(ents); return host_err_to_linux(rrc); }
            if (cnt > 256) cnt = 256;
            int host = make_synthetic_fd(NULL, 0);
            if (host < 0) { free(ents); return linux_errno(); }
            container_file_t *cf = container_file_alloc();
            if (!cf) { free(ents); close(host); return -LINUX_ENOMEM; }
            cf->is_cgroup = 1;
            cf->is_dir = 1;
            cf->count = cnt;
            cf->pos = 0;
            cf->entries = ents;
            snprintf(cf->path, sizeof(cf->path), "%s", rel);
            hl_open_file_t *of = hl_open_file_create(FD_REGULAR, cf_ops,
                (uint32_t)(linux_flags & ~LINUX_O_CLOEXEC), cf);
            if (!of) { container_file_free(cf); close(host); return -LINUX_ENOMEM; }
            int gfd = hl_fd_install(of, host, (linux_flags & LINUX_O_CLOEXEC) ? LINUX_O_CLOEXEC : 0);
            if (gfd < 0) return -LINUX_EMFILE;
            container_set_fd_linux_flags(gfd, of, linux_flags);
            return gfd;
        }
    }

    uint8_t buf[16384];
    size_t len = 0;
    int is_opath = (linux_flags & LINUX_O_PATH) != 0;
    int wr_only = ((linux_flags & 3) == 1);
    int is_oom = (!is_cg && proc_is_oom_score_adj(norm));
    if (!wr_only && !is_opath) {
        int32_t rc = is_cg
            ? wc_hl_cgroup_read(rel, buf, sizeof(buf), &len)
            : container_proc_read_with_fuse(norm, buf, sizeof(buf), &len);
        if (rc < 0) {
            if (is_oom && (rc == -ENOENT || rc == -ESRCH))
                return INT64_MIN;
            return host_err_to_linux(rc);
        }
        if (len > sizeof(buf)) len = sizeof(buf);
    } else if (!is_cg && (is_opath || is_oom)) {
        /* Validate existence of container /proc path (cgroup already statted above).
         * For oom_score_adj of PID-namespace children unknown to wc-hl-manager,
         * fall through to proc_oom_open() instead of failing on write(). */
        int32_t rc = wc_hl_proc_read(g_vpid, norm, buf, sizeof(buf), &len);
        if (rc < 0 && rc != -EACCES) {
            if (is_oom && (rc == -ENOENT || rc == -ESRCH))
                return INT64_MIN;
            return host_err_to_linux(rc);
        }
        len = 0;
    }

    int host = make_synthetic_fd(buf, len);
    if (host < 0) return linux_errno();
    container_file_t *cf = container_file_alloc();
    if (!cf) { close(host); return -LINUX_ENOMEM; }
    cf->is_cgroup = is_cg;
    cf->is_dir = 0;
    snprintf(cf->path, sizeof(cf->path), "%s", is_cg ? rel : norm);

    hl_open_file_t *of = hl_open_file_create(FD_REGULAR, cf_ops,
        (uint32_t)(linux_flags & ~LINUX_O_CLOEXEC), cf);
    if (!of) { container_file_free(cf); close(host); return -LINUX_ENOMEM; }
    int gfd = hl_fd_install(of, host, (linux_flags & LINUX_O_CLOEXEC) ? LINUX_O_CLOEXEC : 0);
    if (gfd < 0) return -LINUX_EMFILE;
    container_set_fd_linux_flags(gfd, of, linux_flags);
    return gfd;
}

int hl_container_dirfd_export(int gfd, char *path_out, size_t path_cap, int *is_cgroup_out) {
    if (gfd < 0 || gfd >= FD_TABLE_SIZE || !path_out || path_cap < 2)
        return 0;
    hl_fd_ref_t ref;
    if (hl_fd_get(gfd, &ref) < 0) return 0;
    int hit = 0;
    if (ref.of && ref.of->ops == &container_file_ops && ref.of->state) {
        container_file_t *cf = ref.of->state;
        if (cf->is_dir && cf->path[0] == '/') {
            if ((size_t)snprintf(path_out, path_cap, "%s", cf->path) < path_cap) {
                if (is_cgroup_out) *is_cgroup_out = cf->is_cgroup ? 1 : 0;
                hit = 1;
            }
        }
    }
    hl_fd_put(&ref);
    return hit;
}

int hl_container_dirfd_restore(int gfd, const char *path, int is_cgroup, int linux_flags) {
    if (gfd < 0 || gfd >= FD_TABLE_SIZE || !path || path[0] != '/')
        return -1;
    wc_hl_dir_entry *ents = NULL;
    size_t cnt = 0;
    uint64_t ino = 0;
    if (is_cgroup) {
        if (g_active) {
            ents = calloc(256, sizeof(*ents));
            if (ents) {
                if (wc_hl_cgroup_readdir(path, ents, 256, &cnt) < 0) {
                    free(ents); ents = NULL; cnt = 0;
                } else if (cnt > 256) {
                    cnt = 256;
                }
            }
        }
    } else if (strcmp(path, "/proc") == 0) {
        ino = 1;
        if (g_active) {
            ents = calloc(2048, sizeof(*ents));
            if (ents) {
                if (wc_hl_proc_readdir("/proc", ents, 2048, &cnt) < 0) {
                    free(ents); ents = NULL; cnt = 0;
                } else if (cnt > 2048) {
                    cnt = 2048;
                }
            }
        } else {
            if (host_populate_proc_root_entries(&ents, &cnt) < 0) {
                ents = NULL; cnt = 0;
            }
        }
    } else {
        int32_t pid = 0;
        const char *rest = NULL;
        if (parse_proc_pid_path(path, &pid, &rest)) {
            int is_task = (strcmp(rest, "task") == 0);
            ino = is_task ? (0x28000000ULL + (uint64_t)pid)
                          : (0x20000000ULL + (uint64_t)pid);
            if (!g_active) {
                int32_t qpid = (pid == (int32_t)proc_get_pid()) ? (int32_t)getpid() : pid;
                if (host_populate_pid_dir_entries(qpid, is_task, &ents, &cnt) < 0) {
                    ents = NULL; cnt = 0;
                }
            }
        }
    }
    int host = make_synthetic_fd(NULL, 0);
    if (host < 0) { free(ents); return -1; }
    container_file_t *cf = container_file_alloc();
    if (!cf) { free(ents); close(host); return -1; }
    cf->is_cgroup = is_cgroup ? 1 : 0;
    cf->is_dir = 1;
    cf->ino = ino;
    cf->count = cnt;
    cf->pos = 0;
    cf->entries = ents;
    snprintf(cf->path, sizeof(cf->path), "%s", path);
    hl_open_file_t *of = hl_open_file_create(FD_REGULAR, get_container_file_ops(),
        (uint32_t)(linux_flags & ~LINUX_O_CLOEXEC), cf);
    if (!of) { container_file_free(cf); close(host); return -1; }
    uint32_t fdflags = (linux_flags & LINUX_O_CLOEXEC) ? LINUX_O_CLOEXEC : 0;
    hl_descriptor_t *d = hl_descriptor_create(of, host, fdflags, FD_REGULAR, NULL);
    if (!d) { hl_open_file_release(of); close(host); return -1; }

    hl_descriptor_t *old_desc = NULL;
    int old_host = -1;
    int old_type = FD_CLOSED;
    void *old_vdir = NULL;
    pthread_mutex_lock(&fd_lock);
    if (fd_table[gfd].type != FD_CLOSED) {
        old_type = fd_table[gfd].type;
        old_desc = fd_table[gfd].desc;
        if (!old_desc) {
            if (fd_table[gfd].host_fd >= 0)
                old_host = fd_table[gfd].host_fd;
            if (old_type == FD_VIRTUAL_DIR)
                old_vdir = fd_table[gfd].dir;
        }
    }
    fd_table[gfd].desc = d;
    fd_table[gfd].of = of;
    fd_table[gfd].type = FD_REGULAR;
    fd_table[gfd].host_fd = host;
    fd_table[gfd].dir = NULL;
    fd_table[gfd].linux_flags = linux_flags;
    pthread_mutex_unlock(&fd_lock);

    if (old_desc) hl_descriptor_release(old_desc);
    if (old_host >= 0) {
        if (old_type == FD_STDIO) hl_stdio_release_host_fd(old_host);
        else close(old_host);
    }
    if (old_vdir) hl_vdir_release(old_vdir);
    return 0;
}

/* =========================================================================
 * Cross-box eventfd (PipeWire / D-Bus / systemd) with transparent SCM_RIGHTS
 * ========================================================================= */

typedef struct {
    wc_hl_eventfd *handle;
    int nonblock;
} container_efd_t;

static int64_t container_efd_read(hl_open_file_t *of, int host_fd, guest_t *g,
                                  uint64_t buf_gva, uint64_t count) {
    (void)host_fd;
    if (count < 8) return -LINUX_EINVAL;
    container_efd_t *st = of->state;
    if (!st || !st->handle) return -LINUX_EBADF;
    int nb = st->nonblock || ((atomic_load(&of->status_flags) & LINUX_O_NONBLOCK) != 0);
    uint64_t val = 0;
    int32_t rc;
    if (!nb) {
        thread_guest_leave();
        rc = wc_hl_eventfd_read(st->handle, nb, &val);
        thread_guest_enter();
    } else {
        rc = wc_hl_eventfd_read(st->handle, nb, &val);
    }
    if (rc < 0) return host_err_to_linux(rc);
    if (guest_write(g, buf_gva, &val, sizeof(val)) < 0) return -LINUX_EFAULT;
    return 8;
}

static int64_t container_efd_write(hl_open_file_t *of, int host_fd, guest_t *g,
                                   uint64_t buf_gva, uint64_t count) {
    (void)host_fd;
    if (count < 8) return -LINUX_EINVAL;
    container_efd_t *st = of->state;
    if (!st || !st->handle) return -LINUX_EBADF;
    uint64_t val = 0;
    if (guest_read(g, buf_gva, &val, sizeof(val)) < 0) return -LINUX_EFAULT;
    int32_t rc = wc_hl_eventfd_write(st->handle, val);
    if (rc < 0) return host_err_to_linux(rc);
    return 8;
}

static void container_efd_destroy(hl_open_file_t *of) {
    if (of && of->state) {
        container_efd_t *st = of->state;
        wc_hl_eventfd_release(st->handle);
        free(st);
        of->state = NULL;
    }
    /* Note: host_fd is the duplicated poll_fd closed by hl_fd_detached_finish. */
}

static const hl_fd_ops_t container_efd_ops = {
    .read = container_efd_read,
    .write = container_efd_write,
    .destroy = container_efd_destroy,
};

static int install_efd(wc_hl_eventfd *handle, int poll_fd, int nonblock, int cloexec,
                       hl_descriptor_t **identity) {
    /* Duplicate poll_fd so hl owns its fd slot independently of CrossEventFd's OwnedFd. */
    int host_dup = fcntl(poll_fd, F_DUPFD_CLOEXEC, 0);
    if (host_dup < 0) {
        wc_hl_eventfd_release(handle);
        return -1;
    }
    container_efd_t *st = calloc(1, sizeof(*st));
    if (!st) {
        close(host_dup);
        wc_hl_eventfd_release(handle);
        errno = ENOMEM;
        return -1;
    }
    st->handle = handle;
    st->nonblock = nonblock ? 1 : 0;
    uint32_t sflags = nonblock ? LINUX_O_NONBLOCK : 0;
    hl_open_file_t *of = hl_open_file_create(FD_REGULAR, &container_efd_ops, sflags, st);
    if (!of) {
        free(st);
        close(host_dup);
        wc_hl_eventfd_release(handle);
        errno = ENOMEM;
        return -1;
    }
    int gfd = hl_fd_install_retained(of, host_dup, cloexec ? LINUX_O_CLOEXEC : 0, identity);
    if (gfd < 0) {
        errno = EMFILE;
        return -1;
    }
    container_set_fd_linux_flags(gfd, of, (cloexec ? LINUX_O_CLOEXEC : 0) | (nonblock ? LINUX_O_NONBLOCK : 0));
    return gfd;
}

int64_t hl_container_eventfd2(unsigned int initval, int flags) {
    uint32_t efd_flags = (flags & LINUX_EFD_SEMAPHORE) ? 1U : 0U;
    wc_hl_eventfd *handle = NULL;
    int32_t poll_fd = -1;
    uint64_t id = 0;
    int32_t rc = wc_hl_eventfd_create((uint64_t)initval, efd_flags, &handle, &poll_fd, &id);
    if (rc < 0) return host_err_to_linux(rc);
    int gfd = install_efd(handle, poll_fd, (flags & LINUX_EFD_NONBLOCK) != 0,
                          (flags & LINUX_EFD_CLOEXEC) != 0, NULL);
    return gfd < 0 ? linux_errno() : gfd;
}

static int pidfd_send_fd(hl_open_file_t *of);
static int pidfd_adopt_fd(int host_fd, int cloexec, hl_descriptor_t **identity);

int hl_container_pidfd_send_fd(hl_open_file_t *of) {
    return pidfd_send_fd(of);
}

int hl_container_pidfd_adopt_fd(int host_fd, int cloexec, hl_descriptor_t **identity) {
    return pidfd_adopt_fd(host_fd, cloexec, identity);
}

int hl_container_eventfd_export_fds(hl_open_file_t *of, int out_fds[3]) {
    if (out_fds) {
        out_fds[0] = -1;
        out_fds[1] = -1;
        out_fds[2] = -1;
    }
    if (!of || of->ops != &container_efd_ops || !of->state) return 0;
    if (!out_fds) {
        errno = EINVAL;
        return -1;
    }
    container_efd_t *st = of->state;
    int32_t raw[3] = { -1, -1, -1 };
    int32_t rc = wc_hl_eventfd_export_fds(st->handle, raw);
    if (rc < 0) {
        errno = -rc;
        return -1;
    }
    out_fds[0] = (int)raw[0];
    out_fds[1] = (int)raw[1];
    out_fds[2] = (int)raw[2];
    return 1;
}

int hl_container_eventfd_is_backing_fd(int host_fd) {
    if (host_fd < 0) return 0;
    return wc_hl_eventfd_probe_backing_fd(host_fd) > 0 ? 1 : 0;
}

int hl_container_eventfd_adopt_fds(int backing_fd, int read_fd, int write_fd,
                                   int cloexec, hl_descriptor_t **identity) {
    wc_hl_eventfd *handle = NULL;
    int32_t poll_fd = -1;
    int32_t rc = wc_hl_eventfd_adopt_fds(backing_fd, read_fd, write_fd, &handle, &poll_fd);
    if (rc == 0) return -2;
    if (rc < 0) {
        errno = -rc;
        return -1;
    }
    int gfd = install_efd(handle, poll_fd, 0, cloexec, identity);
    if (gfd >= 0) {
        close(backing_fd);
        close(read_fd);
        close(write_fd);
    }
    return gfd;
}

/* =========================================================================
 * Android Binder (/dev/binder, /dev/hwbinder, /dev/vndbinder, /dev/binderfs/)
 * ========================================================================= */

typedef struct {
    uint64_t write_size;
    uint64_t write_consumed;
    uint64_t write_buffer;
    uint64_t read_size;
    uint64_t read_consumed;
    uint64_t read_buffer;
} linux_binder_write_read_t;

typedef struct {
    uint64_t target;
    uint64_t cookie;
    uint32_t code;
    uint32_t flags;
    int32_t sender_pid;
    uint32_t sender_euid;
    uint64_t data_size;
    uint64_t offsets_size;
    uint64_t data_ptr;
    uint64_t offsets_ptr;
} linux_binder_txn_data_t;

typedef struct {
    linux_binder_txn_data_t txn;
    uint64_t buffers_size;
} linux_binder_txn_data_sg_t;

typedef struct {
    uint64_t ptr;
    uint64_t cookie;
} linux_binder_ptr_cookie_t;

typedef struct __attribute__((packed)) {
    uint32_t handle;
    uint64_t cookie;
} linux_binder_handle_cookie_t;

_Static_assert(sizeof(linux_binder_write_read_t) == 48, "binder_write_read ABI");
_Static_assert(sizeof(linux_binder_txn_data_t) == 64, "binder_transaction_data ABI");
_Static_assert(sizeof(linux_binder_txn_data_sg_t) == 72, "binder_transaction_data_sg ABI");
_Static_assert(sizeof(linux_binder_ptr_cookie_t) == 16, "binder_ptr_cookie ABI");
_Static_assert(sizeof(linux_binder_handle_cookie_t) == 12, "binder_handle_cookie ABI");

typedef struct binder_ring_block {
    size_t offset;
    size_t size;
    int used;
    uint64_t async_token;
    struct binder_ring_block *prev;
    struct binder_ring_block *next;
} binder_ring_block_t;

#define BINDER_RETRY_QUEUE_CAP 64

typedef struct binder_retry_item {
    wc_hl_binder_msg_v2 meta;
    uint64_t async_token;
    uint8_t *pl;
    uint64_t *offs;
    uint8_t *sg;
    int32_t recv_fds[WC_HL_BINDER_MAX_FDS];
    size_t nfds;
    int32_t target_vtid; /* 0 = any eligible looper; >0 = specific vtid (sync reply_stack) */
    struct binder_retry_item *next;
} binder_retry_item_t;

#define BINDER_MAX_PENDING_THREADS 256
#define BINDER_PENDING_QUEUE_CAP   256

typedef struct {
    uint32_t cmd;
    uint64_t arg0;
    uint64_t arg1;
} binder_pending_item_t;

typedef struct {
    int32_t vtid;
    int active;
    uint16_t head;
    uint16_t count;
    uint8_t more_refs;
    uint8_t has_deferred_txn;
    uint32_t deferred_txn_cmd;
    linux_binder_txn_data_t deferred_txn;
    uint32_t pending_sync_replies;
    binder_pending_item_t items[BINDER_PENDING_QUEUE_CAP];
} binder_thread_pending_t;

typedef struct {
    size_t sg_off;
    size_t len;
    uint8_t valid;
} binder_ptr_span_t;

typedef struct binder_waiter {
    int32_t vtid;
    int kq;
    int expecting_direct;
    int woken;
    uint64_t tried_gen;
    struct binder_waiter *prev;
    struct binder_waiter *next;
} binder_waiter_t;

#define BINDER_RECV_POOL_MAX 4

typedef struct binder_recv_buf {
    uint8_t *pl;
    uint64_t *offs;
    uint8_t *sg;
    struct binder_recv_buf *next;
} binder_recv_buf_t;

typedef struct {
    uint8_t domain;
    int32_t vpid;
    uint64_t client_id;
    int wake_fd;
    int wake_kq;
    int poller_active;
    uint64_t wake_gen;
    uint64_t drained_gen;
    binder_waiter_t *waiters_head;
    binder_waiter_t *waiters_tail;
    int ring_fd;
    int ring_mapping_in_progress;
    uint64_t ring_gva;
    uint8_t *ring_host;
    size_t ring_len;
    binder_ring_block_t *ring_blocks;
    binder_retry_item_t *retry_head;
    binder_retry_item_t *retry_tail;
    uint32_t retry_count;
    binder_thread_pending_t pending_threads[BINDER_MAX_PENDING_THREADS];
    binder_recv_buf_t *recv_pool;
    uint32_t recv_pool_count;
    pthread_mutex_t lock;
} binder_dev_t;

static void binder_ring_destroy_locked(binder_dev_t *b) {
    binder_ring_block_t *blk = b->ring_blocks;
    while (blk) {
        binder_ring_block_t *next = blk->next;
        free(blk);
        blk = next;
    }
    b->ring_blocks = NULL;
}

static void binder_ring_reset_locked(binder_dev_t *b) {
    binder_ring_destroy_locked(b);
    if (b->ring_len == 0) return;
    binder_ring_block_t *blk = calloc(1, sizeof(*blk));
    if (!blk) return;
    blk->offset = 0;
    blk->size = b->ring_len;
    blk->used = 0;
    blk->async_token = 0;
    b->ring_blocks = blk;
}

static int binder_ring_can_alloc_locked(const binder_dev_t *b, size_t need) {
    if (!b->ring_host || b->ring_len == 0 || need > b->ring_len || need > SIZE_MAX - 7U)
        return 0;
    size_t aligned = (need + 7U) & ~7ULL;
    if (aligned == 0) aligned = 8;
    if (aligned > b->ring_len) return 0;
    for (const binder_ring_block_t *blk = b->ring_blocks; blk; blk = blk->next) {
        if (!blk->used && blk->size >= aligned) return 1;
    }
    return 0;
}

static size_t binder_ring_alloc_locked(binder_dev_t *b, size_t need, uint64_t async_token) {
    if (!b->ring_host || b->ring_len == 0 || need > b->ring_len || need > SIZE_MAX - 7U)
        return (size_t)-1;
    size_t aligned = (need + 7U) & ~7ULL;
    if (aligned == 0) aligned = 8;
    if (aligned > b->ring_len) return (size_t)-1;

    for (binder_ring_block_t *blk = b->ring_blocks; blk; blk = blk->next) {
        if (!blk->used && blk->size >= aligned) {
            if (blk->size > aligned) {
                binder_ring_block_t *rem = calloc(1, sizeof(*rem));
                if (rem) {
                    rem->offset = blk->offset + aligned;
                    rem->size = blk->size - aligned;
                    rem->used = 0;
                    rem->async_token = 0;
                    rem->prev = blk;
                    rem->next = blk->next;
                    if (blk->next) blk->next->prev = rem;
                    blk->next = rem;
                    blk->size = aligned;
                }
            }
            blk->used = 1;
            blk->async_token = async_token;
            return blk->offset;
        }
    }
    return (size_t)-1;
}

static void binder_ring_free_locked(binder_dev_t *b, uint64_t gva, uint64_t *out_async_token) {
    if (out_async_token) *out_async_token = 0;
    if (!b->ring_host || b->ring_len == 0) return;
    if (gva < b->ring_gva || gva >= b->ring_gva + b->ring_len) return;
    size_t off = (size_t)(gva - b->ring_gva);
    for (binder_ring_block_t *blk = b->ring_blocks; blk; blk = blk->next) {
        if (blk->offset == off) {
            if (!blk->used) return;
            if (out_async_token) *out_async_token = blk->async_token;
            blk->async_token = 0;
            blk->used = 0;
            if (blk->next && !blk->next->used) {
                binder_ring_block_t *next = blk->next;
                blk->size += next->size;
                blk->next = next->next;
                if (blk->next) blk->next->prev = blk;
                free(next);
            }
            if (blk->prev && !blk->prev->used) {
                binder_ring_block_t *prev = blk->prev;
                prev->size += blk->size;
                prev->next = blk->next;
                if (prev->next) prev->next->prev = prev;
                free(blk);
            }
            return;
        }
    }
}

static size_t binder_retry_total_need(const wc_hl_binder_msg_v2 *meta) {
    size_t off_rel = (meta->payload_len + 7U) & ~7ULL;
    size_t offs_bytes = meta->offsets_count * 8U;
    return off_rel + offs_bytes + meta->sg_len;
}

static void binder_retry_item_free(binder_retry_item_t *it) {
    if (!it) return;
    for (size_t i = 0; i < it->nfds; i++) {
        if (it->recv_fds[i] >= 0) hl_wc_socket_native_close(it->recv_fds[i]);
    }
    free(it->pl);
    free(it->offs);
    free(it->sg);
    free(it);
}

static void binder_retry_destroy_locked(binder_dev_t *b) {
    binder_retry_item_t *it = b->retry_head;
    while (it) {
        binder_retry_item_t *next = it->next;
        binder_retry_item_free(it);
        it = next;
    }
    b->retry_head = NULL;
    b->retry_tail = NULL;
    b->retry_count = 0;
}

static int binder_retry_enqueue_locked(binder_dev_t *b,
                                       const wc_hl_binder_msg_v2 *meta,
                                       uint64_t async_token,
                                       const uint8_t *pl,
                                       const uint64_t *offs,
                                       const uint8_t *sg,
                                       const int32_t *recv_fds,
                                       size_t nfds,
                                       int32_t target_vtid) {
    if (b->retry_count >= BINDER_RETRY_QUEUE_CAP) return -1;
    binder_retry_item_t *it = calloc(1, sizeof(*it));
    if (!it) return -1;
    it->meta = *meta;
    it->async_token = async_token;
    it->target_vtid = target_vtid;
    if (meta->payload_len > 0) {
        it->pl = malloc(meta->payload_len);
        if (!it->pl) { free(it); return -1; }
        memcpy(it->pl, pl, meta->payload_len);
    }
    if (meta->offsets_count > 0) {
        it->offs = malloc(meta->offsets_count * sizeof(uint64_t));
        if (!it->offs) { free(it->pl); free(it); return -1; }
        memcpy(it->offs, offs, meta->offsets_count * sizeof(uint64_t));
    }
    if (meta->sg_len > 0) {
        it->sg = malloc(meta->sg_len);
        if (!it->sg) { free(it->offs); free(it->pl); free(it); return -1; }
        memcpy(it->sg, sg, meta->sg_len);
    }
    size_t copy_n = nfds < WC_HL_BINDER_MAX_FDS ? nfds : WC_HL_BINDER_MAX_FDS;
    for (size_t i = 0; i < copy_n; i++) {
        it->recv_fds[i] = recv_fds[i];
    }
    it->nfds = copy_n;
    if (b->retry_tail) {
        b->retry_tail->next = it;
    } else {
        b->retry_head = it;
    }
    b->retry_tail = it;
    b->retry_count++;
    return 0;
}

static binder_retry_item_t *binder_retry_pop_locked(binder_dev_t *b,
                                                    int32_t vtid,
                                                    int can_take_proc_work) {
    binder_retry_item_t *prev = NULL;
    binder_retry_item_t *cur = b->retry_head;
    while (cur) {
        int eligible = (cur->target_vtid == vtid) ||
                       (cur->target_vtid == 0 && can_take_proc_work);
        if (eligible && binder_ring_can_alloc_locked(b, binder_retry_total_need(&cur->meta))) {
            if (prev) {
                prev->next = cur->next;
            } else {
                b->retry_head = cur->next;
            }
            if (b->retry_tail == cur) {
                b->retry_tail = prev;
            }
            cur->next = NULL;
            if (b->retry_count > 0) b->retry_count--;
            return cur;
        }
        prev = cur;
        cur = cur->next;
    }
    return NULL;
}

static void binder_retry_drop_vtid_locked(binder_dev_t *b, int32_t vtid,
                                          uint64_t *out_tokens, size_t max_tokens,
                                          size_t *out_ntokens) {
    binder_retry_item_t *prev = NULL;
    binder_retry_item_t *cur = b->retry_head;
    while (cur) {
        binder_retry_item_t *next = cur->next;
        if (cur->target_vtid == vtid) {
            if (prev) {
                prev->next = next;
            } else {
                b->retry_head = next;
            }
            if (b->retry_tail == cur) {
                b->retry_tail = prev;
            }
            if (b->retry_count > 0) b->retry_count--;
            if (cur->async_token != 0 && out_tokens && out_ntokens && *out_ntokens < max_tokens) {
                out_tokens[(*out_ntokens)++] = cur->async_token;
            }
            binder_retry_item_free(cur);
        } else {
            prev = cur;
        }
        cur = next;
    }
}

static binder_thread_pending_t *binder_pending_slot_locked(binder_dev_t *b, int32_t vtid, int create) {
    binder_thread_pending_t *free_slot = NULL;
    for (int i = 0; i < BINDER_MAX_PENDING_THREADS; i++) {
        binder_thread_pending_t *slot = &b->pending_threads[i];
        if (slot->active && slot->vtid == vtid) return slot;
        if (!slot->active && !free_slot) free_slot = slot;
    }
    if (create && free_slot) {
        memset(free_slot, 0, sizeof(*free_slot));
        free_slot->vtid = vtid;
        free_slot->active = 1;
        return free_slot;
    }
    return NULL;
}

static int binder_cmd_is_ref_event(uint32_t cmd) {
    return cmd == BR_INCREFS || cmd == BR_ACQUIRE || cmd == BR_RELEASE || cmd == BR_DECREFS;
}

static void binder_pending_push_locked(binder_dev_t *b, int32_t vtid,
                                       uint32_t cmd, uint64_t arg0, uint64_t arg1) {
    binder_thread_pending_t *slot = binder_pending_slot_locked(b, vtid, 1);
    if (!slot || slot->count >= BINDER_PENDING_QUEUE_CAP) return;
    uint16_t idx = (uint16_t)((slot->head + slot->count) % BINDER_PENDING_QUEUE_CAP);
    slot->items[idx].cmd = cmd;
    slot->items[idx].arg0 = arg0;
    slot->items[idx].arg1 = arg1;
    slot->count++;
}

static void binder_pending_push_front_locked(binder_dev_t *b, int32_t vtid,
                                             uint32_t cmd, uint64_t arg0, uint64_t arg1) {
    binder_thread_pending_t *slot = binder_pending_slot_locked(b, vtid, 1);
    if (!slot || slot->count >= BINDER_PENDING_QUEUE_CAP) return;
    slot->head = (uint16_t)((slot->head + BINDER_PENDING_QUEUE_CAP - 1U) % BINDER_PENDING_QUEUE_CAP);
    slot->items[slot->head].cmd = cmd;
    slot->items[slot->head].arg0 = arg0;
    slot->items[slot->head].arg1 = arg1;
    slot->count++;
}

static void binder_pending_set_more_refs_locked(binder_dev_t *b, int32_t vtid, int more_refs) {
    binder_thread_pending_t *slot = binder_pending_slot_locked(b, vtid, more_refs ? 1 : 0);
    if (!slot) return;
    slot->more_refs = more_refs ? 1U : 0U;
    if (slot->count == 0 && !slot->more_refs && !slot->has_deferred_txn &&
        slot->pending_sync_replies == 0) {
        slot->active = 0;
    }
}

static void binder_thread_note_sync_send_locked(binder_dev_t *b, int32_t vtid) {
    binder_thread_pending_t *slot = binder_pending_slot_locked(b, vtid, 1);
    if (slot) slot->pending_sync_replies++;
}

static void binder_thread_note_sync_reply_locked(binder_dev_t *b, int32_t vtid) {
    binder_thread_pending_t *slot = binder_pending_slot_locked(b, vtid, 0);
    if (!slot) return;
    if (slot->pending_sync_replies > 0) slot->pending_sync_replies--;
    if (slot->count == 0 && !slot->more_refs && !slot->has_deferred_txn &&
        slot->pending_sync_replies == 0) {
        slot->active = 0;
    }
}

static int binder_pending_has_deferred_txn_locked(binder_dev_t *b, int32_t vtid) {
    binder_thread_pending_t *slot = binder_pending_slot_locked(b, vtid, 0);
    return (slot && slot->has_deferred_txn) ? 1 : 0;
}

static int binder_pending_set_deferred_txn_locked(binder_dev_t *b, int32_t vtid,
                                                  uint32_t cmd,
                                                  const linux_binder_txn_data_t *td) {
    binder_thread_pending_t *slot = binder_pending_slot_locked(b, vtid, 1);
    if (!slot || slot->has_deferred_txn) return -1;
    slot->has_deferred_txn = 1;
    slot->deferred_txn_cmd = cmd;
    slot->deferred_txn = *td;
    return 0;
}

static int binder_thread_expecting_direct_locked(binder_dev_t *b, int32_t vtid) {
    binder_thread_pending_t *slot = binder_pending_slot_locked(b, vtid, 0);
    return (slot && slot->pending_sync_replies > 0) ? 1 : 0;
}

static int binder_pending_has_refs_locked(binder_dev_t *b, int32_t vtid) {
    binder_thread_pending_t *slot = binder_pending_slot_locked(b, vtid, 0);
    if (!slot || slot->count == 0) return 0;
    for (uint16_t i = 0; i < slot->count; i++) {
        uint16_t idx = (uint16_t)((slot->head + i) % BINDER_PENDING_QUEUE_CAP);
        if (binder_cmd_is_ref_event(slot->items[idx].cmd)) return 1;
    }
    return 0;
}

static void binder_pending_clear_locked(binder_dev_t *b, int32_t vtid,
                                        uint64_t *out_async_token) {
    if (out_async_token) *out_async_token = 0;
    binder_thread_pending_t *slot = binder_pending_slot_locked(b, vtid, 0);
    if (slot) {
        if (slot->has_deferred_txn && slot->deferred_txn.data_ptr != 0)
            binder_ring_free_locked(b, slot->deferred_txn.data_ptr, out_async_token);
        memset(slot, 0, sizeof(*slot));
    }
}

static size_t binder_pending_item_size(uint32_t cmd) {
    if (cmd == BR_INCREFS || cmd == BR_ACQUIRE || cmd == BR_RELEASE || cmd == BR_DECREFS) {
        return 4U + sizeof(linux_binder_ptr_cookie_t);
    }
    if (cmd == BR_DEAD_BINDER || cmd == BR_CLEAR_DEATH_NOTIFICATION_DONE) {
        return 4U + 8U;
    }
    if (cmd == BR_ACQUIRE_RESULT) {
        return 4U + 4U;
    }
    return 4U;
}

static size_t binder_pending_bytes_locked(binder_dev_t *b, int32_t vtid) {
    binder_thread_pending_t *slot = binder_pending_slot_locked(b, vtid, 0);
    if (!slot) return 0;
    size_t total = 0;
    for (uint16_t i = 0; i < slot->count; i++) {
        uint16_t idx = (uint16_t)((slot->head + i) % BINDER_PENDING_QUEUE_CAP);
        total += binder_pending_item_size(slot->items[idx].cmd);
    }
    return total;
}

static int binder_pending_drain_locked(binder_dev_t *b, int32_t vtid, guest_t *g,
                                       uint64_t read_buffer, uint64_t read_size,
                                       uint64_t *rpos) {
    binder_thread_pending_t *slot = binder_pending_slot_locked(b, vtid, 0);
    if (!slot) return 0;
    while (slot->count > 0) {
        binder_pending_item_t it = slot->items[slot->head];
        if (slot->more_refs && !binder_cmd_is_ref_event(it.cmd)) break;
        size_t need = binder_pending_item_size(it.cmd);
        if (*rpos > read_size || read_size - *rpos < need) break;
        if (guest_write(g, read_buffer + *rpos, &it.cmd, 4) < 0) return -LINUX_EFAULT;
        if (need == 4U + sizeof(linux_binder_ptr_cookie_t)) {
            linux_binder_ptr_cookie_t pc = { .ptr = it.arg0, .cookie = it.arg1 };
            if (guest_write(g, read_buffer + *rpos + 4, &pc, sizeof(pc)) < 0) return -LINUX_EFAULT;
        } else if (need == 4U + 8U) {
            if (guest_write(g, read_buffer + *rpos + 4, &it.arg0, 8) < 0) return -LINUX_EFAULT;
        } else if (need == 4U + 4U) {
            int32_t val = (int32_t)it.arg0;
            if (guest_write(g, read_buffer + *rpos + 4, &val, 4) < 0) return -LINUX_EFAULT;
        }
        *rpos += need;
        slot->head = (uint16_t)((slot->head + 1U) % BINDER_PENDING_QUEUE_CAP);
        slot->count--;
    }
    if (slot->count == 0 && !slot->more_refs && slot->has_deferred_txn) {
        size_t need = 4U + sizeof(linux_binder_txn_data_t);
        if (*rpos <= read_size && read_size - *rpos >= need) {
            if (guest_write(g, read_buffer + *rpos, &slot->deferred_txn_cmd, 4) < 0 ||
                guest_write(g, read_buffer + *rpos + 4, &slot->deferred_txn,
                            sizeof(slot->deferred_txn)) < 0)
                return -LINUX_EFAULT;
            *rpos += need;
            slot->has_deferred_txn = 0;
        }
    }
    if (slot->count == 0 && !slot->more_refs && !slot->has_deferred_txn &&
        slot->pending_sync_replies == 0) {
        slot->active = 0;
    }
    return 0;
}

static void binder_recv_buf_free(binder_recv_buf_t *rb) {
    if (!rb) return;
    free(rb->pl);
    free(rb->offs);
    free(rb->sg);
    free(rb);
}

/* Acquire an exclusively owned receive scratch buffer set so threads can drop
 * b->lock across blocking wc_hl_binder_recv_v2() IPC and thread_guest_enter()
 * without racing on shared buffers or copying parcels twice. */
static binder_recv_buf_t *binder_recv_buf_acquire_locked(binder_dev_t *b) {
    if (b->recv_pool) {
        binder_recv_buf_t *rb = b->recv_pool;
        b->recv_pool = rb->next;
        rb->next = NULL;
        if (b->recv_pool_count > 0) b->recv_pool_count--;
        return rb;
    }
    pthread_mutex_unlock(&b->lock);
    binder_recv_buf_t *rb = calloc(1, sizeof(*rb));
    if (rb) {
        rb->pl = calloc(1, BINDER_MAX_PAYLOAD);
        rb->offs = calloc(BINDER_MAX_OFFSETS, sizeof(uint64_t));
        rb->sg = calloc(1, BINDER_MAX_SG_BUF);
        if (!rb->pl || !rb->offs || !rb->sg) {
            binder_recv_buf_free(rb);
            rb = NULL;
        }
    }
    pthread_mutex_lock(&b->lock);
    return rb;
}

static void binder_recv_buf_release_locked(binder_dev_t *b, binder_recv_buf_t *rb) {
    if (!rb) return;
    if (b->recv_pool_count < BINDER_RECV_POOL_MAX) {
        rb->next = b->recv_pool;
        b->recv_pool = rb;
        b->recv_pool_count++;
    } else {
        binder_recv_buf_free(rb);
    }
}

static void binder_close_temp_fds(const int32_t *fds, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (fds[i] >= 0) hl_wc_socket_native_close(fds[i]);
    }
}

static int binder_pack_one_fd(int gfd,
                              int32_t *out_fds, size_t fd_cap, size_t *nfds,
                              int32_t *temp_fds, size_t *ntemp,
                              uint32_t *out_idx,
                              hl_wc_socket_transfers *sock_xfers) {
    hl_fd_ref_t ref;
    if (hl_fd_get_pinned(gfd, &ref) < 0) return -LINUX_EBADF;

    /* Peer-to-peer CrossEventFd expands to 3 raw host fds [backing, read, write]. */
    int efd_fds[3] = { -1, -1, -1 };
    int efd_rc = hl_container_eventfd_export_fds(ref.of, efd_fds);
    if (efd_rc < 0) {
        hl_fd_put(&ref);
        return -LINUX_EBADF;
    }
    if (efd_rc == 1) {
        hl_fd_put(&ref);
        if (*nfds + 3U > fd_cap) {
            hl_wc_socket_native_close(efd_fds[0]);
            hl_wc_socket_native_close(efd_fds[1]);
            hl_wc_socket_native_close(efd_fds[2]);
            return -LINUX_EMFILE;
        }
        *out_idx = (uint32_t)*nfds;
        for (int k = 0; k < 3; k++) {
            out_fds[(*nfds)++] = efd_fds[k];
            temp_fds[(*ntemp)++] = efd_fds[k];
        }
        return 0;
    }

    /* pidfd stays 1 raw host fd (cleanly separated from 3-FD eventfd). */
    int pfd_alias = hl_container_pidfd_send_fd(ref.of);
    int hfd = -1;
    if (pfd_alias >= 0) {
        hfd = pfd_alias;
    } else if (pfd_alias == -1) {
        hl_fd_put(&ref);
        return -LINUX_EBADF;
    } else {
        if (ref.host_fd < 0) {
            hl_fd_put(&ref);
            return -LINUX_EBADF;
        }
        hfd = fcntl(ref.host_fd, F_DUPFD_CLOEXEC, 0);
        if (hfd < 0) {
            hl_fd_put(&ref);
            return linux_errno();
        }
    }

    int state_fd = -1;
    int is_sock = (ref.of && ref.of->kind == FD_SOCKET);
    if (is_sock) {
        errno = 0;
        int watch_fd = hl_wc_socket_state_watch(ref.of);
        if (watch_fd >= 0) {
            state_fd = watch_fd;
        } else if (errno != EINVAL) {
            hl_fd_put(&ref);
            hl_wc_socket_native_close(hfd);
            return -LINUX_EMFILE;
        }
    }

    size_t need = (state_fd >= 0) ? 2U : 1U;
    if (*nfds + need > fd_cap) {
        hl_fd_put(&ref);
        hl_wc_socket_native_close(hfd);
        if (state_fd >= 0) hl_wc_socket_native_close(state_fd);
        return -LINUX_EMFILE;
    }

    if (is_sock && sock_xfers &&
        hl_wc_socket_binder_prepare_send(ref.of, hfd, sock_xfers) < 0) {
        hl_fd_put(&ref);
        hl_wc_socket_native_close(hfd);
        if (state_fd >= 0) hl_wc_socket_native_close(state_fd);
        return -LINUX_EMFILE;
    }
    hl_fd_put(&ref);

    *out_idx = (uint32_t)*nfds;
    out_fds[(*nfds)++] = hfd;
    temp_fds[(*ntemp)++] = hfd;
    if (state_fd >= 0) {
        out_fds[(*nfds)++] = state_fd;
        temp_fds[(*ntemp)++] = state_fd;
    }
    return 0;
}

static int binder_pack_send_objects(guest_t *g, uint8_t *payload, size_t plen,
                                    const uint64_t *offs, size_t noff,
                                    uint8_t **out_sg_buf, size_t *out_sg_len,
                                    int32_t *out_fds, size_t fd_cap, size_t *out_nfds,
                                    int32_t *out_temp_fds, size_t *out_ntemp,
                                    hl_wc_socket_transfers *sock_xfers) {
    *out_sg_buf = NULL;
    *out_sg_len = 0;
    *out_nfds = 0;
    *out_ntemp = 0;
    if (noff == 0) return 0;

    /* Pass 1: validate strictly monotonic non-overlapping offsets and compute 8-byte aligned sg_buf size. */
    size_t sg_total = 0;
    size_t prev_end = 0;
    for (size_t i = 0; i < noff; i++) {
        uint64_t off = offs[i];
        if ((off & 3ULL) != 0 || off > plen || (size_t)off < prev_end || plen - (size_t)off < 4U) {
            return -LINUX_EINVAL;
        }
        uint32_t type = 0;
        memcpy(&type, payload + off, 4);
        size_t obj_size = 0;
        switch (type) {
        case BINDER_TYPE_BINDER:
        case BINDER_TYPE_WEAK_BINDER:
        case BINDER_TYPE_HANDLE:
        case BINDER_TYPE_WEAK_HANDLE:
        case BINDER_TYPE_FD:
            obj_size = 24U;
            break;
        case BINDER_TYPE_FDA:
            obj_size = 32U;
            break;
        case BINDER_TYPE_PTR:
            obj_size = 40U;
            break;
        default:
            return -LINUX_EINVAL;
        }
        if (plen - (size_t)off < obj_size) {
            return -LINUX_EINVAL;
        }
        prev_end = (size_t)off + obj_size;
        if (type == BINDER_TYPE_PTR) {
            uint64_t blen = 0;
            memcpy(&blen, payload + off + 16, 8);
            size_t sg_off = (sg_total + 7U) & ~7ULL;
            if (blen > BINDER_MAX_SG_BUF || sg_off > BINDER_MAX_SG_BUF - (size_t)blen) {
                return -LINUX_EINVAL;
            }
            sg_total = sg_off + (size_t)blen;
        }
    }

    uint8_t *sg_buf = sg_total ? malloc(sg_total) : NULL;
    binder_ptr_span_t *spans = calloc(noff, sizeof(*spans));
    if ((sg_total && !sg_buf) || !spans) {
        free(sg_buf);
        free(spans);
        return -LINUX_ENOMEM;
    }

    /* Pass 2: resolve BINDER_TYPE_FD, pack BINDER_TYPE_PTR, and resolve BINDER_TYPE_FDA. */
    size_t nfds = 0;
    size_t ntemp = 0;
    size_t sg_cursor = 0;
    int err = 0;
    for (size_t i = 0; i < noff; i++) {
        uint64_t off = offs[i];
        uint32_t type = 0;
        memcpy(&type, payload + off, 4);
        if (type == BINDER_TYPE_FD) {
            if (plen - (size_t)off < 24U) {
                err = -LINUX_EINVAL;
                goto fail;
            }
            uint32_t gfd = 0;
            memcpy(&gfd, payload + off + 8, 4);
            uint32_t idx = 0;
            err = binder_pack_one_fd((int)gfd, out_fds, fd_cap, &nfds,
                                     out_temp_fds, &ntemp, &idx, sock_xfers);
            if (err < 0) goto fail;
            memcpy(payload + off + 8, &idx, 4);
        } else if (type == BINDER_TYPE_PTR) {
            uint32_t bflags = 0;
            uint64_t buf_gva = 0, blen = 0, parent = 0, parent_off = 0;
            memcpy(&bflags, payload + off + 4, 4);
            memcpy(&buf_gva, payload + off + 8, 8);
            memcpy(&blen, payload + off + 16, 8);
            memcpy(&parent, payload + off + 24, 8);
            memcpy(&parent_off, payload + off + 32, 8);

            size_t sg_off = (sg_cursor + 7U) & ~7ULL;
            if (blen > sg_total || sg_off > sg_total - (size_t)blen || (blen > 0 && !sg_buf)) {
                err = -LINUX_EINVAL;
                goto fail;
            }
            if (sg_off > sg_cursor && sg_buf) {
                memset(sg_buf + sg_cursor, 0, sg_off - sg_cursor);
            }
            if (blen > 0) {
                if (guest_read(g, buf_gva, sg_buf + sg_off, blen) < 0) {
                    err = -LINUX_EFAULT;
                    goto fail;
                }
            }
            if ((bflags & BINDER_BUFFER_FLAG_HAS_PARENT) != 0) {
                if (parent >= i || !spans[parent].valid ||
                    parent_off > spans[parent].len ||
                    spans[parent].len - (size_t)parent_off < 8U) {
                    err = -LINUX_EINVAL;
                    goto fail;
                }
            }
            spans[i].sg_off = sg_off;
            spans[i].len = (size_t)blen;
            spans[i].valid = 1;
            sg_cursor = sg_off + (size_t)blen;
        } else if (type == BINDER_TYPE_FDA) {
            if (plen - (size_t)off < 32U) {
                err = -LINUX_EINVAL;
                goto fail;
            }
            uint64_t num_fds = 0, parent = 0, parent_off = 0;
            memcpy(&num_fds, payload + off + 8, 8);
            memcpy(&parent, payload + off + 16, 8);
            memcpy(&parent_off, payload + off + 24, 8);
            if (parent >= i || !spans[parent].valid) {
                err = -LINUX_EINVAL;
                goto fail;
            }
            if (num_fds > fd_cap - nfds) {
                err = -LINUX_EMFILE;
                goto fail;
            }
            size_t fd_bytes = (size_t)num_fds * 4U;
            if (parent_off > spans[parent].len || spans[parent].len - (size_t)parent_off < fd_bytes ||
                (num_fds > 0 && !sg_buf)) {
                err = -LINUX_EINVAL;
                goto fail;
            }
            for (size_t k = 0; k < (size_t)num_fds; k++) {
                size_t slot = spans[parent].sg_off + (size_t)parent_off + k * 4U;
                int32_t gfd = -1;
                memcpy(&gfd, sg_buf + slot, 4);
                uint32_t idx = 0;
                err = binder_pack_one_fd((int)gfd, out_fds, fd_cap, &nfds,
                                         out_temp_fds, &ntemp, &idx, sock_xfers);
                if (err < 0) goto fail;
                memcpy(sg_buf + slot, &idx, 4);
            }
        }
    }

    free(spans);
    *out_sg_buf = sg_buf;
    *out_sg_len = sg_total;
    *out_nfds = nfds;
    *out_ntemp = ntemp;
    return 0;

fail:
    hl_wc_socket_transfer_end(sock_xfers);
    binder_close_temp_fds(out_temp_fds, ntemp);
    free(sg_buf);
    free(spans);
    return err;
}

typedef struct {
    pid_t host_pid;
    int kq;
    int wakeup_fd;
} binder_tls_kq_t;

static pthread_once_t binder_tls_kq_once = PTHREAD_ONCE_INIT;
static pthread_key_t binder_tls_kq_key;

static void binder_tls_kq_destroy(void *arg) {
    binder_tls_kq_t *slot = arg;
    if (!slot) return;
    if (slot->host_pid == getpid() && slot->kq >= 0) {
        close(slot->kq);
    }
    free(slot);
}

static void binder_tls_kq_key_init(void) {
    (void)pthread_key_create(&binder_tls_kq_key, binder_tls_kq_destroy);
}

static int binder_get_thread_wait_kq(void) {
    (void)pthread_once(&binder_tls_kq_once, binder_tls_kq_key_init);
    pid_t pid = getpid();
    int wpipe = wakeup_pipe_rd;
    binder_tls_kq_t *slot = pthread_getspecific(binder_tls_kq_key);
    if (slot && slot->host_pid == pid && slot->wakeup_fd == wpipe && slot->kq >= 0) {
        return slot->kq;
    }
    int kq = kqueue();
    if (kq < 0) return -1;
    (void)fcntl(kq, F_SETFD, FD_CLOEXEC);
    struct kevent evs[2];
    int nev = 0;
    EV_SET(&evs[nev++], 1, EVFILT_USER, EV_ADD | EV_CLEAR, 0, 0, NULL);
    if (wpipe >= 0) {
        EV_SET(&evs[nev++], (uintptr_t)wpipe, EVFILT_READ, EV_ADD | EV_CLEAR, 0, 0, NULL);
    }
    if (kevent(kq, evs, nev, NULL, 0, NULL) < 0) {
        close(kq);
        return -1;
    }
    if (!slot) {
        slot = calloc(1, sizeof(*slot));
        if (!slot) {
            close(kq);
            return -1;
        }
        slot->kq = -1;
        (void)pthread_setspecific(binder_tls_kq_key, slot);
    } else if (slot->host_pid == pid && slot->kq >= 0) {
        close(slot->kq);
    }
    slot->host_pid = pid;
    slot->kq = kq;
    slot->wakeup_fd = wpipe;
    return kq;
}

static void binder_waiter_link_locked(binder_dev_t *b, binder_waiter_t *w) {
    w->prev = NULL;
    w->next = NULL;
    if (!b->waiters_head) {
        b->waiters_head = w;
        b->waiters_tail = w;
        return;
    }
    if (w->expecting_direct) {
        w->next = b->waiters_head;
        b->waiters_head->prev = w;
        b->waiters_head = w;
    } else {
        w->prev = b->waiters_tail;
        b->waiters_tail->next = w;
        b->waiters_tail = w;
    }
}

static void binder_waiter_unlink_locked(binder_dev_t *b, binder_waiter_t *w) {
    if (w->prev) {
        w->prev->next = w->next;
    } else if (b->waiters_head == w) {
        b->waiters_head = w->next;
    }
    if (w->next) {
        w->next->prev = w->prev;
    } else if (b->waiters_tail == w) {
        b->waiters_tail = w->prev;
    }
    w->prev = NULL;
    w->next = NULL;
}

static void binder_waiter_trigger_locked(binder_waiter_t *w) {
    if (!w || w->woken) return;
    w->woken = 1;
    struct kevent trig;
    EV_SET(&trig, 1, EVFILT_USER, 0, NOTE_TRIGGER, 0, NULL);
    (void)kevent(w->kq, &trig, 1, NULL, 0, NULL);
}

static int binder_should_interrupt(void) {
    return atomic_load(&exit_group_requested) ||
           thread_seccomp_terminated() ||
           signal_wait_interrupt_pending();
}

static void binder_wake_next_waiter_locked(binder_dev_t *b, int need_work_check) {
    if (need_work_check && b->wake_gen > b->drained_gen) {
        for (binder_waiter_t *w = b->waiters_head; w; w = w->next) {
            if (w->woken && w->tried_gen < b->wake_gen) {
                return;
            }
        }
        for (binder_waiter_t *w = b->waiters_head; w; w = w->next) {
            if (!w->woken && w->tried_gen < b->wake_gen) {
                binder_waiter_trigger_locked(w);
                return;
            }
        }
    }
    if (!b->poller_active) {
        for (binder_waiter_t *w = b->waiters_head; w; w = w->next) {
            if (w->woken) return;
        }
        if (b->waiters_head) {
            binder_waiter_trigger_locked(b->waiters_head);
        }
    }
}

#define BINDER_REF_BATCH_CAP 32

typedef struct {
    uint32_t handle;
    int32_t strong_delta;
    int32_t weak_delta;
} binder_ref_batch_entry_t;

static void binder_ref_batch_flush_locked(binder_dev_t *b,
                                          uint8_t domain,
                                          uint64_t client_id,
                                          int32_t vpid,
                                          binder_ref_batch_entry_t *batch,
                                          size_t *nbatch) {
    if (*nbatch == 0) return;
    binder_ref_batch_entry_t local[BINDER_REF_BATCH_CAP];
    size_t n = *nbatch;
    memcpy(local, batch, n * sizeof(local[0]));
    *nbatch = 0;
    pthread_mutex_unlock(&b->lock);
    for (size_t i = 0; i < n; i++) {
        if (local[i].handle != 0 &&
            (local[i].strong_delta != 0 || local[i].weak_delta != 0)) {
            (void)wc_hl_binder_handle_ref(domain, client_id, vpid,
                local[i].handle, local[i].strong_delta, local[i].weak_delta);
        }
    }
    pthread_mutex_lock(&b->lock);
}

static void binder_ref_batch_add_locked(binder_dev_t *b,
                                        uint8_t domain,
                                        uint64_t client_id,
                                        int32_t vpid,
                                        binder_ref_batch_entry_t *batch,
                                        size_t *nbatch,
                                        uint32_t handle,
                                        int32_t strong_delta,
                                        int32_t weak_delta) {
    if (handle == 0 || (strong_delta == 0 && weak_delta == 0)) return;
    for (size_t i = 0; i < *nbatch; i++) {
        if (batch[i].handle == handle) {
            batch[i].strong_delta += strong_delta;
            batch[i].weak_delta += weak_delta;
            return;
        }
    }
    if (*nbatch >= BINDER_REF_BATCH_CAP) {
        binder_ref_batch_flush_locked(b, domain, client_id, vpid, batch, nbatch);
    }
    batch[*nbatch].handle = handle;
    batch[*nbatch].strong_delta = strong_delta;
    batch[*nbatch].weak_delta = weak_delta;
    (*nbatch)++;
}

static int64_t binder_ioctl(hl_open_file_t *of, int host_fd, guest_t *g, uint64_t cmd, uint64_t arg) {
    (void)host_fd;
    binder_dev_t *b = of->state;
    if (!b || b->client_id == 0 || b->vpid != g_vpid) return -LINUX_EBADF;
    uint32_t c = (uint32_t)cmd;
    int32_t vtid = hl_container_vtid();

    if (c == BINDER_VERSION) {
        int32_t ver = BINDER_CURRENT_PROTOCOL_VERSION;
        if (guest_write(g, arg, &ver, sizeof(ver)) < 0) return -LINUX_EFAULT;
        return 0;
    }
    if (c == BINDER_SET_MAX_THREADS) {
        uint32_t max_t = 15;
        if (guest_read(g, arg, &max_t, sizeof(max_t)) < 0) return -LINUX_EFAULT;
        int32_t rc = wc_hl_binder_set_max_threads_v2(b->domain, b->client_id, b->vpid, max_t);
        return (rc < 0) ? host_err_to_linux(rc) : 0;
    }
    if (c == BINDER_SET_CONTEXT_MGR || c == BINDER_SET_CONTEXT_MGR_EXT) {
        int32_t rc = wc_hl_binder_set_context_mgr_v2(b->domain, b->client_id, b->vpid);
        return (rc < 0) ? host_err_to_linux(rc) : 0;
    }
    if (c == BINDER_THREAD_EXIT) {
        (void)wc_hl_binder_looper(b->domain, b->client_id, b->vpid, vtid, WC_HL_BINDER_LOOPER_THREAD_EXIT);
        uint64_t deferred_tok = 0;
        uint64_t retry_toks[BINDER_RETRY_QUEUE_CAP];
        size_t nretry_toks = 0;
        pthread_mutex_lock(&b->lock);
        binder_pending_clear_locked(b, vtid, &deferred_tok);
        binder_retry_drop_vtid_locked(b, vtid, retry_toks, BINDER_RETRY_QUEUE_CAP, &nretry_toks);
        pthread_mutex_unlock(&b->lock);
        if (deferred_tok != 0) {
            (void)wc_hl_binder_async_done(b->domain, b->client_id, deferred_tok);
        }
        for (size_t i = 0; i < nretry_toks; i++) {
            (void)wc_hl_binder_async_done(b->domain, b->client_id, retry_toks[i]);
        }
        return 0;
    }
    if (c == BINDER_SET_IDLE_TIMEOUT || c == BINDER_SET_IDLE_PRIORITY ||
        c == BINDER_ENABLE_ONEWAY_SPAM_DETECTION || c == BINDER_FREEZE) {
        return 0;
    }
    if (c == BINDER_GET_NODE_DEBUG_INFO || c == BINDER_GET_NODE_INFO_FOR_REF) {
        uint8_t zeros[24];
        memset(zeros, 0, sizeof(zeros));
        if (guest_write(g, arg, zeros, sizeof(zeros)) < 0) return -LINUX_EFAULT;
        return 0;
    }
    if (c == BINDER_GET_FROZEN_INFO || c == BINDER_GET_EXTENDED_ERROR) {
        uint8_t zeros[12];
        memset(zeros, 0, sizeof(zeros));
        if (guest_write(g, arg, zeros, sizeof(zeros)) < 0) return -LINUX_EFAULT;
        return 0;
    }
    if (c != BINDER_WRITE_READ) return -LINUX_ENOTTY;
    hl_wc_socket_reap_inflight();

    linux_binder_write_read_t bwr;
    if (guest_read(g, arg, &bwr, sizeof(bwr)) < 0) return -LINUX_EFAULT;
    if (bwr.write_consumed > bwr.write_size || bwr.read_consumed > bwr.read_size) {
        return -LINUX_EINVAL;
    }
    uint32_t sender_uid = hl_container_sender_uid();
    uint64_t orig_wpos = bwr.write_consumed;
    uint64_t orig_rpos = bwr.read_consumed;
    /* Immutable device identity fields; safe to use after releasing b->lock
     * around blocking Unix socket IPC to wc-hl-manager. */
    uint8_t domain = b->domain;
    uint64_t client_id = b->client_id;
    int32_t vpid = b->vpid;

    pthread_mutex_lock(&b->lock);

    /* 1. Process write commands from guest. */
    uint64_t wpos = bwr.write_consumed;
    binder_ref_batch_entry_t ref_batch[BINDER_REF_BATCH_CAP];
    size_t nref_batch = 0;
    while (bwr.write_size - wpos >= 4U) {
        uint32_t bcmd = 0;
        if (guest_read(g, bwr.write_buffer + wpos, &bcmd, 4) < 0) {
            binder_ref_batch_flush_locked(b, domain, client_id, vpid, ref_batch, &nref_batch);
            pthread_mutex_unlock(&b->lock);
            return -LINUX_EFAULT;
        }
        wpos += 4;
        if (bcmd == BC_TRANSACTION || bcmd == BC_REPLY ||
            bcmd == BC_TRANSACTION_SG || bcmd == BC_REPLY_SG) {
            binder_ref_batch_flush_locked(b, domain, client_id, vpid, ref_batch, &nref_batch);
            int is_reply = (bcmd == BC_REPLY || bcmd == BC_REPLY_SG);
            int is_sg = (bcmd == BC_TRANSACTION_SG || bcmd == BC_REPLY_SG);
            size_t cmd_sz = is_sg ? sizeof(linux_binder_txn_data_sg_t) : sizeof(linux_binder_txn_data_t);
            if (bwr.write_size - wpos < cmd_sz) {
                wpos -= 4;
                break;
            }
            linux_binder_txn_data_sg_t tdsg;
            memset(&tdsg, 0, sizeof(tdsg));
            if (guest_read(g, bwr.write_buffer + wpos, &tdsg, cmd_sz) < 0) {
                pthread_mutex_unlock(&b->lock);
                return -LINUX_EFAULT;
            }
            wpos += cmd_sz;
            const linux_binder_txn_data_t *td = &tdsg.txn;
            if (td->data_size > BINDER_MAX_PAYLOAD ||
                td->offsets_size > (uint64_t)BINDER_MAX_OFFSETS * 8ULL ||
                (td->offsets_size % 8ULL) != 0 ||
                (is_sg && tdsg.buffers_size > BINDER_MAX_SG_BUF)) {
                /* Keep wpos advanced so bwr.write_consumed consumes this command
                 * from libbinder's mOut, and deliver BR_FAILED_REPLY so
                 * IPCThreadState converts it cleanly (e.g. TransactionTooLargeException). */
                binder_pending_push_locked(b, vtid, BR_FAILED_REPLY, 0, 0);
                continue;
            }
            /* Release b->lock across payload copying, fd packing, and blocking
             * Unix socket IPC so concurrent threads in the same Android process
             * are not serialized on b->lock during manager round trips. */
            pthread_mutex_unlock(&b->lock);
            uint8_t *pl = td->data_size ? malloc((size_t)td->data_size) : NULL;
            size_t noff = (size_t)(td->offsets_size / 8ULL);
            uint64_t *offs = noff ? malloc(noff * sizeof(uint64_t)) : NULL;
            if ((td->data_size && !pl) || (noff && !offs)) {
                free(pl); free(offs);
                return -LINUX_ENOMEM;
            }
            if (td->data_size && guest_read(g, td->data_ptr, pl, td->data_size) < 0) {
                free(pl); free(offs);
                return -LINUX_EFAULT;
            }
            if (noff && guest_read(g, td->offsets_ptr, offs, td->offsets_size) < 0) {
                free(pl); free(offs);
                return -LINUX_EFAULT;
            }
            uint8_t *sg_buf = NULL;
            size_t sg_len = 0;
            int32_t send_fds[WC_HL_BINDER_MAX_FDS];
            int32_t temp_fds[WC_HL_BINDER_MAX_FDS];
            size_t nfds = 0;
            size_t ntemp = 0;
            hl_wc_socket_transfers sock_xfers = {0};
            int pack_err = binder_pack_send_objects(g, pl, (size_t)td->data_size, offs, noff,
                &sg_buf, &sg_len, send_fds, WC_HL_BINDER_MAX_FDS, &nfds, temp_fds, &ntemp,
                &sock_xfers);
            if (pack_err < 0) {
                hl_wc_socket_transfer_end(&sock_xfers);
                free(pl); free(offs);
                /* Keep wpos advanced so mOut is consumed and reply with BR_FAILED_REPLY. */
                pthread_mutex_lock(&b->lock);
                binder_pending_push_locked(b, vtid, BR_FAILED_REPLY, 0, 0);
                continue;
            }
            int32_t rc;
            if (!is_reply) {
                rc = wc_hl_binder_transact_v2(domain, client_id, vpid, vtid, sender_uid,
                    (uint32_t)td->target, td->code, td->flags,
                    pl, (size_t)td->data_size, offs, noff, sg_buf, sg_len, send_fds, nfds);
            } else {
                rc = wc_hl_binder_reply_v2(domain, client_id, vpid, vtid, sender_uid,
                    td->code, td->flags,
                    pl, (size_t)td->data_size, offs, noff, sg_buf, sg_len, send_fds, nfds);
            }
            if (rc >= 0) {
                hl_wc_socket_transfer_commit(&sock_xfers);
            }
            hl_wc_socket_transfer_end(&sock_xfers);
            binder_close_temp_fds(temp_fds, ntemp);
            free(pl); free(offs); free(sg_buf);
            pthread_mutex_lock(&b->lock);
            if (rc >= 0) {
                if (!is_reply && (td->flags & BINDER_TF_ONE_WAY) == 0) {
                    binder_thread_note_sync_send_locked(b, vtid);
                }
                binder_pending_push_locked(b, vtid, BR_TRANSACTION_COMPLETE, 0, 0);
            } else if (rc == -ENOENT || rc == -EBADF || rc == -ESRCH || rc == -EPIPE) {
                binder_pending_push_locked(b, vtid, BR_DEAD_REPLY, 0, 0);
            } else {
                binder_pending_push_locked(b, vtid, BR_FAILED_REPLY, 0, 0);
            }
        } else if (bcmd == BC_FREE_BUFFER) {
            if (bwr.write_size - wpos < 8U) { wpos -= 4; break; }
            uint64_t buf_ptr = 0;
            if (guest_read(g, bwr.write_buffer + wpos, &buf_ptr, 8) < 0) {
                binder_ref_batch_flush_locked(b, domain, client_id, vpid, ref_batch, &nref_batch);
                pthread_mutex_unlock(&b->lock);
                return -LINUX_EFAULT;
            }
            wpos += 8;
            uint64_t freed_async_token = 0;
            binder_ring_free_locked(b, buf_ptr, &freed_async_token);
            if (b->retry_head) {
                b->wake_gen++;
                binder_wake_next_waiter_locked(b, 1);
            }
            if (freed_async_token != 0) {
                pthread_mutex_unlock(&b->lock);
                (void)wc_hl_binder_async_done(domain, client_id, freed_async_token);
                pthread_mutex_lock(&b->lock);
            }
        } else if (bcmd == BC_INCREFS || bcmd == BC_ACQUIRE ||
                   bcmd == BC_RELEASE || bcmd == BC_DECREFS) {
            if (bwr.write_size - wpos < 4U) { wpos -= 4; break; }
            uint32_t target_handle = 0;
            if (guest_read(g, bwr.write_buffer + wpos, &target_handle, 4) < 0) {
                binder_ref_batch_flush_locked(b, domain, client_id, vpid, ref_batch, &nref_batch);
                pthread_mutex_unlock(&b->lock);
                return -LINUX_EFAULT;
            }
            wpos += 4;
            int32_t ds = (bcmd == BC_ACQUIRE) ? 1 : ((bcmd == BC_RELEASE) ? -1 : 0);
            int32_t dw = (bcmd == BC_INCREFS) ? 1 : ((bcmd == BC_DECREFS) ? -1 : 0);
            binder_ref_batch_add_locked(b, domain, client_id, vpid,
                ref_batch, &nref_batch, target_handle, ds, dw);
        } else if (bcmd == BC_ACQUIRE_RESULT) {
            if (bwr.write_size - wpos < 4U) { wpos -= 4; break; }
            wpos += 4;
        } else if (bcmd == BC_ATTEMPT_ACQUIRE) {
            if (bwr.write_size - wpos < 8U) { wpos -= 4; break; }
            struct { int32_t prio; uint32_t desc; } pd = {0, 0};
            if (guest_read(g, bwr.write_buffer + wpos, &pd, sizeof(pd)) < 0) {
                binder_ref_batch_flush_locked(b, domain, client_id, vpid, ref_batch, &nref_batch);
                pthread_mutex_unlock(&b->lock);
                return -LINUX_EFAULT;
            }
            wpos += 8;
            binder_ref_batch_add_locked(b, domain, client_id, vpid,
                ref_batch, &nref_batch, pd.desc, 1, 0);
            binder_pending_push_locked(b, vtid, BR_ACQUIRE_RESULT, 1, 0);
        } else if (bcmd == BC_DEAD_BINDER_DONE ||
                   bcmd == BC_FREEZE_NOTIFICATION_DONE) {
            if (bwr.write_size - wpos < 8U) { wpos -= 4; break; }
            wpos += 8;
        } else if (bcmd == BC_INCREFS_DONE || bcmd == BC_ACQUIRE_DONE) {
            if (bwr.write_size - wpos < 16U) { wpos -= 4; break; }
            wpos += 16;
        } else if (bcmd == BC_REGISTER_LOOPER) {
            pthread_mutex_unlock(&b->lock);
            (void)wc_hl_binder_looper(domain, client_id, vpid, vtid, WC_HL_BINDER_LOOPER_REGISTER);
            pthread_mutex_lock(&b->lock);
        } else if (bcmd == BC_ENTER_LOOPER) {
            pthread_mutex_unlock(&b->lock);
            (void)wc_hl_binder_looper(domain, client_id, vpid, vtid, WC_HL_BINDER_LOOPER_ENTER);
            pthread_mutex_lock(&b->lock);
        } else if (bcmd == BC_EXIT_LOOPER) {
            pthread_mutex_unlock(&b->lock);
            (void)wc_hl_binder_looper(domain, client_id, vpid, vtid, WC_HL_BINDER_LOOPER_EXIT);
            pthread_mutex_lock(&b->lock);
        } else if (bcmd == BC_REQUEST_DEATH_NOTIFICATION || bcmd == BC_CLEAR_DEATH_NOTIFICATION) {
            binder_ref_batch_flush_locked(b, domain, client_id, vpid, ref_batch, &nref_batch);
            if (bwr.write_size - wpos < sizeof(linux_binder_handle_cookie_t)) { wpos -= 4; break; }
            linux_binder_handle_cookie_t hc;
            if (guest_read(g, bwr.write_buffer + wpos, &hc, sizeof(hc)) < 0) {
                pthread_mutex_unlock(&b->lock);
                return -LINUX_EFAULT;
            }
            wpos += sizeof(hc);
            if (bcmd == BC_REQUEST_DEATH_NOTIFICATION) {
                pthread_mutex_unlock(&b->lock);
                (void)wc_hl_binder_request_death(domain, client_id, vpid, hc.handle, hc.cookie);
                pthread_mutex_lock(&b->lock);
            } else {
                pthread_mutex_unlock(&b->lock);
                int32_t drc = wc_hl_binder_clear_death(domain, client_id, vpid, hc.handle, hc.cookie);
                pthread_mutex_lock(&b->lock);
                if (drc >= 0) {
                    binder_pending_push_locked(b, vtid, BR_CLEAR_DEATH_NOTIFICATION_DONE, hc.cookie, 0);
                }
            }
        } else if (bcmd == BC_REQUEST_FREEZE_NOTIFICATION || bcmd == BC_CLEAR_FREEZE_NOTIFICATION) {
            if (bwr.write_size - wpos < sizeof(linux_binder_handle_cookie_t)) { wpos -= 4; break; }
            wpos += sizeof(linux_binder_handle_cookie_t);
        } else {
            wpos -= 4;
            break;
        }
    }
    binder_ref_batch_flush_locked(b, domain, client_id, vpid, ref_batch, &nref_batch);
    bwr.write_consumed = wpos;

    /* 2 & 3. Receive incoming message / ref events from Binder v2 broker.
     * IMPORTANT (Linux binder semantics): BR_INCREFS / BR_ACQUIRE for any
     * newly exported BINDER_TYPE_BINDER objects MUST be delivered to the
     * sender BEFORE BR_TRANSACTION_COMPLETE; otherwise libhwbinder/libbinder's
     * waitForResponse() returns on BR_TRANSACTION_COMPLETE and destroys the
     * caller's temporary sp<T> before BR_ACQUIRE runs (UAF/SIGSEGV on mRefs). */
    uint64_t rpos = bwr.read_consumed;
    size_t pending_bytes = binder_pending_bytes_locked(b, vtid);
    int has_pending_refs = binder_pending_has_refs_locked(b, vtid);
    int has_deferred_txn = binder_pending_has_deferred_txn_locked(b, vtid);
    int pending_drained = 0;
    int interrupted = 0;
    int recv_err = 0;
    const size_t min_read_need = 4U + sizeof(linux_binder_txn_data_t);
    if (!has_pending_refs && !has_deferred_txn &&
        bwr.read_size - rpos >= min_read_need &&
        bwr.read_size - rpos - min_read_need >= pending_bytes) {
        binder_recv_buf_t *rbuf = binder_recv_buf_acquire_locked(b);
        if (!rbuf) {
            pthread_mutex_unlock(&b->lock);
            return -LINUX_ENOMEM;
        }
        wc_hl_binder_msg_v2 meta;
        memset(&meta, 0, sizeof(meta));
        uint64_t async_token = 0;
        int32_t recv_fds[WC_HL_BINDER_MAX_FDS];
        wc_hl_binder_ref_event ref_events[BINDER_MAX_REF_EVENTS];
        uint8_t *use_pl = rbuf->pl;
        uint64_t *use_offs = rbuf->offs;
        uint8_t *use_sg = rbuf->sg;
        uint64_t init_check_gen = b->wake_gen;
        int expecting_direct_init = binder_thread_expecting_direct_locked(b, vtid);
        binder_retry_item_t *retry_it = binder_retry_pop_locked(b, vtid, !expecting_direct_init);
        int32_t got = 0;
        if (retry_it) {
            meta = retry_it->meta;
            async_token = retry_it->async_token;
            use_pl = retry_it->pl;
            use_offs = retry_it->offs;
            use_sg = retry_it->sg;
            for (size_t i = 0; i < retry_it->nfds; i++) {
                recv_fds[i] = retry_it->recv_fds[i];
            }
            meta.fds_count = retry_it->nfds;
            meta.ref_events_count = 0;
            retry_it->nfds = 0;
            got = 1;
        } else {
            pthread_mutex_unlock(&b->lock);
            got = wc_hl_binder_recv_v2_ex(domain, client_id, vpid, vtid, &meta,
                &async_token,
                rbuf->pl, BINDER_MAX_PAYLOAD,
                rbuf->offs, BINDER_MAX_OFFSETS,
                rbuf->sg, BINDER_MAX_SG_BUF,
                recv_fds, WC_HL_BINDER_MAX_FDS,
                ref_events, BINDER_MAX_REF_EVENTS);
            pthread_mutex_lock(&b->lock);
        }

        if (got == 1) {
            if (meta.payload_len > BINDER_MAX_PAYLOAD) meta.payload_len = BINDER_MAX_PAYLOAD;
            if (meta.offsets_count > BINDER_MAX_OFFSETS) meta.offsets_count = BINDER_MAX_OFFSETS;
            if (meta.sg_len > BINDER_MAX_SG_BUF) meta.sg_len = BINDER_MAX_SG_BUF;
            if (!retry_it && !meta.has_more && init_check_gen > b->drained_gen) {
                b->drained_gen = init_check_gen;
            }
        }

        if (got == 0 && pending_bytes == 0 && rpos == orig_rpos &&
            ((atomic_load(&of->status_flags) & LINUX_O_NONBLOCK) == 0)) {
            int wkq = b->wake_kq;
            int my_kq = (wkq >= 0) ? binder_get_thread_wait_kq() : -1;
            uint64_t initial_gen = init_check_gen;
            int expecting_direct = expecting_direct_init;

            /* Leave guest mode ONCE across the entire blocking wait so chained
             * or spurious wakes never unpark/repark a vCPU mid-wait. */
            pthread_mutex_unlock(&b->lock);
            thread_guest_leave();
            pthread_mutex_lock(&b->lock);

            if (wkq >= 0 && my_kq >= 0) {
                binder_waiter_t waiter;
                memset(&waiter, 0, sizeof(waiter));
                waiter.vtid = vtid;
                waiter.kq = my_kq;
                waiter.expecting_direct = expecting_direct;
                waiter.tried_gen = initial_gen;

                while (got == 0 && !binder_should_interrupt()) {
                    retry_it = binder_retry_pop_locked(b, vtid, !expecting_direct);
                    if (retry_it) {
                        meta = retry_it->meta;
                        async_token = retry_it->async_token;
                        use_pl = retry_it->pl;
                        use_offs = retry_it->offs;
                        use_sg = retry_it->sg;
                        for (size_t i = 0; i < retry_it->nfds; i++) {
                            recv_fds[i] = retry_it->recv_fds[i];
                        }
                        meta.fds_count = retry_it->nfds;
                        meta.ref_events_count = 0;
                        retry_it->nfds = 0;
                        got = 1;
                        binder_wake_next_waiter_locked(b, b->retry_head ? 1 : 0);
                        break;
                    }
                    if (waiter.tried_gen < b->wake_gen && b->wake_gen > b->drained_gen) {
                        uint64_t check_gen = b->wake_gen;
                        pthread_mutex_unlock(&b->lock);
                        got = wc_hl_binder_recv_v2_ex(domain, client_id, vpid, vtid, &meta,
                            &async_token,
                            rbuf->pl, BINDER_MAX_PAYLOAD,
                            rbuf->offs, BINDER_MAX_OFFSETS,
                            rbuf->sg, BINDER_MAX_SG_BUF,
                            recv_fds, WC_HL_BINDER_MAX_FDS,
                            ref_events, BINDER_MAX_REF_EVENTS);
                        pthread_mutex_lock(&b->lock);
                        waiter.tried_gen = check_gen;
                        if (got == 1) {
                            if (!meta.has_more && check_gen > b->drained_gen) {
                                b->drained_gen = check_gen;
                            }
                            binder_wake_next_waiter_locked(b, meta.has_more ? 1 : 0);
                            break;
                        }
                        if (got < 0) {
                            binder_wake_next_waiter_locked(b, 1);
                            break;
                        }
                        binder_wake_next_waiter_locked(b, 1);
                        continue;
                    }

                    if (!b->poller_active) {
                        b->poller_active = 1;
                        pthread_mutex_unlock(&b->lock);
                        int vcpu_holder = 0;
                        if (wakeup_pipe_rd >= 0 && thread_holds_vcpu()) {
                            wakeup_pipe_vcpu_holder_enter();
                            vcpu_holder = 1;
                            if (thread_has_vcpu_waiters()) {
                                thread_guest_leave();
                                if (!thread_holds_vcpu()) {
                                    wakeup_pipe_vcpu_holder_leave();
                                    vcpu_holder = 0;
                                }
                            }
                        }
                        struct kevent kev;
                        int kr = kevent(wkq, NULL, 0, &kev, 1, NULL);
                        int kerr = (kr < 0) ? errno : 0;
                        if (vcpu_holder) {
                            wakeup_pipe_vcpu_holder_leave();
                        }
                        pthread_mutex_lock(&b->lock);
                        b->poller_active = 0;

                        if (kr < 0) {
                            if (kerr == EINTR && !binder_should_interrupt()) {
                                pthread_mutex_unlock(&b->lock);
                                thread_guest_leave();
                                pthread_mutex_lock(&b->lock);
                                continue;
                            }
                            if (kerr == EINTR) interrupted = 1;
                            binder_wake_next_waiter_locked(b, 0);
                            break;
                        }
                        if (kr > 0) {
                            if (wakeup_pipe_rd >= 0 && kev.filter == EVFILT_READ &&
                                kev.ident == (uintptr_t)wakeup_pipe_rd) {
                                if (!atomic_load(&exit_group_requested)) {
                                    uint8_t drain;
                                    (void)read(wakeup_pipe_rd, &drain, 1);
                                }
                                if (binder_should_interrupt()) {
                                    interrupted = 1;
                                    binder_wake_next_waiter_locked(b, 0);
                                    break;
                                }
                                /* Internal vcpu_waiters park nudge from thread_vcpu_slot_acquire:
                                 * retire our idle vCPU if still live and keep waiting without -EINTR. */
                                pthread_mutex_unlock(&b->lock);
                                thread_guest_leave();
                                pthread_mutex_lock(&b->lock);
                                continue;
                            }
                            if (kev.filter == EVFILT_READ && kev.ident == (uintptr_t)b->wake_fd) {
                                if ((kev.flags & EV_EOF) != 0 && kev.data == 0) {
                                    binder_wake_next_waiter_locked(b, 0);
                                    break;
                                }
                                b->wake_gen++;
                                continue;
                            }
                        }
                    } else {
                        waiter.woken = 0;
                        binder_waiter_link_locked(b, &waiter);
                        pthread_mutex_unlock(&b->lock);
                        int vcpu_holder = 0;
                        if (wakeup_pipe_rd >= 0 && thread_holds_vcpu()) {
                            wakeup_pipe_vcpu_holder_enter();
                            vcpu_holder = 1;
                            if (thread_has_vcpu_waiters()) {
                                thread_guest_leave();
                                if (!thread_holds_vcpu()) {
                                    wakeup_pipe_vcpu_holder_leave();
                                    vcpu_holder = 0;
                                }
                            }
                        }
                        struct kevent kev;
                        int kr = kevent(my_kq, NULL, 0, &kev, 1, NULL);
                        int kerr = (kr < 0) ? errno : 0;
                        if (vcpu_holder) {
                            wakeup_pipe_vcpu_holder_leave();
                        }
                        pthread_mutex_lock(&b->lock);
                        int was_woken = waiter.woken;
                        binder_waiter_unlink_locked(b, &waiter);

                        if (kr < 0) {
                            if (kerr == EINTR && !binder_should_interrupt()) {
                                pthread_mutex_unlock(&b->lock);
                                thread_guest_leave();
                                pthread_mutex_lock(&b->lock);
                                continue;
                            }
                            if (kerr == EINTR) interrupted = 1;
                            binder_wake_next_waiter_locked(b, was_woken);
                            break;
                        }
                        if (kr > 0 && wakeup_pipe_rd >= 0 && kev.filter == EVFILT_READ &&
                            kev.ident == (uintptr_t)wakeup_pipe_rd) {
                            if (!atomic_load(&exit_group_requested)) {
                                uint8_t drain;
                                (void)read(wakeup_pipe_rd, &drain, 1);
                            }
                            if (binder_should_interrupt()) {
                                interrupted = 1;
                                binder_wake_next_waiter_locked(b, was_woken);
                                break;
                            }
                            /* Internal vcpu_waiters park nudge: retire idle vCPU and keep waiting. */
                            pthread_mutex_unlock(&b->lock);
                            thread_guest_leave();
                            pthread_mutex_lock(&b->lock);
                            continue;
                        }
                    }
                }
                if (got == 0) {
                    if (binder_should_interrupt()) interrupted = 1;
                    binder_wake_next_waiter_locked(b, 0);
                }
            } else {
                int wfd = b->wake_fd;
                while (got == 0 && !binder_should_interrupt()) {
                    retry_it = binder_retry_pop_locked(b, vtid, !expecting_direct);
                    if (retry_it) {
                        meta = retry_it->meta;
                        async_token = retry_it->async_token;
                        use_pl = retry_it->pl;
                        use_offs = retry_it->offs;
                        use_sg = retry_it->sg;
                        for (size_t i = 0; i < retry_it->nfds; i++) {
                            recv_fds[i] = retry_it->recv_fds[i];
                        }
                        meta.fds_count = retry_it->nfds;
                        meta.ref_events_count = 0;
                        retry_it->nfds = 0;
                        got = 1;
                        break;
                    }
                    struct pollfd pfds[2];
                    nfds_t npfds = 1;
                    pfds[0].fd = wfd;
                    pfds[0].events = POLLIN;
                    pfds[0].revents = 0;
                    if (wakeup_pipe_rd >= 0) {
                        pfds[1].fd = wakeup_pipe_rd;
                        pfds[1].events = POLLIN;
                        pfds[1].revents = 0;
                        npfds = 2;
                    }
                    pthread_mutex_unlock(&b->lock);
                    int vcpu_holder = 0;
                    if (npfds == 2 && thread_holds_vcpu()) {
                        wakeup_pipe_vcpu_holder_enter();
                        vcpu_holder = 1;
                        if (thread_has_vcpu_waiters()) {
                            thread_guest_leave();
                            if (!thread_holds_vcpu()) {
                                wakeup_pipe_vcpu_holder_leave();
                                vcpu_holder = 0;
                            }
                        }
                    }
                    int pr = poll(pfds, npfds, (npfds == 2) ? -1 : 250);
                    int perr = (pr < 0) ? errno : 0;
                    if (vcpu_holder) {
                        wakeup_pipe_vcpu_holder_leave();
                    }
                    pthread_mutex_lock(&b->lock);
                    if (pr < 0) {
                        if (perr == EINTR && !binder_should_interrupt()) {
                            pthread_mutex_unlock(&b->lock);
                            thread_guest_leave();
                            pthread_mutex_lock(&b->lock);
                            continue;
                        }
                        if (perr == EINTR) interrupted = 1;
                        break;
                    }
                    if (npfds == 2 && (pfds[1].revents & POLLIN)) {
                        if (!atomic_load(&exit_group_requested)) {
                            uint8_t drain;
                            (void)read(wakeup_pipe_rd, &drain, 1);
                        }
                        if (binder_should_interrupt()) {
                            interrupted = 1;
                            break;
                        }
                        pthread_mutex_unlock(&b->lock);
                        thread_guest_leave();
                        pthread_mutex_lock(&b->lock);
                        continue;
                    }
                    if (pr == 0) continue;
                    pthread_mutex_unlock(&b->lock);
                    got = wc_hl_binder_recv_v2_ex(domain, client_id, vpid, vtid, &meta,
                        &async_token,
                        rbuf->pl, BINDER_MAX_PAYLOAD,
                        rbuf->offs, BINDER_MAX_OFFSETS,
                        rbuf->sg, BINDER_MAX_SG_BUF,
                        recv_fds, WC_HL_BINDER_MAX_FDS,
                        ref_events, BINDER_MAX_REF_EVENTS);
                    pthread_mutex_lock(&b->lock);
                    if (got != 0) break;
                    if ((pfds[0].revents & (POLLHUP | POLLERR | POLLNVAL)) != 0) break;
                }
            }

            /* `rbuf` is exclusively owned by this thread until returned to
             * `b->recv_pool`, so releasing `b->lock` for `thread_guest_enter()`
             * is race-free without snapshotting the parcel. */
            pthread_mutex_unlock(&b->lock);
            thread_guest_enter();
            pthread_mutex_lock(&b->lock);
        }

        if (got == 1) {
            if (meta.payload_len > BINDER_MAX_PAYLOAD) meta.payload_len = BINDER_MAX_PAYLOAD;
            if (meta.offsets_count > BINDER_MAX_OFFSETS) meta.offsets_count = BINDER_MAX_OFFSETS;
            if (meta.sg_len > BINDER_MAX_SG_BUF) meta.sg_len = BINDER_MAX_SG_BUF;
            if (meta.kind == WC_HL_BINDER_MSG_REPLY ||
                meta.kind == WC_HL_BINDER_MSG_DEAD_REPLY) {
                binder_thread_note_sync_reply_locked(b, vtid);
            }

            size_t main_need = 0;
            if (meta.kind == WC_HL_BINDER_MSG_TRANSACTION || meta.kind == WC_HL_BINDER_MSG_REPLY) {
                main_need = 4U + sizeof(linux_binder_txn_data_t);
            } else if (meta.kind == WC_HL_BINDER_MSG_DEAD_BINDER) {
                main_need = 4U + 8U;
            } else if (meta.kind == WC_HL_BINDER_MSG_DEAD_REPLY) {
                main_need = 4U;
            }

            /* Track whether the broker may still hold additional ref events
             * beyond one recv_v2 batch (BINDER_MAX_REF_EVENTS). While set,
             * binder_pending_drain_locked refuses to emit non-ref commands
             * (such as BR_TRANSACTION_COMPLETE) until a subsequent recv_v2
             * drains the rest. */
            size_t nrefs = meta.ref_events_count < BINDER_MAX_REF_EVENTS
                ? meta.ref_events_count : BINDER_MAX_REF_EVENTS;
            int more_refs_now = (meta.kind == WC_HL_BINDER_MSG_REF_NOTIFY &&
                                 meta.ref_events_count >= BINDER_MAX_REF_EVENTS) ? 1 : 0;
            binder_pending_set_more_refs_locked(b, vtid, more_refs_now);

            /* 2a. Emit BR_INCREFS / BR_ACQUIRE refcount events FIRST.
             * Strict Linux binder invariant: ALL BR_INCREFS / BR_ACQUIRE events
             * generated for a BC_TRANSACTION / BC_REPLY MUST be delivered to
             * the sending thread BEFORE BR_TRANSACTION_COMPLETE (or any later
             * reply/transaction). If not all ref events fit in read_buffer,
             * fill read_buffer with as many refs as fit, prepend deferred_refs
             * to the FRONT of b->pending (ahead of BR_TRANSACTION_COMPLETE),
             * and do NOT drain b->pending in this BINDER_WRITE_READ call. */
            int deferrable_main = (meta.kind == WC_HL_BINDER_MSG_REF_NOTIFY ||
                                   meta.kind == WC_HL_BINDER_MSG_DEAD_REPLY ||
                                   meta.kind == WC_HL_BINDER_MSG_DEAD_BINDER);
            uint64_t ref_cap = deferrable_main
                ? bwr.read_size
                : ((bwr.read_size >= main_need) ? (bwr.read_size - main_need) : 0);

            wc_hl_binder_ref_event deferred_refs[BINDER_MAX_REF_EVENTS];
            size_t ndeferred = 0;
            for (size_t i = 0; i < nrefs; i++) {
                uint32_t rcmd = ref_events[i].strong ? BR_ACQUIRE : BR_INCREFS;
                size_t need = 4U + sizeof(linux_binder_ptr_cookie_t);
                if (ndeferred == 0 && rpos <= ref_cap && ref_cap - rpos >= need) {
                    linux_binder_ptr_cookie_t pc = {
                        .ptr = ref_events[i].binder_ptr,
                        .cookie = ref_events[i].cookie,
                    };
                    if (guest_write(g, bwr.read_buffer + rpos, &rcmd, 4) < 0 ||
                        guest_write(g, bwr.read_buffer + rpos + 4, &pc, sizeof(pc)) < 0) {
                        size_t close_n = meta.fds_count < WC_HL_BINDER_MAX_FDS
                            ? meta.fds_count : WC_HL_BINDER_MAX_FDS;
                        binder_close_temp_fds(recv_fds, close_n);
                        binder_retry_item_free(retry_it);
                        binder_recv_buf_release_locked(b, rbuf);
                        pthread_mutex_unlock(&b->lock);
                        if (meta.kind == WC_HL_BINDER_MSG_TRANSACTION) {
                            if (async_token != 0) {
                                (void)wc_hl_binder_async_done(domain, client_id, async_token);
                            } else if ((meta.flags & BINDER_TF_ONE_WAY) == 0) {
                                (void)wc_hl_binder_abort_txn(domain, client_id, vpid, vtid);
                            }
                        }
                        return -LINUX_EFAULT;
                    }
                    rpos += need;
                } else {
                    deferred_refs[ndeferred++] = ref_events[i];
                }
            }

            /* 2b. Only drain per-thread pending return commands (e.g.
             * BR_TRANSACTION_COMPLETE) once ALL ref events from this batch have
             * been written and no further ref batch is pending in the broker. */
            if (ndeferred > 0) {
                for (size_t i = ndeferred; i > 0; i--) {
                    uint32_t rcmd = deferred_refs[i - 1].strong ? BR_ACQUIRE : BR_INCREFS;
                    binder_pending_push_front_locked(b, vtid, rcmd,
                        deferred_refs[i - 1].binder_ptr, deferred_refs[i - 1].cookie);
                }
                pending_drained = 1;
            } else if (!more_refs_now) {
                uint64_t drain_cap = (bwr.read_size >= main_need)
                    ? (bwr.read_size - main_need) : 0;
                int drain_err = binder_pending_drain_locked(b, vtid, g, bwr.read_buffer, drain_cap, &rpos);
                if (drain_err < 0) {
                    size_t close_n = meta.fds_count < WC_HL_BINDER_MAX_FDS
                        ? meta.fds_count : WC_HL_BINDER_MAX_FDS;
                    binder_close_temp_fds(recv_fds, close_n);
                    binder_retry_item_free(retry_it);
                    binder_recv_buf_release_locked(b, rbuf);
                    pthread_mutex_unlock(&b->lock);
                    if (meta.kind == WC_HL_BINDER_MSG_TRANSACTION) {
                        if (async_token != 0) {
                            (void)wc_hl_binder_async_done(domain, client_id, async_token);
                        } else if ((meta.flags & BINDER_TF_ONE_WAY) == 0) {
                            (void)wc_hl_binder_abort_txn(domain, client_id, vpid, vtid);
                        }
                    }
                    return drain_err;
                }
                pending_drained = 1;
            } else {
                pending_drained = 1;
            }

            if (meta.kind == WC_HL_BINDER_MSG_DEAD_REPLY) {
                uint32_t dead = (meta.code == 1U) ? BR_FAILED_REPLY : BR_DEAD_REPLY;
                if (ndeferred == 0 && !more_refs_now &&
                    binder_pending_bytes_locked(b, vtid) == 0 &&
                    bwr.read_size - rpos >= 4U &&
                    guest_write(g, bwr.read_buffer + rpos, &dead, 4) == 0) {
                    rpos += 4U;
                } else {
                    binder_pending_push_locked(b, vtid, dead, 0, 0);
                }
            } else if (meta.kind == WC_HL_BINDER_MSG_DEAD_BINDER) {
                uint32_t db = BR_DEAD_BINDER;
                uint64_t cookie = meta.death_cookie;
                if (ndeferred == 0 && !more_refs_now &&
                    binder_pending_bytes_locked(b, vtid) == 0 &&
                    bwr.read_size - rpos >= 4U + 8U &&
                    guest_write(g, bwr.read_buffer + rpos, &db, 4) == 0 &&
                    guest_write(g, bwr.read_buffer + rpos + 4, &cookie, 8) == 0) {
                    rpos += 4U + 8U;
                } else {
                    binder_pending_push_locked(b, vtid, BR_DEAD_BINDER, cookie, 0);
                }
            } else if (meta.kind == WC_HL_BINDER_MSG_TRANSACTION ||
                       meta.kind == WC_HL_BINDER_MSG_REPLY) {
                size_t nfds = meta.fds_count < WC_HL_BINDER_MAX_FDS
                    ? meta.fds_count : WC_HL_BINDER_MAX_FDS;
                uint64_t data_gva = 0, offs_gva = 0;
                size_t off_rel = (meta.payload_len + 7U) & ~7ULL;
                size_t offs_bytes = meta.offsets_count * 8U;
                size_t sg_rel = off_rel + offs_bytes;
                size_t total_need = sg_rel + meta.sg_len;
                int can_deliver_now = (ndeferred == 0 && !more_refs_now &&
                                       binder_pending_bytes_locked(b, vtid) == 0 &&
                                       bwr.read_size - rpos >= 4U + sizeof(linux_binder_txn_data_t));
                size_t roff = (size_t)-1;
                if (b->ring_host && b->ring_len > 0) {
                    roff = binder_ring_alloc_locked(b, total_need, async_token);
                }
                int ring_ok = (roff != (size_t)-1);
                int parked_for_retry = 0;

                int guest_fds[WC_HL_BINDER_MAX_FDS];
                hl_descriptor_t *guest_descs[WC_HL_BINDER_MAX_FDS];
                uint8_t fd_used[WC_HL_BINDER_MAX_FDS];
                int extra_fds[WC_HL_BINDER_MAX_FDS];
                hl_descriptor_t *extra_descs[WC_HL_BINDER_MAX_FDS];
                memset(guest_descs, 0, sizeof(guest_descs));
                memset(fd_used, 0, sizeof(fd_used));
                memset(extra_descs, 0, sizeof(extra_descs));
                size_t nguest = 0;
                size_t nextra = 0;
                int spans_oom = 0;

                if (!ring_ok) {
                    if (meta.kind == WC_HL_BINDER_MSG_TRANSACTION &&
                        b->ring_host && b->ring_len > 0 && total_need <= b->ring_len) {
                        /* Never silently drop a popped BR_TRANSACTION when the mmap ring is
                         * temporarily full or fragmented: park it (with raw FDs and async_token)
                         * until BC_FREE_BUFFER frees space. Sync calls stay pinned to vtid
                         * because wc-hl-manager pushed sync_caller onto vtid's reply_stack. */
                        int32_t retry_vtid = ((meta.flags & BINDER_TF_ONE_WAY) == 0) ? vtid : 0;
                        if (binder_retry_enqueue_locked(b, &meta, async_token,
                                use_pl, use_offs, use_sg, recv_fds, nfds, retry_vtid) == 0) {
                            parked_for_retry = 1;
                        }
                    }
                    if (!parked_for_retry) {
                        /* Close raw host fds without ever publishing them to fd_table. */
                        binder_close_temp_fds(recv_fds, nfds);
                    }
                } else {
                    /* Install received host fds into guest fd table with O_CLOEXEC
                     * (matching Linux binder_translate_fd), preserving socket/seqpacket
                     * state, cross-box eventfds/pidfds, pipes, and memfds. Compact into
                     * logical fd indices (0..nguest) matching binder.rs, since each
                     * seqpacket/stream socket carries a paired state fd. */
                    for (size_t i = 0; i < nfds; i++) {
                        int hfd = recv_fds[i];
                        if (hfd < 0) {
                            guest_fds[nguest++] = -1;
                            continue;
                        }
                        if (hl_wc_socket_is_state(hfd)) {
                            hl_wc_socket_native_close(hfd);
                            continue;
                        }
                        int sock_type = 0;
                        socklen_t sock_len = sizeof(sock_type);
                        if (getsockopt(hfd, SOL_SOCKET, SO_TYPE, &sock_type, &sock_len) == 0) {
                            int backing = -1;
                            if (i + 1 < nfds && recv_fds[i + 1] >= 0 &&
                                hl_wc_socket_is_state(recv_fds[i + 1])) {
                                backing = recv_fds[i + 1];
                            }
                            (void)fcntl(hfd, F_SETFD, FD_CLOEXEC);
                            guest_fds[nguest] = hl_wc_socket_alloc_retained(
                                hfd, 0, backing, &guest_descs[nguest]);
                            if (backing >= 0 && guest_fds[nguest] >= 0 &&
                                guest_descs[nguest] && guest_descs[nguest]->of) {
                                hl_wc_socket_note_received(guest_descs[nguest]->of);
                            }
                            nguest++;
                            if (backing >= 0) {
                                hl_wc_socket_native_close(backing);
                                i++;
                            }
                            continue;
                        }
                        /* Probe 1-FD pidfd first (cleanly separated from 3-FD eventfd). */
                        int pgfd = hl_container_pidfd_adopt_fd(hfd, 1, &guest_descs[nguest]);
                        if (pgfd >= 0) {
                            guest_fds[nguest++] = pgfd;
                            continue;
                        }
                        if (pgfd != -2) {
                            close(hfd);
                            guest_fds[nguest++] = -1;
                            continue;
                        }
                        /* Compact 3-FD peer-to-peer CrossEventFd [backing, read, write]
                         * into exactly 1 logical guest_fds[] slot (advancing i += 2 and
                         * pushing -1 on adopt failure) so BINDER_TYPE_FD/FDA indices
                         * for subsequent descriptors (e.g. Android InputChannel) never shift. */
                        if (hl_container_eventfd_is_backing_fd(hfd)) {
                            if (i + 2 < nfds) {
                                int rfd = recv_fds[i + 1];
                                int wfd = recv_fds[i + 2];
                                int egfd = (rfd >= 0 && wfd >= 0)
                                    ? hl_container_eventfd_adopt_fds(
                                          hfd, rfd, wfd, 1, &guest_descs[nguest])
                                    : -1;
                                if (egfd >= 0) {
                                    guest_fds[nguest++] = egfd;
                                } else {
                                    close(hfd);
                                    if (rfd >= 0) close(rfd);
                                    if (wfd >= 0) close(wfd);
                                    guest_fds[nguest++] = -1;
                                }
                                i += 2;
                            } else {
                                close(hfd);
                                guest_fds[nguest++] = -1;
                            }
                            continue;
                        }
                        (void)fcntl(hfd, F_SETFD, FD_CLOEXEC);
                        int nfl = fcntl(hfd, F_GETFL);
                        struct stat st;
                        int ftype = (fstat(hfd, &st) == 0 && S_ISFIFO(st.st_mode))
                            ? FD_PIPE : FD_REGULAR;
                        hl_open_file_t *fof = hl_open_file_create(ftype, &hl_fd_ops_host_file,
                            nfl >= 0 ? mac_to_linux_status_flags(nfl) : 0, NULL);
                        if (fof) {
                            if (hl_wc_memfd_adopt(fof, hfd) < 0) {
                                hl_open_file_release(fof);
                                close(hfd);
                                guest_fds[nguest++] = -1;
                            } else {
                                guest_fds[nguest] = hl_fd_install_retained(
                                    fof, hfd, LINUX_O_CLOEXEC, &guest_descs[nguest]);
                                nguest++;
                            }
                        } else {
                            close(hfd);
                            guest_fds[nguest++] = -1;
                        }
                    }

                    uint8_t *ring_pl = b->ring_host + roff;
                    uint8_t *ring_offs = b->ring_host + roff + off_rel;
                    uint8_t *ring_sg = b->ring_host + roff + sg_rel;
                    uint64_t sg_base_gva = b->ring_gva + roff + sg_rel;

                    data_gva = b->ring_gva + roff;
                    if (meta.payload_len > 0) {
                        memcpy(ring_pl, use_pl, meta.payload_len);
                    }
                    if (offs_bytes > 0) {
                        memcpy(ring_offs, use_offs, offs_bytes);
                        offs_gva = b->ring_gva + roff + off_rel;
                    }
                    if (meta.sg_len > 0) {
                        memcpy(ring_sg, use_sg, meta.sg_len);
                    }

                    binder_ptr_span_t *spans = meta.offsets_count
                        ? calloc(meta.offsets_count, sizeof(*spans)) : NULL;
                    if (meta.offsets_count && !spans) {
                        spans_oom = 1;
                    }
                    size_t sg_cursor = 0;

                    for (size_t i = 0; !spans_oom && i < meta.offsets_count; i++) {
                        uint64_t off = use_offs[i];
                        if (off > meta.payload_len || meta.payload_len - (size_t)off < 4U) break;
                        uint32_t obj_type = 0;
                        memcpy(&obj_type, ring_pl + off, 4);

                        if (obj_type == BINDER_TYPE_FD) {
                            if (meta.payload_len - (size_t)off >= 24U) {
                                uint32_t idx = 0;
                                memcpy(&idx, ring_pl + off + 8, 4);
                                int32_t patched = -1;
                                if (idx < nguest && guest_fds[idx] >= 0) {
                                    if (!fd_used[idx]) {
                                        fd_used[idx] = 1;
                                        patched = (int32_t)guest_fds[idx];
                                    } else if (nextra < WC_HL_BINDER_MAX_FDS) {
                                        int dup_gfd = hl_fd_dup_from(guest_fds[idx], 0, 1);
                                        if (dup_gfd >= 0) {
                                            extra_fds[nextra] = dup_gfd;
                                            hl_fd_ref_t dref = {0};
                                            if (hl_fd_get(dup_gfd, &dref) == 0) {
                                                if (dref.desc) {
                                                    hl_descriptor_retain(dref.desc);
                                                    extra_descs[nextra] = dref.desc;
                                                }
                                                hl_fd_put(&dref);
                                            }
                                            nextra++;
                                            patched = (int32_t)dup_gfd;
                                        }
                                    }
                                }
                                uint64_t zero = 0;
                                memcpy(ring_pl + off + 8, &zero, 8);
                                uint32_t gfd = (uint32_t)patched;
                                memcpy(ring_pl + off + 8, &gfd, 4);
                            }
                        } else if (obj_type == BINDER_TYPE_PTR) {
                            if (meta.payload_len - (size_t)off >= 40U) {
                                uint32_t bflags = 0;
                                uint64_t blen = 0, parent = 0, parent_off = 0;
                                memcpy(&bflags, ring_pl + off + 4, 4);
                                memcpy(&blen, ring_pl + off + 16, 8);
                                memcpy(&parent, ring_pl + off + 24, 8);
                                memcpy(&parent_off, ring_pl + off + 32, 8);

                                size_t sg_off = (sg_cursor + 7U) & ~7ULL;
                                if (blen <= meta.sg_len && sg_off <= meta.sg_len - (size_t)blen) {
                                    uint64_t child_gva = sg_base_gva + sg_off;
                                    memcpy(ring_pl + off + 8, &child_gva, 8);
                                    if (spans) {
                                        spans[i].sg_off = sg_off;
                                        spans[i].len = (size_t)blen;
                                        spans[i].valid = 1;
                                    }
                                    if ((bflags & BINDER_BUFFER_FLAG_HAS_PARENT) != 0 &&
                                        spans && parent < i && spans[parent].valid &&
                                        parent_off <= spans[parent].len &&
                                        spans[parent].len - (size_t)parent_off >= 8U) {
                                        memcpy(ring_sg + spans[parent].sg_off + (size_t)parent_off,
                                               &child_gva, 8);
                                    }
                                    sg_cursor = sg_off + (size_t)blen;
                                }
                            }
                        } else if (obj_type == BINDER_TYPE_FDA) {
                            if (meta.payload_len - (size_t)off >= 32U && spans) {
                                uint64_t num_fds = 0, parent = 0, parent_off = 0;
                                memcpy(&num_fds, ring_pl + off + 8, 8);
                                memcpy(&parent, ring_pl + off + 16, 8);
                                memcpy(&parent_off, ring_pl + off + 24, 8);
                                if (parent < i && spans[parent].valid &&
                                    num_fds <= WC_HL_BINDER_MAX_FDS &&
                                    parent_off <= spans[parent].len &&
                                    spans[parent].len - (size_t)parent_off >= (size_t)num_fds * 4U) {
                                    for (size_t k = 0; k < (size_t)num_fds; k++) {
                                        size_t slot = spans[parent].sg_off + (size_t)parent_off + k * 4U;
                                        uint32_t idx = 0;
                                        memcpy(&idx, ring_sg + slot, 4);
                                        int32_t gfd = -1;
                                        if (idx < nguest && guest_fds[idx] >= 0) {
                                            if (!fd_used[idx]) {
                                                fd_used[idx] = 1;
                                                gfd = (int32_t)guest_fds[idx];
                                            } else if (nextra < WC_HL_BINDER_MAX_FDS) {
                                                int dup_gfd = hl_fd_dup_from(guest_fds[idx], 0, 1);
                                                if (dup_gfd >= 0) {
                                                    extra_fds[nextra] = dup_gfd;
                                                    hl_fd_ref_t dref = {0};
                                                    if (hl_fd_get(dup_gfd, &dref) == 0) {
                                                        if (dref.desc) {
                                                            hl_descriptor_retain(dref.desc);
                                                            extra_descs[nextra] = dref.desc;
                                                        }
                                                        hl_fd_put(&dref);
                                                    }
                                                    nextra++;
                                                    gfd = (int32_t)dup_gfd;
                                                }
                                            }
                                        }
                                        memcpy(ring_sg + slot, &gfd, 4);
                                    }
                                }
                            }
                        }
                    }
                    free(spans);
                }

                uint32_t rcmd = (meta.kind == WC_HL_BINDER_MSG_REPLY) ? BR_REPLY : BR_TRANSACTION;
                linux_binder_txn_data_t td = {0};
                td.target = meta.target_ptr;
                td.cookie = meta.cookie;
                td.code = meta.code;
                td.flags = meta.flags;
                td.sender_pid = meta.sender_vpid;
                td.sender_euid = meta.sender_uid;
                td.data_size = ring_ok ? meta.payload_len : 0;
                td.offsets_size = ring_ok ? offs_bytes : 0;
                td.data_ptr = data_gva;
                td.offsets_ptr = offs_gva;
                int delivered = 0;
                if (!ring_ok || spans_oom) {
                    /* Never deliver a silently truncated 0-byte Parcel when the
                     * binder ring is full or span allocation failed; match Linux
                     * binder by reporting BR_FAILED_REPLY for replies. */
                    if (meta.kind == WC_HL_BINDER_MSG_REPLY) {
                        uint32_t fail_cmd = BR_FAILED_REPLY;
                        if (ndeferred == 0 && !more_refs_now &&
                            binder_pending_bytes_locked(b, vtid) == 0 &&
                            bwr.read_size - rpos >= 4U &&
                            guest_write(g, bwr.read_buffer + rpos, &fail_cmd, 4) == 0) {
                            rpos += 4U;
                        } else {
                            binder_pending_push_locked(b, vtid, BR_FAILED_REPLY, 0, 0);
                        }
                    }
                } else if (can_deliver_now &&
                           guest_write(g, bwr.read_buffer + rpos, &rcmd, 4) == 0 &&
                           guest_write(g, bwr.read_buffer + rpos + 4, &td, sizeof(td)) == 0) {
                    rpos += 4U + sizeof(td);
                    delivered = 1;
                } else if (!can_deliver_now &&
                           binder_pending_set_deferred_txn_locked(b, vtid, rcmd, &td) == 0) {
                    /* Preserve strict ordering: deliver deferred BR_ACQUIRE /
                     * BR_TRANSACTION_COMPLETE first, then this txn/reply. */
                    delivered = 1;
                }
                if (!delivered && !parked_for_retry) {
                    uint64_t freed_tok = 0;
                    if (ring_ok) binder_ring_free_locked(b, data_gva, &freed_tok);
                    for (size_t i = 0; i < nguest; i++) {
                        if (guest_fds[i] >= 0 && guest_descs[i]) {
                            hl_fd_detached_t detached = {0};
                            if (hl_fd_remove_exact(guest_fds[i], guest_descs[i], &detached) == 0) {
                                hl_fd_detached_finish(&detached);
                            }
                        }
                    }
                    for (size_t i = 0; i < nextra; i++) {
                        if (extra_fds[i] >= 0 && extra_descs[i]) {
                            hl_fd_detached_t detached = {0};
                            if (hl_fd_remove_exact(extra_fds[i], extra_descs[i], &detached) == 0) {
                                hl_fd_detached_finish(&detached);
                            }
                        }
                    }
                    if (meta.kind == WC_HL_BINDER_MSG_TRANSACTION) {
                        uint64_t release_tok = (freed_tok != 0) ? freed_tok : async_token;
                        if (release_tok != 0) {
                            pthread_mutex_unlock(&b->lock);
                            (void)wc_hl_binder_async_done(domain, client_id, release_tok);
                            pthread_mutex_lock(&b->lock);
                        } else if ((meta.flags & BINDER_TF_ONE_WAY) == 0) {
                            pthread_mutex_unlock(&b->lock);
                            (void)wc_hl_binder_abort_txn(domain, client_id, vpid, vtid);
                            pthread_mutex_lock(&b->lock);
                        }
                    }
                } else if (delivered) {
                    /* Close any installed fds that were not referenced by any object. */
                    for (size_t i = 0; i < nguest; i++) {
                        if (!fd_used[i] && guest_fds[i] >= 0 && guest_descs[i]) {
                            hl_fd_detached_t detached = {0};
                            if (hl_fd_remove_exact(guest_fds[i], guest_descs[i], &detached) == 0) {
                                hl_fd_detached_finish(&detached);
                            }
                        }
                    }
                }
                for (size_t i = 0; i < nguest; i++) {
                    if (guest_descs[i]) hl_descriptor_release(guest_descs[i]);
                }
                for (size_t i = 0; i < nextra; i++) {
                    if (extra_descs[i]) hl_descriptor_release(extra_descs[i]);
                }
                hl_wc_socket_reap_inflight();
            }

            /* Emit BR_SPAWN_LOOPER after the main command if requested by broker. */
            if (meta.spawn_looper != 0) {
                uint32_t sp = BR_SPAWN_LOOPER;
                if (ndeferred == 0 && !more_refs_now &&
                    binder_pending_bytes_locked(b, vtid) == 0 &&
                    bwr.read_size - rpos >= 4U) {
                    if (guest_write(g, bwr.read_buffer + rpos, &sp, 4) == 0) {
                        rpos += 4U;
                    }
                } else {
                    binder_pending_push_locked(b, vtid, BR_SPAWN_LOOPER, 0, 0);
                }
            }
        } else if (got == 0) {
            binder_pending_set_more_refs_locked(b, vtid, 0);
        } else {
            recv_err = got;
        }
        binder_retry_item_free(retry_it);
        binder_recv_buf_release_locked(b, rbuf);
    } else if (!has_pending_refs && !has_deferred_txn &&
               bwr.read_size < 4 + sizeof(linux_binder_txn_data_t)) {
        binder_pending_set_more_refs_locked(b, vtid, 0);
    }
    if (!pending_drained) {
        int drain_err = binder_pending_drain_locked(b, vtid, g, bwr.read_buffer, bwr.read_size, &rpos);
        if (drain_err < 0) {
            pthread_mutex_unlock(&b->lock);
            return drain_err;
        }
    }
    bwr.read_consumed = rpos;
    pthread_mutex_unlock(&b->lock);

    if (guest_write(g, arg, &bwr, sizeof(bwr)) < 0) return -LINUX_EFAULT;
    if (interrupted && wpos == orig_wpos && rpos == orig_rpos) return -LINUX_EINTR;
    if (recv_err < 0 && wpos == orig_wpos && rpos == orig_rpos) return host_err_to_linux(recv_err);
    return 0;
}

static void binder_destroy(hl_open_file_t *of) {
    if (!of || !of->state) return;
    binder_dev_t *b = of->state;
    if (b->client_id != 0 && b->vpid == g_vpid) {
        (void)wc_hl_binder_close_v2(b->domain, b->client_id);
    }
    binder_retry_destroy_locked(b);
    binder_ring_destroy_locked(b);
    binder_recv_buf_t *rb = b->recv_pool;
    while (rb) {
        binder_recv_buf_t *next = rb->next;
        binder_recv_buf_free(rb);
        rb = next;
    }
    b->recv_pool = NULL;
    b->recv_pool_count = 0;
    if (b->ring_host && b->ring_len > 0) munmap(b->ring_host, b->ring_len);
    if (b->ring_fd >= 0) close(b->ring_fd);
    if (b->wake_kq >= 0) close(b->wake_kq);
    pthread_mutex_destroy(&b->lock);
    free(b);
    of->state = NULL;
}

static const hl_fd_ops_t binder_fd_ops = {
    .ioctl = binder_ioctl,
    .destroy = binder_destroy,
};

int hl_container_is_binder_of(const hl_open_file_t *of) {
    return (of && of->ops == &binder_fd_ops && of->state != NULL) ? 1 : 0;
}

int hl_container_install_detached_binder(int gfd, int linux_flags) {
    if (gfd < 0 || gfd >= FD_TABLE_SIZE) return -1;
    int host_alias = open("/dev/null", O_RDONLY | O_CLOEXEC);
    if (host_alias < 0) return -1;

    binder_dev_t *b = calloc(1, sizeof(*b));
    if (!b) {
        close(host_alias);
        return -1;
    }
    b->domain = 0;
    b->vpid = 0;
    b->client_id = 0; /* Detached: never closes parent's client_id in wc-hl-manager. */
    b->wake_fd = host_alias;
    b->wake_kq = -1;
    b->ring_fd = -1;
    pthread_mutex_init(&b->lock, NULL);

    hl_open_file_t *of = hl_open_file_create(FD_DEVICE, &binder_fd_ops,
        (uint32_t)(linux_flags & ~LINUX_O_CLOEXEC), b);
    if (!of) {
        pthread_mutex_destroy(&b->lock);
        free(b);
        close(host_alias);
        return -1;
    }
    uint32_t fdflags = (linux_flags & LINUX_O_CLOEXEC) ? LINUX_O_CLOEXEC : 0;
    hl_descriptor_t *d = hl_descriptor_create(of, host_alias, fdflags, FD_DEVICE, NULL);
    if (!d) {
        hl_open_file_release(of);
        close(host_alias);
        return -1;
    }
    if (fd_alloc_at(gfd, FD_DEVICE, -1) < 0) {
        hl_descriptor_release(d);
        return -1;
    }
    pthread_mutex_lock(&fd_lock);
    fd_table[gfd].desc = d;
    fd_table[gfd].of = of;
    fd_table[gfd].type = FD_DEVICE;
    fd_table[gfd].host_fd = host_alias;
    fd_table[gfd].linux_flags = linux_flags;
    pthread_mutex_unlock(&fd_lock);
    return 0;
}

void hl_container_binder_detach_on_fork(void) {
    pthread_mutex_lock(&fd_lock);
    for (int i = 0; i < FD_TABLE_SIZE; i++) {
        if (fd_table[i].type == FD_CLOSED) continue;
        hl_open_file_t *of = fd_table[i].of;
        if (of && of->ops == &binder_fd_ops && of->state) {
            binder_dev_t *b = of->state;
            if (b->vpid != g_vpid) {
                b->client_id = 0;
                b->vpid = 0;
                /* macOS XNU never inherits kqueue fds across fork(). */
                b->wake_kq = -1;
                b->poller_active = 0;
                b->waiters_head = NULL;
                b->waiters_tail = NULL;
            }
        }
    }
    pthread_mutex_unlock(&fd_lock);
}

static int64_t binder_open_domain(uint8_t domain, int flags) {
    if (!g_active || g_vpid <= 0) return -LINUX_ENODEV;
    uint64_t client_id = 0;
    int32_t wake_fd = -1;
    int32_t rc = wc_hl_binder_open_v2(domain, g_vpid, &client_id, &wake_fd);
    if (rc < 0) return host_err_to_linux(rc);

    binder_dev_t *b = calloc(1, sizeof(*b));
    if (!b) {
        (void)wc_hl_binder_close_v2(domain, client_id);
        close(wake_fd);
        return -LINUX_ENOMEM;
    }
    b->domain = domain;
    b->vpid = g_vpid;
    b->client_id = client_id;
    b->wake_fd = wake_fd;
    b->wake_kq = -1;
    b->ring_fd = -1;
    {
        int wkq = kqueue();
        if (wkq >= 0) {
            (void)fcntl(wkq, F_SETFD, FD_CLOEXEC);
            struct kevent evs[2];
            int nev = 0;
            EV_SET(&evs[nev++], (uintptr_t)wake_fd, EVFILT_READ, EV_ADD | EV_CLEAR, 0, 0, NULL);
            if (wakeup_pipe_rd >= 0) {
                EV_SET(&evs[nev++], (uintptr_t)wakeup_pipe_rd, EVFILT_READ, EV_ADD | EV_CLEAR, 0, 0, NULL);
            }
            if (kevent(wkq, evs, nev, NULL, 0, NULL) == 0) {
                b->wake_kq = wkq;
            } else {
                close(wkq);
            }
        }
    }
    pthread_mutex_init(&b->lock, NULL);

    hl_open_file_t *of = hl_open_file_create(FD_DEVICE, &binder_fd_ops,
        (uint32_t)(flags & ~LINUX_O_CLOEXEC), b);
    if (!of) {
        (void)wc_hl_binder_close_v2(domain, client_id);
        pthread_mutex_destroy(&b->lock);
        if (b->wake_kq >= 0) close(b->wake_kq);
        free(b);
        close(wake_fd);
        return -LINUX_ENOMEM;
    }
    int gfd = hl_fd_install(of, wake_fd, (flags & LINUX_O_CLOEXEC) ? LINUX_O_CLOEXEC : 0);
    if (gfd < 0) return -LINUX_EMFILE;
    container_set_fd_linux_flags(gfd, of, flags);
    return gfd;
}

int64_t hl_container_binder_mmap(guest_t *g, int fd, uint64_t addr, uint64_t length, int prot, int flags) {
    (void)prot;
    (void)flags;
    if (fd < 0 || fd >= FD_TABLE_SIZE) return INT64_MIN;
    hl_fd_ref_t ref;
    if (hl_fd_get(fd, &ref) < 0) return INT64_MIN;
    if (!ref.of || ref.of->ops != &binder_fd_ops || !ref.of->state) {
        hl_fd_put(&ref);
        return INT64_MIN;
    }
    binder_dev_t *b = ref.of->state;
    if (!b || b->client_id == 0 || b->vpid != g_vpid) {
        hl_fd_put(&ref);
        return -LINUX_EBADF;
    }
    if (length == 0 || length > 16ULL * 1024ULL * 1024ULL) {
        hl_fd_put(&ref);
        return -LINUX_EINVAL;
    }
    pthread_mutex_lock(&b->lock);
    if (b->ring_host != NULL || b->ring_mapping_in_progress) {
        pthread_mutex_unlock(&b->lock);
        hl_fd_put(&ref);
        return -LINUX_EBUSY;
    }
    b->ring_mapping_in_progress = 1;
    pthread_mutex_unlock(&b->lock);

    size_t aligned = (size_t)((length + 4095ULL) & ~4095ULL);
    int rfd = make_temp_backing_fd(aligned);
    if (rfd < 0) {
        int saved = errno;
        pthread_mutex_lock(&b->lock);
        b->ring_mapping_in_progress = 0;
        pthread_mutex_unlock(&b->lock);
        hl_fd_put(&ref);
        errno = saved;
        return linux_errno();
    }
    void *hptr = mmap(NULL, aligned, PROT_READ | PROT_WRITE, MAP_SHARED, rfd, 0);
    if (hptr == MAP_FAILED) {
        int saved = errno;
        close(rfd);
        pthread_mutex_lock(&b->lock);
        b->ring_mapping_in_progress = 0;
        pthread_mutex_unlock(&b->lock);
        hl_fd_put(&ref);
        errno = saved;
        return linux_errno();
    }
    /* Map into guest RAM via hl_wc_mmap (safe MAP_SHARED, never MAP_PRIVATE HVF!). */
    int dup_fd = fcntl(rfd, F_DUPFD_CLOEXEC, 0);
    if (dup_fd < 0) {
        int saved = errno;
        munmap(hptr, aligned); close(rfd);
        pthread_mutex_lock(&b->lock);
        b->ring_mapping_in_progress = 0;
        pthread_mutex_unlock(&b->lock);
        hl_fd_put(&ref);
        errno = saved;
        return linux_errno();
    }
    hl_open_file_t *tmp_of = hl_open_file_create(FD_REGULAR, &hl_fd_ops_host_file, LINUX_O_RDWR, NULL);
    hl_descriptor_t *tmp_desc = NULL;
    int tmp_gfd = tmp_of ? hl_fd_install_retained(tmp_of, dup_fd, LINUX_O_CLOEXEC, &tmp_desc) : -1;
    if (tmp_gfd < 0) {
        if (!tmp_of) close(dup_fd);
        munmap(hptr, aligned); close(rfd);
        pthread_mutex_lock(&b->lock);
        b->ring_mapping_in_progress = 0;
        pthread_mutex_unlock(&b->lock);
        hl_fd_put(&ref);
        return -LINUX_EMFILE;
    }
    int64_t gva = hl_wc_mmap(g, addr, aligned, LINUX_PROT_READ,
        LINUX_MAP_SHARED | (flags & (LINUX_MAP_FIXED | LINUX_MAP_FIXED_NOREPLACE)),
        tmp_gfd, 0);
    /* Remove the exact temporary descriptor; hl_wc_mmap retains its own backing handle. */
    hl_fd_detached_t detached = {0};
    if (hl_fd_remove_exact(tmp_gfd, tmp_desc, &detached) == 0) {
        hl_fd_detached_finish(&detached);
    }
    if (tmp_desc) hl_descriptor_release(tmp_desc);
    if (gva < 0) {
        munmap(hptr, aligned); close(rfd);
        pthread_mutex_lock(&b->lock);
        b->ring_mapping_in_progress = 0;
        pthread_mutex_unlock(&b->lock);
        hl_fd_put(&ref);
        return gva;
    }
    pthread_mutex_lock(&b->lock);
    b->ring_fd = rfd;
    b->ring_host = (uint8_t *)hptr;
    b->ring_len = aligned;
    b->ring_gva = (uint64_t)gva;
    b->ring_mapping_in_progress = 0;
    binder_ring_reset_locked(b);
    pthread_mutex_unlock(&b->lock);
    hl_fd_put(&ref);
    return gva;
}

static int64_t binder_dev_open(const char *name, int flags, int mode) {
    (void)mode;
    if (strcmp(name, "binder") == 0) return binder_open_domain(0, flags);
    if (strcmp(name, "hwbinder") == 0) return binder_open_domain(1, flags);
    if (strcmp(name, "vndbinder") == 0) return binder_open_domain(2, flags);
    return -LINUX_ENODEV;
}

/* =========================================================================
 * Android /dev/kmsg (char dev 1:11)
 * ========================================================================= */

static int64_t kmsg_read(hl_open_file_t *of, int host_fd, guest_t *g,
                         uint64_t buf_gva, uint64_t count) {
    (void)host_fd; (void)g; (void)buf_gva; (void)count;
    if (of && (atomic_load(&of->status_flags) & LINUX_O_NONBLOCK) != 0) {
        return -LINUX_EAGAIN;
    }
    return 0;
}

static int64_t kmsg_write(hl_open_file_t *of, int host_fd, guest_t *g,
                          uint64_t buf_gva, uint64_t count) {
    (void)of; (void)host_fd;
    if (count == 0) return 0;
    const char *log_env = getenv("HL_ANDROID_KMSG");
    if (log_env && log_env[0] != '\0' && strcmp(log_env, "0") != 0) {
        char kbuf[4096];
        size_t n = (count < sizeof(kbuf)) ? (size_t)count : sizeof(kbuf);
        if (guest_read(g, buf_gva, kbuf, n) < 0) return -LINUX_EFAULT;
        int has_nl = (n > 0 && kbuf[n - 1] == '\n');
        fprintf(stderr, "[kmsg] %.*s%s", (int)n, kbuf, has_nl ? "" : "\n");
    }
    return (int64_t)count;
}

static int64_t kmsg_lseek(hl_open_file_t *of, int host_fd, int64_t offset, int whence) {
    (void)of; (void)host_fd; (void)offset; (void)whence;
    return 0;
}

static const hl_fd_ops_t kmsg_fd_ops = {
    .read = kmsg_read,
    .write = kmsg_write,
    .lseek = kmsg_lseek,
};

static int64_t kmsg_dev_open(const char *name, int flags, int mode) {
    (void)name; (void)mode;
    int hfd = open("/dev/null", O_RDWR | O_CLOEXEC);
    if (hfd < 0) return linux_errno();
    hl_open_file_t *of = hl_open_file_create(FD_DEVICE, &kmsg_fd_ops,
        (uint32_t)(flags & ~LINUX_O_CLOEXEC), NULL);
    if (!of) { close(hfd); return -LINUX_ENOMEM; }
    int gfd = hl_fd_install(of, hfd, (flags & LINUX_O_CLOEXEC) ? LINUX_O_CLOEXEC : 0);
    if (gfd < 0) return -LINUX_EMFILE;
    container_set_fd_linux_flags(gfd, of, flags);
    return gfd;
}

/* =========================================================================
 * Android /dev/ashmem (backed by safe MAP_SHARED regular file)
 * ========================================================================= */

typedef struct {
    char name[256];
    uint64_t size;
    uint64_t prot_mask;
} ashmem_dev_t;

static hl_fd_ops_t ashmem_fd_ops;
static pthread_once_t ashmem_fd_ops_once = PTHREAD_ONCE_INIT;
static int64_t ashmem_ioctl(hl_open_file_t *of, int host_fd, guest_t *g, uint64_t cmd, uint64_t arg);
static void ashmem_destroy(hl_open_file_t *of);

static void ashmem_fd_ops_init(void) {
    ashmem_fd_ops = hl_fd_ops_host_file;
    ashmem_fd_ops.ioctl = ashmem_ioctl;
    ashmem_fd_ops.destroy = ashmem_destroy;
}

static int64_t ashmem_ioctl(hl_open_file_t *of, int host_fd, guest_t *g, uint64_t cmd, uint64_t arg) {
    ashmem_dev_t *a = of->state;
    if (!a) return -LINUX_EBADF;
    uint32_t c = (uint32_t)cmd;
    if (c == ASHMEM_SET_NAME) {
        char buf[256] = "";
        if (guest_read_str(g, arg, buf, sizeof(buf)) < 0) return -LINUX_EFAULT;
        snprintf(a->name, sizeof(a->name), "%s", buf);
        return 0;
    }
    if (c == ASHMEM_GET_NAME) {
        if (guest_write(g, arg, a->name, strlen(a->name) + 1) < 0) return -LINUX_EFAULT;
        return 0;
    }
    if (c == ASHMEM_SET_SIZE || c == COMPAT_ASHMEM_SET_SIZE) {
        uint64_t sz = (c == COMPAT_ASHMEM_SET_SIZE) ? (uint32_t)arg : arg;
        if (ftruncate(host_fd, (off_t)sz) < 0) return linux_errno();
        a->size = sz;
        return 0;
    }
    if (c == ASHMEM_GET_SIZE) return (int64_t)a->size;
    if (c == ASHMEM_SET_PROT_MASK || c == COMPAT_ASHMEM_SET_PROT_MASK) {
        a->prot_mask = (c == COMPAT_ASHMEM_SET_PROT_MASK) ? (uint32_t)arg : arg;
        return 0;
    }
    if (c == ASHMEM_GET_PROT_MASK) return (int64_t)a->prot_mask;
    if (c == ASHMEM_PIN || c == ASHMEM_UNPIN || c == ASHMEM_GET_PIN_STATUS) return 0;
    return -LINUX_ENOTTY;
}

static void ashmem_destroy(hl_open_file_t *of) {
    if (of && of->state) {
        free(of->state);
        of->state = NULL;
    }
    if (hl_fd_ops_host_file.destroy) hl_fd_ops_host_file.destroy(of);
}

static int64_t ashmem_dev_open(const char *name, int flags, int mode) {
    (void)name; (void)mode;
    int hfd = make_temp_backing_fd(0);
    if (hfd < 0) return linux_errno();
    ashmem_dev_t *a = calloc(1, sizeof(*a));
    if (!a) { close(hfd); return -LINUX_ENOMEM; }
    a->prot_mask = 7; /* PROT_READ|PROT_WRITE|PROT_EXEC */
    pthread_once(&ashmem_fd_ops_once, ashmem_fd_ops_init);
    hl_open_file_t *of = hl_open_file_create(FD_REGULAR, &ashmem_fd_ops,
        (uint32_t)(flags & ~LINUX_O_CLOEXEC), a);
    if (!of) { free(a); close(hfd); return -LINUX_ENOMEM; }
    int gfd = hl_fd_install(of, hfd, (flags & LINUX_O_CLOEXEC) ? LINUX_O_CLOEXEC : 0);
    if (gfd < 0) return -LINUX_EMFILE;
    container_set_fd_linux_flags(gfd, of, flags);
    return gfd;
}

/* =========================================================================
 * Virtual evdev (/dev/input/event0 keyboard, /dev/input/event1 pointer)
 * ========================================================================= */

#define EVDEV_READ_BUF_CAP 4096u
#define EVDEV_IOCTL_BUF_CAP 4096u

typedef struct {
    uint64_t id;
    uint8_t kind;
    int transfer_fd;
    pthread_mutex_t io_lock;
} container_evdev_t;

static int64_t evdev_read(hl_open_file_t *of, int host_fd, guest_t *g,
                          uint64_t buf_gva, uint64_t count) {
    container_evdev_t *ev = of->state;
    if (!ev) return -LINUX_EBADF;
    if (count < 24) return -LINUX_EINVAL;
    size_t cap = count > EVDEV_READ_BUF_CAP ? EVDEV_READ_BUF_CAP : (size_t)count;
    int nonblock = (atomic_load(&of->status_flags) & LINUX_O_NONBLOCK) != 0;
    uint8_t buf[EVDEV_READ_BUF_CAP];

    for (;;) {
        pthread_mutex_lock(&ev->io_lock);
        int32_t n = wc_hl_evdev_read(ev->id, buf, cap);
        pthread_mutex_unlock(&ev->io_lock);
        if (n >= 0) {
            if (n == 0) return 0;
            if ((size_t)n > cap) n = (int32_t)cap;
            if (guest_write(g, buf_gva, buf, (size_t)n) < 0) return -LINUX_EFAULT;
            return (int64_t)n;
        }
        if (n != -EAGAIN || nonblock) {
            errno = -n;
            return linux_errno();
        }
        struct pollfd pfds[2];
        nfds_t npfds = 1;
        pfds[0].fd = host_fd;
        pfds[0].events = POLLIN;
        pfds[0].revents = 0;
        if (wakeup_pipe_rd >= 0) {
            pfds[1].fd = wakeup_pipe_rd;
            pfds[1].events = POLLIN;
            pfds[1].revents = 0;
            npfds = 2;
        }
        thread_guest_leave();
        int pr = poll(pfds, npfds, (npfds == 2) ? -1 : 100);
        { int wait_errno = errno; thread_guest_enter(); errno = wait_errno; }
        if (pr < 0) {
            if (errno == EINTR) {
                if (binder_should_interrupt()) return -LINUX_EINTR;
                continue;
            }
            return linux_errno();
        }
        if (npfds == 2 && (pfds[1].revents & POLLIN)) {
            if (!atomic_load(&exit_group_requested)) {
                uint8_t drain;
                (void)read(wakeup_pipe_rd, &drain, 1);
            }
            if (binder_should_interrupt()) return -LINUX_EINTR;
            continue;
        }
        if (binder_should_interrupt()) return -LINUX_EINTR;
    }
}

static int64_t evdev_write(hl_open_file_t *of, int host_fd, guest_t *g,
                           uint64_t buf_gva, uint64_t count) {
    (void)of; (void)host_fd; (void)g; (void)buf_gva; (void)count;
    return -LINUX_EINVAL;
}

static int64_t evdev_ioctl(hl_open_file_t *of, int host_fd, guest_t *g,
                           uint64_t cmd, uint64_t arg) {
    (void)host_fd;
    container_evdev_t *ev = of->state;
    if (!ev) return -LINUX_EBADF;
    uint32_t c = (uint32_t)cmd;
    uint32_t dir = (c >> 30) & 3u;
    uint32_t size = (c >> 16) & 0x3fffu;
    uint32_t type = (c >> 8) & 0xffu;
    uint32_t nr = c & 0xffu;
    if (type != (uint32_t)'E') return -LINUX_ENOTTY;
    if (size > EVDEV_IOCTL_BUF_CAP) return -LINUX_EINVAL;

    uint8_t in_buf[EVDEV_IOCTL_BUF_CAP];
    uint8_t out_buf[EVDEV_IOCTL_BUF_CAP];
    size_t in_len = 0;
    size_t out_cap = 0;

    if ((dir & 1u) != 0) {
        /* EVIOCGRAB (0x90) and EVIOCREVOKE (0x91) pass integer/NULL directly in arg. */
        if (nr == 0x90u || nr == 0x91u) {
            int32_t v = (int32_t)(intptr_t)arg;
            memcpy(in_buf, &v, sizeof(v));
            in_len = sizeof(v);
        } else if (size > 0) {
            if (guest_read(g, arg, in_buf, size) < 0) return -LINUX_EFAULT;
            in_len = size;
        }
    }
    if ((dir & 2u) != 0) {
        out_cap = size;
        if (out_cap > 0) memset(out_buf, 0, out_cap);
    }

    size_t out_len = 0;
    int32_t rc = wc_hl_evdev_ioctl(ev->id, c, in_buf, in_len, out_buf, out_cap, &out_len);
    if (rc < 0) {
        errno = -rc;
        return linux_errno();
    }
    if (out_len > out_cap) out_len = out_cap;
    if (out_len > 0) {
        if (guest_write(g, arg, out_buf, out_len) < 0) return -LINUX_EFAULT;
    }
    return (int64_t)rc;
}

static int evdev_poll_host_fd(hl_open_file_t *of, int descriptor_host_fd) {
    container_evdev_t *ev = of->state;
    if (ev) (void)wc_hl_evdev_poll(ev->id);
    return descriptor_host_fd;
}

static void evdev_destroy(hl_open_file_t *of) {
    container_evdev_t *ev = of->state;
    if (ev) {
        (void)wc_hl_evdev_close(ev->id);
        if (ev->transfer_fd >= 0) close(ev->transfer_fd);
        pthread_mutex_destroy(&ev->io_lock);
        free(ev);
    }
}

static const hl_fd_ops_t container_evdev_ops = {
    .read = evdev_read,
    .write = evdev_write,
    .ioctl = evdev_ioctl,
    .poll_host_fd = evdev_poll_host_fd,
    .destroy = evdev_destroy,
};

static int evdev_install_fd(uint64_t id, uint8_t kind, int wake_fd, int transfer_fd,
                            int status_flags, int cloexec, hl_descriptor_t **identity) {
    container_evdev_t *ev = calloc(1, sizeof(*ev));
    if (!ev) {
        (void)wc_hl_evdev_close(id);
        close(wake_fd);
        close(transfer_fd);
        errno = ENOMEM;
        return -1;
    }
    ev->id = id;
    ev->kind = kind;
    ev->transfer_fd = transfer_fd;
    pthread_mutex_init(&ev->io_lock, NULL);

    hl_open_file_t *of = hl_open_file_create(FD_DEVICE, &container_evdev_ops,
        (uint32_t)status_flags, ev);
    if (!of) {
        (void)wc_hl_evdev_close(id);
        close(wake_fd);
        close(transfer_fd);
        pthread_mutex_destroy(&ev->io_lock);
        free(ev);
        errno = ENOMEM;
        return -1;
    }
    int gfd = identity
        ? hl_fd_install_retained(of, wake_fd, cloexec ? LINUX_O_CLOEXEC : 0, identity)
        : hl_fd_install(of, wake_fd, cloexec ? LINUX_O_CLOEXEC : 0);
    if (gfd >= 0) {
        const hl_device_node_t *node = hl_device_lookup(
            kind == 0 ? "/dev/input/event0" : "/dev/input/event1");
        pthread_mutex_lock(&fd_lock);
        if (fd_table[gfd].of == of) {
            fd_table[gfd].dir = (void *)(uintptr_t)node;
            if (fd_table[gfd].desc) fd_table[gfd].desc->dir = (void *)(uintptr_t)node;
        }
        pthread_mutex_unlock(&fd_lock);
        return gfd;
    }
    errno = EMFILE;
    return -1;
}

static int64_t evdev_dev_open(const char *name, int flags, int mode) {
    (void)mode;
    if (!g_active) return -LINUX_ENODEV;
    uint8_t kind = 0;
    if (strcmp(name, "input/event0") == 0) kind = 0;
    else if (strcmp(name, "input/event1") == 0) kind = 1;
    else return -LINUX_ENODEV;

    uint64_t id = 0;
    int32_t wake_fd = -1;
    int32_t xfer_fd = -1;
    int32_t rc = wc_hl_evdev_open(kind, &id, &wake_fd, &xfer_fd);
    if (rc < 0) {
        errno = -rc;
        return linux_errno();
    }
    int gfd = evdev_install_fd(id, kind, (int)wake_fd, (int)xfer_fd,
                               flags & ~LINUX_O_CLOEXEC,
                               (flags & LINUX_O_CLOEXEC) != 0, NULL);
    return gfd < 0 ? linux_errno() : gfd;
}

int hl_container_evdev_send_fd(hl_open_file_t *of) {
    if (!of || of->ops != &container_evdev_ops || !of->state) return -2;
    container_evdev_t *ev = of->state;
    if (ev->transfer_fd < 0) return -2;
    int dup_fd = fcntl(ev->transfer_fd, F_DUPFD_CLOEXEC, 0);
    if (dup_fd < 0) return -1;
    int32_t rc = wc_hl_evdev_transfer_ref(ev->id, +1);
    if (rc < 0) {
        close(dup_fd);
        errno = -rc;
        return -1;
    }
    return dup_fd;
}

void hl_container_evdev_cancel_send_fd(hl_open_file_t *of) {
    if (!of || of->ops != &container_evdev_ops || !of->state) return;
    container_evdev_t *ev = of->state;
    (void)wc_hl_evdev_transfer_ref(ev->id, -1);
}

int hl_container_evdev_adopt_fd(int host_fd, int cloexec, hl_descriptor_t **identity) {
    if (!g_active) return -2;
    uint8_t xfer_kind = 0;
    uint32_t major = 0, minor = 0;
    uint64_t handle_id = 0;
    int32_t probe = wc_hl_dev_probe_transfer_fd(host_fd, &xfer_kind, &major, &minor, &handle_id);
    if (probe <= 0) return -2;
    if (xfer_kind != WC_HL_DEV_TRANSFER_EVDEV_KEYBOARD &&
        xfer_kind != WC_HL_DEV_TRANSFER_EVDEV_POINTER) {
        return -2;
    }
    uint8_t kind = 0;
    int32_t wake_fd = -1;
    int32_t xfer_fd = -1;
    int32_t rc = wc_hl_evdev_attach_fd(handle_id, host_fd, &kind, &wake_fd, &xfer_fd);
    if (rc < 0) {
        errno = -rc;
        return -1;
    }
    int gfd = evdev_install_fd(handle_id, kind, (int)wake_fd, (int)xfer_fd,
                               LINUX_O_RDWR | LINUX_O_NONBLOCK, cloexec, identity);
    if (gfd >= 0) close(host_fd);
    return gfd;
}

void hl_container_devices_register(void) {
    static const hl_device_ops_t binder_ops = { .open = binder_dev_open };
    static const hl_device_ops_t ashmem_ops = { .open = ashmem_dev_open };
    static const hl_device_ops_t kmsg_ops = { .open = kmsg_dev_open };
    static const hl_device_ops_t evdev_ops = { .open = evdev_dev_open };
    static const hl_device_node_t nodes[] = {
        { "binder",       &binder_ops, S_IFCHR | 0666, 10, 200 },
        { "hwbinder",     &binder_ops, S_IFCHR | 0666, 10, 201 },
        { "vndbinder",    &binder_ops, S_IFCHR | 0666, 10, 202 },
        { "ashmem",       &ashmem_ops, S_IFCHR | 0666, 10, 203 },
        { "kmsg",         &kmsg_ops,   S_IFCHR | 0666,  1,  11 },
        { "input/event0", &evdev_ops,  S_IFCHR | 0660, 13,  64 },
        { "input/event1", &evdev_ops,  S_IFCHR | 0660, 13,  65 },
    };
    for (size_t i = 0; i < sizeof(nodes) / sizeof(nodes[0]); i++) {
        hl_device_register(&nodes[i]);
    }
}

/* =========================================================================
 * Container AF_NETLINK (NETLINK_KOBJECT_UEVENT / NETLINK_ROUTE)
 * ========================================================================= */

#define LINUX_SOL_SOCKET            1
#define LINUX_SO_SNDBUF             7
#define LINUX_SO_RCVBUF             8
#define LINUX_SOL_NETLINK           270
#define LINUX_SO_PASSCRED           16
#define LINUX_SO_ATTACH_FILTER      26
#define LINUX_SO_DETACH_FILTER      27
#define LINUX_SO_SNDBUFFORCE        32
#define LINUX_SO_RCVBUFFORCE        33

typedef struct {
    uint16_t nl_family;
    uint16_t nl_pad;
    uint32_t nl_pid;
    uint32_t nl_groups;
} linux_sockaddr_nl_t;

/* WCN1 is little endian, as is the Darwin arm64 host. The manager
 * serializes short-lived connections onto the broker's inherited stream. */
enum { NET_QUERY = 1, NET_MUTATE = 2, NET_IOCTL = 3, NET_READ = 4,
       NET_CREATE = 5, NET_TCP_LISTEN = 7, NET_TCP_CONNECT = 8, NET_TCP_ACCEPT = 9,
       NET_UDP_OPEN = 10, NET_UDP_SEND = 11, NET_UDP_RECV = 12,
       NET_CLOSE = 18, NET_BIND = 19, NET_PATH = 20, NET_UDP_CONNECT = 22, NET_UDP_SOCKET = 23,
       NET_MAX = 65535 - 24 };
typedef struct {
    char magic[4];
    uint16_t op;
    int16_t status;
    uint32_t id, size;
    uint64_t ns;
} net_header_t;
_Static_assert(sizeof(net_header_t) == 24, "WCN1 header");

static const char *net_endpoint(void) {
    const char *path = getenv("WC_NET_BROKER_SOCK");
    if (path && *path) return path;
    const char *system = getenv("HL_SYSTEM_VIEW");
    if (!system || strcmp(system, "1")) return NULL;
    const char *mgr = getenv("HL_CONTAINER_SOCKET");
    static _Thread_local char derived[sizeof(((struct sockaddr_un *)0)->sun_path)];
    if (!mgr || !*mgr || strlen(mgr) + 5 > sizeof(derived)) return "";
    snprintf(derived, sizeof(derived), "%s.net", mgr);
    return derived;
}

static uint64_t net_space(void) {
    const char *suffix = hl_ns_net_suffix();
    return *suffix ? strtoull(suffix + 4, NULL, 10) : 0;
}

/* One budget covers connect, partial frames and interrupted I/O. */
static int64_t net_now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts)) return -1;
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int net_wait(int fd, short events, int64_t deadline) {
    struct pollfd p = { .fd = fd, .events = events };
    for (;;) {
        int64_t now = net_now_ms();
        if (now < 0 || now >= deadline) return -1;
        int n = poll(&p, 1, (int)(deadline - now));
        if (n < 0 && errno == EINTR) continue;
        return n > 0 && (p.revents & events) ? 0 : -1;
    }
}

static int net_transfer(int fd, void *data, size_t size, int writing, int64_t deadline) {
    uint8_t *p = data;
    while (size) {
        if (net_wait(fd, writing ? POLLOUT : POLLIN, deadline)) return -1;
        ssize_t n = writing ? send(fd, p, size, 0) : recv(fd, p, size, 0);
        if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
        if (n <= 0) return -1;
        size -= (size_t)n;
        p += n;
    }
    return 0;
}

static int net_rpc(uint64_t ns, uint16_t op, void *body, size_t len,
                   void *out, size_t cap, int *received) {
    struct sockaddr_un sa = { .sun_family = AF_UNIX, .sun_len = sizeof(sa) };
    const char *path = net_endpoint();
    if (!path || *path != '/' || strlen(path) >= sizeof(sa.sun_path)) return -LINUX_EINVAL;
    if (len > NET_MAX) return -LINUX_EMSGSIZE;
    memcpy(sa.sun_path, path, strlen(path) + 1);
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return (int)linux_errno();
    int rc = -LINUX_EIO, one = 1, passed = -1;
    int64_t deadline = net_now_ms();
    if (deadline < 0) goto done;
    deadline += 750;
    uid_t uid;
    gid_t gid;
    net_header_t h = { .magic = { 'W', 'C', 'N', '1' }, .op = op, .size = (uint32_t)len, .ns = ns };
    if (fcntl(fd, F_SETFD, FD_CLOEXEC) < 0 ||
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one)) ||
        fcntl(fd, F_SETFL, O_NONBLOCK) < 0) goto done;
    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa))) {
        int error = 0;
        socklen_t size = sizeof(error);
        if (errno != EINPROGRESS || net_wait(fd, POLLOUT, deadline) ||
            getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &size) || error) goto done;
    }
    if (getpeereid(fd, &uid, &gid) || uid != geteuid() ||
        net_transfer(fd, &h, sizeof(h), 1, deadline) ||
        net_transfer(fd, body, len, 1, deadline)) goto done;
    union { struct cmsghdr align; uint8_t bytes[CMSG_SPACE(sizeof(int))]; } control;
    struct iovec vec = { .iov_base = &h, .iov_len = sizeof(h) };
    struct msghdr msg = { .msg_iov = &vec, .msg_iovlen = 1,
                          .msg_control = control.bytes, .msg_controllen = sizeof(control) };
    ssize_t n;
    do {
        if (net_wait(fd, POLLIN, deadline)) goto done;
        n = recvmsg(fd, &msg, 0);
    } while (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK));
    if (n <= 0) goto done;
    struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
    if (c && c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS &&
        c->cmsg_len == CMSG_LEN(sizeof(int))) memcpy(&passed, CMSG_DATA(c), sizeof(int));
    if ((msg.msg_flags & MSG_CTRUNC) || net_transfer(fd, (uint8_t *)&h + n, sizeof(h) - (size_t)n, 0, deadline) ||
        memcmp(h.magic, "WCN1", 4) || h.op != op || h.ns != ns || h.id || h.size > NET_MAX) goto done;
    if (h.status < 0) { rc = h.status; goto done; }
    /* Never execute Darwin host mutation plans from a guest. */
    if (h.status == 1) { rc = -LINUX_EPERM; goto done; }
    if (h.size > cap) { rc = -LINUX_EMSGSIZE; goto done; }
    if (net_transfer(fd, out, h.size, 0, deadline)) goto done;
    if (received) {
        if (passed < 0 || fcntl(passed, F_SETFD, FD_CLOEXEC) < 0) goto done;
        *received = passed;
        passed = -1;
    }
    rc = h.status == 2 ? -LINUX_EINPROGRESS : (int)h.size;
done:
    if (passed >= 0) close(passed);
    close(fd);
    return rc;
}

static int net_prepare(uint64_t ns) {
    if (!ns) return 0;
    int rc = net_rpc(ns, NET_CREATE, NULL, 0, NULL, 0, NULL);
    return rc == -LINUX_EEXIST ? 0 : rc;
}

typedef struct container_netlink {
    uint64_t net_space;
    hl_open_file_t *of;
    uint64_t object_id;
    uint32_t nl_pid;
    uint32_t nl_groups;
    int protocol;
    int reply_fd;
    int passcred;
    uint64_t route_sub_id;
    struct container_netlink *next;
} container_netlink_t;

typedef struct {
    uint32_t nlmsg_len;
    uint16_t nlmsg_type;
    uint16_t nlmsg_flags;
    uint32_t nlmsg_seq;
    uint32_t nlmsg_pid;
} linux_nlmsghdr_t;

static pthread_mutex_t g_nl_lock = PTHREAD_MUTEX_INITIALIZER;
static container_netlink_t *g_nl_head = NULL;

static container_netlink_t *nl_find_locked(hl_open_file_t *of) {
    if (!of) return NULL;
    uint64_t oid = of->object_id;
    for (container_netlink_t *cur = g_nl_head; cur; cur = cur->next) {
        if (cur->of == of && cur->object_id == oid)
            return cur;
    }
    return NULL;
}

int hl_container_is_netlink(hl_open_file_t *of) {
    if (!of) return 0;
    pthread_mutex_lock(&g_nl_lock);
    int found = nl_find_locked(of) != NULL;
    pthread_mutex_unlock(&g_nl_lock);
    return found;
}

/* Separate from the netlink registry: these are still INET descriptors. */
#define NET_PINNED_UDP_MAX_PEERS   8
#define HL_LINUX_ENOTCONN          107
#define HL_LINUX_IPPROTO_UDP       17
#define HL_LINUX_SO_TYPE           3
#define HL_LINUX_SO_ERROR          4
#define HL_LINUX_SO_BROADCAST      6
#define HL_LINUX_SO_RCVTIMEO       20
#define HL_LINUX_SO_SNDTIMEO       21
#define HL_LINUX_SO_PROTOCOL       38
#define HL_LINUX_SO_DOMAIN         39
#define HL_LINUX_SO_RCVTIMEO_NEW   66
#define HL_LINUX_SO_SNDTIMEO_NEW   67
#define HL_LINUX_IP_TTL            2
#define HL_LINUX_IPV6_V6ONLY       26

typedef struct {
    int fd;
    uint8_t peer[24];
    uint64_t last_used;
} net_pinned_peer_t;

typedef struct net_binding {
    hl_open_file_t *of;
    uint64_t ns;
    uint8_t address[25];
    uint8_t peer[24];
    uint8_t is_udp;
    uint8_t listening;
    uint8_t has_endpoint;
    uint8_t has_peer;
    uint8_t peer_is_virtual;
    uint8_t family;
    uint8_t so_broadcast;
    uint8_t ipv6_v6only;
    int32_t ip_ttl;
    int mux_tx_fd;
    int virt_rx_fd;
    net_pinned_peer_t pinned[NET_PINNED_UDP_MAX_PEERS];
    uint64_t pinned_seq;
    struct net_binding *next;
} net_binding_t;
static net_binding_t *net_bindings;

static int g_udp_mux_started = 0;
static int g_udp_mux_wake[2] = { -1, -1 };
static int *g_udp_mux_retire = NULL;
static size_t g_udp_mux_retire_len = 0;
static size_t g_udp_mux_retire_cap = 0;

static net_binding_t *net_binding_alloc(hl_open_file_t *of, uint64_t ns, uint8_t is_udp) {
    net_binding_t *b = calloc(1, sizeof(*b));
    if (!b) return NULL;
    b->of = of;
    b->ns = ns;
    b->is_udp = is_udp;
    b->mux_tx_fd = -1;
    b->virt_rx_fd = -1;
    for (int i = 0; i < NET_PINNED_UDP_MAX_PEERS; i++) {
        b->pinned[i].fd = -1;
    }
    return b;
}

static void net_tune_unix_dgram(int fd) {
    static const int sizes[] = { 262144, 65536, 16384 };
    for (int pass = 0; pass < 2; pass++) {
        int opt = pass == 0 ? SO_SNDBUF : SO_RCVBUF;
        for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
            int sz = sizes[i];
            if (setsockopt(fd, SOL_SOCKET, opt, &sz, sizeof(sz)) == 0) break;
        }
    }
    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
}

static void net_udp_mux_wake_locked(void) {
    if (g_udp_mux_wake[1] >= 0) {
        uint8_t byte = 1;
        (void)write(g_udp_mux_wake[1], &byte, 1);
    }
}

static void net_udp_mux_retire_fd_locked(int fd) {
    if (fd < 0) return;
    if (!g_udp_mux_started) {
        close(fd);
        return;
    }
    if (g_udp_mux_retire_len == g_udp_mux_retire_cap) {
        size_t ncap = g_udp_mux_retire_cap ? g_udp_mux_retire_cap * 2 : 32;
        int *nvec = realloc(g_udp_mux_retire, ncap * sizeof(*nvec));
        if (!nvec) {
            close(fd);
            return;
        }
        g_udp_mux_retire = nvec;
        g_udp_mux_retire_cap = ncap;
    }
    g_udp_mux_retire[g_udp_mux_retire_len++] = fd;
    net_udp_mux_wake_locked();
}

static void net_udp_mux_drain_retire_locked(void) {
    for (size_t i = 0; i < g_udp_mux_retire_len; i++) {
        if (g_udp_mux_retire[i] >= 0) close(g_udp_mux_retire[i]);
    }
    g_udp_mux_retire_len = 0;
}

typedef struct {
    int src_fd;
    int tx_fd;
    uint8_t is_prefixed;
    uint8_t peer[24];
} net_udp_mux_entry_t;

static void *net_udp_mux_thread(void *arg) {
    (void)arg;
    uint8_t *pkt = malloc(24 + 65536);
    if (!pkt) return NULL;
    net_udp_mux_entry_t *entries = NULL;
    size_t entries_cap = 0;
    struct pollfd *pfds = NULL;
    size_t pfds_cap = 0;

    for (;;) {
        size_t nentries = 0;
        int wake_rd = -1;
        pthread_mutex_lock(&g_nl_lock);
        net_udp_mux_drain_retire_locked();
        wake_rd = g_udp_mux_wake[0];
        size_t needed = 0;
        for (net_binding_t *b = net_bindings; b; b = b->next) {
            if (!b->is_udp || b->mux_tx_fd < 0) continue;
            if (b->virt_rx_fd >= 0) needed++;
            for (int i = 0; i < NET_PINNED_UDP_MAX_PEERS; i++) {
                if (b->pinned[i].fd >= 0) needed++;
            }
        }
        if (needed > entries_cap) {
            size_t ncap = entries_cap ? entries_cap : 16;
            while (ncap < needed) ncap *= 2;
            net_udp_mux_entry_t *ne = realloc(entries, ncap * sizeof(*ne));
            if (ne) {
                entries = ne;
                entries_cap = ncap;
            }
        }
        if (needed + 1 > pfds_cap) {
            size_t ncap = pfds_cap ? pfds_cap : 17;
            while (ncap < needed + 1) ncap *= 2;
            struct pollfd *np = realloc(pfds, ncap * sizeof(*np));
            if (np) {
                pfds = np;
                pfds_cap = ncap;
            }
        }
        for (net_binding_t *b = net_bindings; b; b = b->next) {
            if (!b->is_udp || b->mux_tx_fd < 0) continue;
            if (b->virt_rx_fd >= 0 && nentries < entries_cap) {
                entries[nentries].src_fd = b->virt_rx_fd;
                entries[nentries].tx_fd = b->mux_tx_fd;
                entries[nentries].is_prefixed = 1;
                memset(entries[nentries].peer, 0, 24);
                nentries++;
            }
            for (int i = 0; i < NET_PINNED_UDP_MAX_PEERS; i++) {
                if (b->pinned[i].fd >= 0 && nentries < entries_cap) {
                    entries[nentries].src_fd = b->pinned[i].fd;
                    entries[nentries].tx_fd = b->mux_tx_fd;
                    entries[nentries].is_prefixed = 0;
                    memcpy(entries[nentries].peer, b->pinned[i].peer, 24);
                    nentries++;
                }
            }
        }
        pthread_mutex_unlock(&g_nl_lock);

        if (wake_rd < 0) break;
        struct pollfd wake_only = { .fd = wake_rd, .events = POLLIN, .revents = 0 };
        struct pollfd *use_pfds = (pfds && pfds_cap >= nentries + 1) ? pfds : &wake_only;
        nfds_t npfds = (use_pfds == pfds) ? (nfds_t)(1 + nentries) : 1;
        use_pfds[0].fd = wake_rd;
        use_pfds[0].events = POLLIN;
        use_pfds[0].revents = 0;
        if (use_pfds == pfds) {
            for (size_t j = 0; j < nentries; j++) {
                use_pfds[1 + j].fd = entries[j].src_fd;
                use_pfds[1 + j].events = POLLIN;
                use_pfds[1 + j].revents = 0;
            }
        }

        int rc = poll(use_pfds, npfds, -1);
        if (rc < 0) {
            if (errno == EINTR) continue;
            (void)poll(NULL, 0, 10);
            continue;
        }
        if (use_pfds[0].revents & POLLIN) {
            uint8_t drain[64];
            while (read(wake_rd, drain, sizeof(drain)) > 0) {}
        }
        if (use_pfds != pfds) continue;

        for (size_t j = 0; j < nentries; j++) {
            short rev = use_pfds[1 + j].revents;
            if (!rev) continue;
            int dead = 0;
            if (rev & POLLIN) {
                for (int k = 0; k < 64; k++) {
                    if (entries[j].is_prefixed) {
                        ssize_t n = recv(entries[j].src_fd, pkt, 24 + 65536, MSG_DONTWAIT);
                        if (n >= 24) {
                            (void)send(entries[j].tx_fd, pkt, (size_t)n, MSG_DONTWAIT);
                        } else if (n == 0) {
                            if (rev & (POLLHUP | POLLERR | POLLNVAL)) dead = 1;
                            break;
                        } else {
                            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                            if (errno == EINTR) continue;
                            dead = 1;
                            break;
                        }
                    } else {
                        memcpy(pkt, entries[j].peer, 24);
                        ssize_t n = recv(entries[j].src_fd, pkt + 24, 65536, MSG_DONTWAIT);
                        if (n >= 0) {
                            if (n == 0 && (rev & (POLLHUP | POLLERR | POLLNVAL))) {
                                dead = 1;
                                break;
                            }
                            (void)send(entries[j].tx_fd, pkt, 24 + (size_t)n, MSG_DONTWAIT);
                        } else {
                            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                            if (errno == EINTR) continue;
                            dead = 1;
                            break;
                        }
                    }
                }
            }
            if (!dead && (rev & (POLLHUP | POLLERR | POLLNVAL))) {
                dead = 1;
            }
            if (dead && !entries[j].is_prefixed) {
                int dead_fd = entries[j].src_fd;
                pthread_mutex_lock(&g_nl_lock);
                for (net_binding_t *b = net_bindings; b; b = b->next) {
                    for (int i = 0; i < NET_PINNED_UDP_MAX_PEERS; i++) {
                        if (b->pinned[i].fd == dead_fd) {
                            b->pinned[i].fd = -1;
                            memset(b->pinned[i].peer, 0, 24);
                            b->pinned[i].last_used = 0;
                            net_udp_mux_retire_fd_locked(dead_fd);
                            break;
                        }
                    }
                }
                pthread_mutex_unlock(&g_nl_lock);
            }
        }
    }
    free(pfds);
    free(entries);
    free(pkt);
    return NULL;
}

static int net_udp_mux_ensure_started_locked(void) {
    if (g_udp_mux_started) return 0;
    int p[2] = { -1, -1 };
    if (pipe(p) < 0) return (int)linux_errno();
    for (int i = 0; i < 2; i++) {
        (void)fcntl(p[i], F_SETFD, FD_CLOEXEC);
        int fl = fcntl(p[i], F_GETFL);
        if (fl >= 0) (void)fcntl(p[i], F_SETFL, fl | O_NONBLOCK);
    }
    g_udp_mux_wake[0] = p[0];
    g_udp_mux_wake[1] = p[1];
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_t tid;
    int rc = pthread_create(&tid, &attr, net_udp_mux_thread, NULL);
    pthread_attr_destroy(&attr);
    if (rc != 0) {
        close(p[0]);
        close(p[1]);
        g_udp_mux_wake[0] = -1;
        g_udp_mux_wake[1] = -1;
        return -LINUX_ENOMEM;
    }
    g_udp_mux_started = 1;
    return 0;
}

static net_binding_t *net_binding_find_locked(hl_open_file_t *of) {
    for (net_binding_t *cur = net_bindings; cur; cur = cur->next) {
        if (cur->of == of) return cur;
    }
    return NULL;
}

static int net_wire_is_unspecified(const uint8_t wire[24]) {
    if (wire[0] == 2) {
        return wire[4] == 0 && wire[5] == 0 && wire[6] == 0 && wire[7] == 0;
    }
    if (wire[0] == 10) {
        for (int i = 4; i < 20; i++) {
            if (wire[i] != 0) return 0;
        }
        return 1;
    }
    return 0;
}

static uint32_t net_wire_to_linux_sa(const uint8_t wire[24], uint8_t sa[28]) {
    memset(sa, 0, 28);
    int v6 = wire[0] == 10;
    memcpy(sa, wire, 4);
    memcpy(sa + (v6 ? 8 : 4), wire + 4, v6 ? 20 : 4);
    return v6 ? 28U : 16U;
}

static int net_read_guest_wire(guest_t *g, uint64_t addr, uint32_t len, uint8_t wire[24],
                               uint8_t sa_out[28], int *v6_out) {
    if (len < 2) return INT32_MIN;
    uint8_t sa[28] = {0};
    if (guest_read(g, addr, sa, 2) < 0) return -LINUX_EFAULT;
    if (sa[1] || (sa[0] != 2 && sa[0] != 10)) return INT32_MIN;
    int v6 = sa[0] == 10;
    size_t size = v6 ? 28 : 16;
    if (len < size) return -LINUX_EINVAL;
    if (guest_read(g, addr, sa, size) < 0) return -LINUX_EFAULT;
    memset(wire, 0, 24);
    memcpy(wire, sa, 4);
    memcpy(wire + 4, sa + (v6 ? 8 : 4), v6 ? 20 : 4);
    if (sa_out) memcpy(sa_out, sa, size);
    if (v6_out) *v6_out = v6;
    return (int)size;
}

static int net_install_virtual_fd(hl_fd_ref_t *ref, int new_fd) {
    if (!ref || !ref->desc || ref->owns_host_fd || ref->host_fd < 0) {
        close(new_fd);
        return -LINUX_EBADF;
    }
    int flags = fcntl(ref->host_fd, F_GETFL);
    int descriptor_flags = fcntl(ref->host_fd, F_GETFD);
    if (flags < 0 || descriptor_flags < 0) {
        int err = (int)linux_errno();
        close(new_fd);
        return err;
    }
    int one = 1;
    (void)setsockopt(new_fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
    int rc = 0;
    if (fcntl(new_fd, F_SETFL, flags & O_NONBLOCK) < 0 ||
        dup2(new_fd, ref->host_fd) < 0 ||
        fcntl(ref->host_fd, F_SETFD, descriptor_flags) < 0) {
        rc = (int)linux_errno();
    }
    close(new_fd);
    return rc;
}

static int net_reserve(hl_fd_ref_t *ref, uint64_t ns, const uint8_t *wire) {
    int type = 0;
    socklen_t len = sizeof(type);
    if (getsockopt(ref->host_fd, SOL_SOCKET, SO_TYPE, &type, &len)) return (int)linux_errno();
    if (type != SOCK_DGRAM && type != SOCK_STREAM) return -LINUX_EOPNOTSUPP;
    net_binding_t *b = net_binding_alloc(ref->of, ns, (type == SOCK_DGRAM) ? 1 : 0);
    if (!b) return -LINUX_ENOMEM;
    b->has_endpoint = 1;
    b->family = (wire[0] == 10) ? AF_INET6 : AF_INET;
    memcpy(b->address, wire, 24);
    b->address[24] = b->is_udp ? 17 : 6;
    int existing_mux = 0;
    pthread_mutex_lock(&g_nl_lock);
    for (net_binding_t *cur = net_bindings; cur; cur = cur->next) {
        if (cur->of == ref->of) {
            if (cur->has_endpoint) {
                pthread_mutex_unlock(&g_nl_lock);
                free(b);
                return -LINUX_EINVAL;
            }
            if (cur->is_udp && cur->mux_tx_fd >= 0) existing_mux = 1;
        }
    }
    pthread_mutex_unlock(&g_nl_lock);

    int mux_virt_rx = -1;
    if (b->is_udp) {
        int rx_fd = -1;
        int rc = net_rpc(ns, NET_UDP_OPEN, b->address, 24, b->address, 24, &rx_fd);
        if (rc != 24 || rx_fd < 0) {
            if (rx_fd >= 0) close(rx_fd);
            free(b);
            return rc < 0 ? rc : -LINUX_EPROTO;
        }
        if (existing_mux) {
            (void)fcntl(rx_fd, F_SETFD, FD_CLOEXEC);
            int fl = fcntl(rx_fd, F_GETFL);
            if (fl >= 0) (void)fcntl(rx_fd, F_SETFL, fl | O_NONBLOCK);
            mux_virt_rx = rx_fd;
        } else {
            int inst = net_install_virtual_fd(ref, rx_fd);
            if (inst < 0) {
                (void)net_rpc(ns, NET_CLOSE, b->address, 25, b->address, 25, NULL);
                free(b);
                return inst;
            }
        }
    } else {
        int rc = net_rpc(ns, NET_BIND, b->address, sizeof(b->address), b->address, 24, NULL);
        if (rc != 24) {
            free(b);
            return rc < 0 ? rc : -LINUX_EPROTO;
        }
    }

    pthread_mutex_lock(&g_nl_lock);
    for (net_binding_t *cur = net_bindings; cur; cur = cur->next) {
        if (cur->of == ref->of) {
            if (cur->has_endpoint) {
                pthread_mutex_unlock(&g_nl_lock);
                if (mux_virt_rx >= 0) close(mux_virt_rx);
                (void)net_rpc(ns, NET_CLOSE, b->address, 25, b->address, 25, NULL);
                free(b);
                return -LINUX_EINVAL;
            }
            cur->ns = b->ns;
            memcpy(cur->address, b->address, sizeof(cur->address));
            cur->is_udp = b->is_udp;
            cur->has_endpoint = 1;
            if (!cur->family) cur->family = b->family;
            if (mux_virt_rx >= 0) {
                if (cur->mux_tx_fd >= 0) {
                    if (cur->virt_rx_fd >= 0) net_udp_mux_retire_fd_locked(cur->virt_rx_fd);
                    cur->virt_rx_fd = mux_virt_rx;
                    int mrc = net_udp_mux_ensure_started_locked();
                    if (mrc < 0) {
                        cur->virt_rx_fd = -1;
                        cur->has_endpoint = 0;
                        pthread_mutex_unlock(&g_nl_lock);
                        close(mux_virt_rx);
                        (void)net_rpc(ns, NET_CLOSE, b->address, 25, b->address, 25, NULL);
                        free(b);
                        return mrc;
                    }
                    net_udp_mux_wake_locked();
                    mux_virt_rx = -1;
                } else {
                    pthread_mutex_unlock(&g_nl_lock);
                    int inst = net_install_virtual_fd(ref, mux_virt_rx);
                    if (inst < 0) {
                        (void)net_rpc(ns, NET_CLOSE, b->address, 25, b->address, 25, NULL);
                        free(b);
                        return inst;
                    }
                    free(b);
                    return 0;
                }
            }
            pthread_mutex_unlock(&g_nl_lock);
            free(b);
            return 0;
        }
    }
    if (mux_virt_rx >= 0) {
        pthread_mutex_unlock(&g_nl_lock);
        close(mux_virt_rx);
        (void)net_rpc(ns, NET_CLOSE, b->address, 25, b->address, 25, NULL);
        free(b);
        return -LINUX_EBADF;
    }
    b->next = net_bindings;
    net_bindings = b;
    pthread_mutex_unlock(&g_nl_lock);
    return 0;
}

static int net_udp_mux_ensure(hl_fd_ref_t *ref, uint64_t ns, int family) {
    int need_virt_dup = 0;
    pthread_mutex_lock(&g_nl_lock);
    net_binding_t *b = net_binding_find_locked(ref->of);
    if (b && b->is_udp && b->mux_tx_fd >= 0) {
        if (!b->family && family) b->family = (uint8_t)family;
        pthread_mutex_unlock(&g_nl_lock);
        return 0;
    }
    if (b && b->is_udp && b->has_endpoint) need_virt_dup = 1;
    pthread_mutex_unlock(&g_nl_lock);

    int pair[2] = { -1, -1 };
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, pair) < 0) return (int)linux_errno();
    net_tune_unix_dgram(pair[0]);
    net_tune_unix_dgram(pair[1]);
    (void)fcntl(pair[1], F_SETFD, FD_CLOEXEC);
    int tx_fl = fcntl(pair[1], F_GETFL);
    if (tx_fl >= 0) (void)fcntl(pair[1], F_SETFL, tx_fl | O_NONBLOCK);

    int saved_virt_rx = -1;
    if (need_virt_dup) {
        saved_virt_rx = fcntl(ref->host_fd, F_DUPFD_CLOEXEC, 0);
        if (saved_virt_rx < 0) {
            int err = (int)linux_errno();
            close(pair[0]);
            close(pair[1]);
            return err;
        }
        int rfl = fcntl(saved_virt_rx, F_GETFL);
        if (rfl >= 0) (void)fcntl(saved_virt_rx, F_SETFL, rfl | O_NONBLOCK);
    }

    int inst = net_install_virtual_fd(ref, pair[0]);
    if (inst < 0) {
        if (saved_virt_rx >= 0) close(saved_virt_rx);
        close(pair[1]);
        return inst;
    }

    pthread_mutex_lock(&g_nl_lock);
    b = net_binding_find_locked(ref->of);
    if (!b) {
        b = net_binding_alloc(ref->of, ns, 1);
        if (!b) {
            pthread_mutex_unlock(&g_nl_lock);
            if (saved_virt_rx >= 0) close(saved_virt_rx);
            close(pair[1]);
            return -LINUX_ENOMEM;
        }
        b->family = (uint8_t)family;
        b->address[0] = (family == AF_INET6) ? 10 : 2;
        b->address[24] = 17;
        b->next = net_bindings;
        net_bindings = b;
    }
    if (b->mux_tx_fd >= 0) {
        pthread_mutex_unlock(&g_nl_lock);
        if (saved_virt_rx >= 0) close(saved_virt_rx);
        close(pair[1]);
        return 0;
    }
    b->mux_tx_fd = pair[1];
    if (!b->family && family) b->family = (uint8_t)family;
    if (b->address[0] == 0) {
        b->address[0] = (family == AF_INET6) ? 10 : 2;
        b->address[24] = 17;
    }
    if (saved_virt_rx >= 0) {
        b->virt_rx_fd = saved_virt_rx;
        int mrc = net_udp_mux_ensure_started_locked();
        if (mrc < 0) {
            b->virt_rx_fd = -1;
            b->mux_tx_fd = -1;
            pthread_mutex_unlock(&g_nl_lock);
            close(saved_virt_rx);
            close(pair[1]);
            return mrc;
        }
        net_udp_mux_wake_locked();
    }
    pthread_mutex_unlock(&g_nl_lock);
    return 0;
}

static int net_udp_pinned_ensure_peer(hl_fd_ref_t *ref, uint64_t ns,
                                      const uint8_t dst_wire[24], int force_reopen) {
    int family = (dst_wire[0] == 10) ? AF_INET6 : AF_INET;
    int mrc = net_udp_mux_ensure(ref, ns, family);
    if (mrc < 0) return mrc;

    pthread_mutex_lock(&g_nl_lock);
    net_binding_t *b = net_binding_find_locked(ref->of);
    if (!b || !b->is_udp || b->mux_tx_fd < 0) {
        pthread_mutex_unlock(&g_nl_lock);
        return -LINUX_EBADF;
    }
    for (int i = 0; i < NET_PINNED_UDP_MAX_PEERS; i++) {
        if (b->pinned[i].fd >= 0 && memcmp(b->pinned[i].peer, dst_wire, 24) == 0) {
            if (!force_reopen) {
                b->pinned[i].last_used = ++b->pinned_seq;
                pthread_mutex_unlock(&g_nl_lock);
                return 0;
            }
            net_udp_mux_retire_fd_locked(b->pinned[i].fd);
            b->pinned[i].fd = -1;
            memset(b->pinned[i].peer, 0, 24);
            b->pinned[i].last_used = 0;
            break;
        }
    }
    pthread_mutex_unlock(&g_nl_lock);

    /* Never use NET_UDP_SOCKET for isolated ns != 0: always request a pinned
     * AF_UNIX DgramRelayPool proxy FD via NET_UDP_CONNECT. */
    int proxy_fd = -1;
    uint8_t wire_reply[24] = {0};
    uint8_t wire_req[24];
    memcpy(wire_req, dst_wire, 24);
    int rc = net_rpc(ns, NET_UDP_CONNECT, wire_req, sizeof(wire_req),
                     wire_reply, sizeof(wire_reply), &proxy_fd);
    if (rc < 0 || proxy_fd < 0) {
        if (proxy_fd >= 0) close(proxy_fd);
        return rc < 0 ? rc : -LINUX_EIO;
    }
    net_tune_unix_dgram(proxy_fd);
    (void)fcntl(proxy_fd, F_SETFD, FD_CLOEXEC);
    int pfl = fcntl(proxy_fd, F_GETFL);
    if (pfl >= 0) (void)fcntl(proxy_fd, F_SETFL, pfl | O_NONBLOCK);

    pthread_mutex_lock(&g_nl_lock);
    b = net_binding_find_locked(ref->of);
    if (!b || !b->is_udp || b->mux_tx_fd < 0) {
        pthread_mutex_unlock(&g_nl_lock);
        close(proxy_fd);
        return -LINUX_EBADF;
    }
    for (int i = 0; i < NET_PINNED_UDP_MAX_PEERS; i++) {
        if (b->pinned[i].fd >= 0 && memcmp(b->pinned[i].peer, dst_wire, 24) == 0) {
            b->pinned[i].last_used = ++b->pinned_seq;
            pthread_mutex_unlock(&g_nl_lock);
            close(proxy_fd);
            return 0;
        }
    }
    int slot = -1;
    uint64_t oldest = UINT64_MAX;
    for (int i = 0; i < NET_PINNED_UDP_MAX_PEERS; i++) {
        if (b->pinned[i].fd < 0) {
            slot = i;
            break;
        }
        if (b->pinned[i].last_used < oldest) {
            oldest = b->pinned[i].last_used;
            slot = i;
        }
    }
    int start_rc = net_udp_mux_ensure_started_locked();
    if (start_rc < 0) {
        pthread_mutex_unlock(&g_nl_lock);
        close(proxy_fd);
        return start_rc;
    }
    if (b->pinned[slot].fd >= 0) {
        net_udp_mux_retire_fd_locked(b->pinned[slot].fd);
    }
    b->pinned[slot].fd = proxy_fd;
    memcpy(b->pinned[slot].peer, dst_wire, 24);
    b->pinned[slot].last_used = ++b->pinned_seq;
    net_udp_mux_wake_locked();
    pthread_mutex_unlock(&g_nl_lock);
    return 0;
}

static int64_t net_udp_send_pinned(hl_fd_ref_t *ref, uint64_t ns,
                                   const uint8_t dst_wire[24],
                                   const uint8_t *payload, size_t len,
                                   int linux_flags) {
    if (len > 65535) return -LINUX_EMSGSIZE;
    uint8_t dummy = 0;
    const void *src = len ? (const void *)payload : (const void *)&dummy;
    int fd_flags = fcntl(ref->host_fd, F_GETFL);
    int nonblock = (fd_flags >= 0 && (fd_flags & O_NONBLOCK)) ||
                   ((linux_flags & 0x40 /* MSG_DONTWAIT */) != 0);

    for (int attempt = 0; attempt < 2; attempt++) {
        int erc = net_udp_pinned_ensure_peer(ref, ns, dst_wire, attempt > 0);
        if (erc < 0) return erc;
        for (;;) {
            pthread_mutex_lock(&g_nl_lock);
            net_binding_t *b = net_binding_find_locked(ref->of);
            int pfd = -1;
            if (b && b->is_udp && b->mux_tx_fd >= 0) {
                for (int i = 0; i < NET_PINNED_UDP_MAX_PEERS; i++) {
                    if (b->pinned[i].fd >= 0 && memcmp(b->pinned[i].peer, dst_wire, 24) == 0) {
                        b->pinned[i].last_used = ++b->pinned_seq;
                        pfd = b->pinned[i].fd;
                        break;
                    }
                }
            }
            if (pfd < 0) {
                pthread_mutex_unlock(&g_nl_lock);
                break; /* Re-acquire peer slot. */
            }
            /* Pinned DgramRelayPool proxy is a connected AF_UNIX socketpair end:
             * always use send() (never sendto() with an AF_INET sockaddr). */
            ssize_t n = send(pfd, src, len, MSG_DONTWAIT);
            int saved = (n < 0) ? errno : 0;
            pthread_mutex_unlock(&g_nl_lock);

            if (n >= 0) return (int64_t)n;
            if (saved == EINTR) continue;
            if (saved == EAGAIN || saved == EWOULDBLOCK || saved == ENOBUFS) {
                if (nonblock) return -LINUX_EAGAIN;
                thread_guest_leave();
                (void)poll(NULL, 0, 1);
                thread_guest_enter();
                if (signal_pending()) return -LINUX_EINTR;
                continue;
            }
            if (attempt == 0 &&
                (saved == EPIPE || saved == ECONNRESET || saved == ENOTCONN ||
                 saved == ECONNREFUSED || saved == EBADF)) {
                break; /* Broker idle relay expired: reopen pinned proxy once. */
            }
            errno = saved;
            return linux_errno();
        }
    }
    return -LINUX_EIO;
}

static int net_ensure_virtual_udp(hl_fd_ref_t *ref, uint64_t ns, uint8_t family_byte,
                                  uint8_t local_out[24], uint64_t *ns_out) {
    pthread_mutex_lock(&g_nl_lock);
    net_binding_t *b = net_binding_find_locked(ref->of);
    if (b && b->is_udp && b->has_endpoint) {
        memcpy(local_out, b->address, 24);
        if (ns_out) *ns_out = b->ns;
        pthread_mutex_unlock(&g_nl_lock);
        return 0;
    }
    pthread_mutex_unlock(&g_nl_lock);

    uint8_t any[24] = {0};
    any[0] = family_byte;
    int rc = net_reserve(ref, ns, any);
    if (rc < 0) return rc;
    pthread_mutex_lock(&g_nl_lock);
    b = net_binding_find_locked(ref->of);
    if (!b || !b->is_udp || !b->has_endpoint) {
        pthread_mutex_unlock(&g_nl_lock);
        return -LINUX_EBADF;
    }
    memcpy(local_out, b->address, 24);
    if (ns_out) *ns_out = b->ns;
    pthread_mutex_unlock(&g_nl_lock);
    return 0;
}

static void net_binding_set_peer(hl_open_file_t *of, uint64_t ns, const uint8_t peer_wire[24],
                                 const uint8_t *local_wire, uint8_t is_udp,
                                 uint8_t peer_is_virtual) {
    if (!of) return;
    pthread_mutex_lock(&g_nl_lock);
    net_binding_t *b = net_binding_find_locked(of);
    if (!b) {
        b = net_binding_alloc(of, ns, is_udp);
        if (b) {
            b->has_endpoint = 0;
            if (local_wire) {
                memcpy(b->address, local_wire, 24);
                b->address[24] = is_udp ? 17 : 6;
            }
            b->next = net_bindings;
            net_bindings = b;
        }
    }
    if (b) {
        memcpy(b->peer, peer_wire, 24);
        b->has_peer = 1;
        b->peer_is_virtual = peer_is_virtual;
    }
    pthread_mutex_unlock(&g_nl_lock);
}

void hl_container_netlink_drop(hl_open_file_t *of) {
    if (!of) return;
    int close_rfd = -1;
    container_netlink_t *victim = NULL;
    uint64_t oid = of->object_id;
    pthread_mutex_lock(&g_nl_lock);
    net_binding_t **bp = &net_bindings;
    while (*bp && (*bp)->of != of) bp = &(*bp)->next;
    net_binding_t *binding = *bp;
    if (binding) {
        *bp = binding->next;
        if (binding->mux_tx_fd >= 0) {
            net_udp_mux_retire_fd_locked(binding->mux_tx_fd);
            binding->mux_tx_fd = -1;
        }
        if (binding->virt_rx_fd >= 0) {
            net_udp_mux_retire_fd_locked(binding->virt_rx_fd);
            binding->virt_rx_fd = -1;
        }
        for (int i = 0; i < NET_PINNED_UDP_MAX_PEERS; i++) {
            if (binding->pinned[i].fd >= 0) {
                net_udp_mux_retire_fd_locked(binding->pinned[i].fd);
                binding->pinned[i].fd = -1;
            }
        }
    }
    container_netlink_t **pp = &g_nl_head;
    while (*pp) {
        container_netlink_t *cur = *pp;
        if (cur->of == of && cur->object_id == oid) {
            *pp = cur->next;
            close_rfd = cur->reply_fd;
            victim = cur;
            break;
        }
        pp = &cur->next;
    }
    pthread_mutex_unlock(&g_nl_lock);
    if (binding) {
        if (binding->has_endpoint)
            (void)net_rpc(binding->ns, NET_CLOSE, binding->address, 25, binding->address, 25, NULL);
        free(binding);
    }
    if (close_rfd >= 0) close(close_rfd);
    free(victim);
}

static void nl_register(hl_open_file_t *of, int protocol, int reply_fd) {
    if (!of) {
        if (reply_fd >= 0) close(reply_fd);
        return;
    }
    int old_rfd = -1;
    pthread_mutex_lock(&g_nl_lock);
    container_netlink_t *slot = nl_find_locked(of);
    if (slot) {
        old_rfd = slot->reply_fd;
    } else {
        slot = calloc(1, sizeof(*slot));
        if (!slot) {
            pthread_mutex_unlock(&g_nl_lock);
            if (reply_fd >= 0) close(reply_fd);
            return;
        }
        slot->next = g_nl_head;
        g_nl_head = slot;
    }
    slot->of = of;
    slot->object_id = of->object_id;
    slot->nl_pid = 0;
    slot->nl_groups = 0;
    slot->net_space = net_space();
    slot->protocol = protocol;
    slot->reply_fd = reply_fd;
    slot->passcred = 0;
    slot->route_sub_id = 0;
    pthread_mutex_unlock(&g_nl_lock);
    if (old_rfd >= 0) close(old_rfd);
}

/* =========================================================================
 * Host-backed virtual network interfaces, NETLINK_ROUTE,
 * SIOCGIF* / SIOCSIF* ioctls, and /sys/class/net + /proc/net + /proc/sys/net
 * ========================================================================= */

#define HL_LINUX_AF_INET             2
#define HL_LINUX_AF_INET6            10

#define HL_LINUX_IFF_UP              0x0001U
#define HL_LINUX_IFF_BROADCAST       0x0002U
#define HL_LINUX_IFF_LOOPBACK        0x0008U
#define HL_LINUX_IFF_POINTOPOINT     0x0010U
#define HL_LINUX_IFF_RUNNING         0x0040U
#define HL_LINUX_IFF_NOARP           0x0080U
#define HL_LINUX_IFF_MULTICAST       0x1000U

#define HL_LINUX_ARPHRD_ETHER        1U
#define HL_LINUX_ARPHRD_LOOPBACK     772U

#define HL_LINUX_NLMSG_ERROR         2U
#define HL_LINUX_NLMSG_DONE          3U
#define HL_LINUX_NLM_F_MULTI         0x0002U
#define HL_LINUX_NLM_F_ACK           0x0004U
#define HL_LINUX_NLM_F_ROOT          0x0100U
#define HL_LINUX_NLM_F_MATCH         0x0200U
#define HL_LINUX_NLM_F_DUMP          (HL_LINUX_NLM_F_ROOT | HL_LINUX_NLM_F_MATCH)
#define HL_LINUX_NLM_F_CREATE        0x0400U
#define HL_LINUX_NLM_F_APPEND        0x0800U

#define HL_LINUX_NETLINK_ADD_MEMBERSHIP  1
#define HL_LINUX_NETLINK_DROP_MEMBERSHIP 2
#define HL_LINUX_RTMGRP_LINK             (1U << 0)
#define HL_LINUX_RTMGRP_IPV4_IFADDR      (1U << 4)
#define HL_LINUX_RTMGRP_IPV4_ROUTE       (1U << 6)
#define HL_LINUX_RTMGRP_IPV6_IFADDR      (1U << 8)
#define HL_LINUX_RTMGRP_IPV6_ROUTE       (1U << 10)

#define HL_LINUX_RTM_NEWLINK         16U
#define HL_LINUX_RTM_DELLINK         17U
#define HL_LINUX_RTM_GETLINK         18U
#define HL_LINUX_RTM_SETLINK         19U
#define HL_LINUX_RTM_NEWADDR         20U
#define HL_LINUX_RTM_DELADDR         21U
#define HL_LINUX_RTM_GETADDR         22U
#define HL_LINUX_RTM_NEWROUTE        24U
#define HL_LINUX_RTM_DELROUTE        25U
#define HL_LINUX_RTM_GETROUTE        26U
#define HL_LINUX_RTM_NEWRULE         32U
#define HL_LINUX_RTM_DELRULE         33U
#define HL_LINUX_RTM_GETRULE         34U

#define HL_LINUX_IFLA_ADDRESS        1U
#define HL_LINUX_IFLA_BROADCAST      2U
#define HL_LINUX_IFLA_IFNAME         3U
#define HL_LINUX_IFLA_MTU            4U
#define HL_LINUX_IFLA_STATS          7U
#define HL_LINUX_IFLA_STATS64        23U
#define HL_LINUX_IFLA_TXQLEN         13U
#define HL_LINUX_IFLA_OPERSTATE      16U
#define HL_LINUX_IFLA_LINKINFO       18U
#define HL_LINUX_IFLA_INFO_KIND      1U
#define HL_LINUX_IFLA_CARRIER        33U
#define HL_LINUX_IF_OPER_UP          6U

#define HL_LINUX_IFA_ADDRESS         1U
#define HL_LINUX_IFA_LOCAL           2U
#define HL_LINUX_IFA_LABEL           3U
#define HL_LINUX_IFA_BROADCAST       4U
#define HL_LINUX_IFA_CACHEINFO       6U
#define HL_LINUX_IFA_FLAGS           8U
#define HL_LINUX_IFA_F_PERMANENT     0x80U

#define HL_LINUX_RT_SCOPE_UNIVERSE   0U
#define HL_LINUX_RT_SCOPE_LINK       253U
#define HL_LINUX_RT_SCOPE_HOST       254U
#define HL_LINUX_RT_TABLE_MAIN       254U
#define HL_LINUX_RT_TABLE_LOCAL      255U
#define HL_LINUX_RTPROT_KERNEL       2U
#define HL_LINUX_RTPROT_BOOT         3U
#define HL_LINUX_RTN_UNICAST         1U
#define HL_LINUX_RTN_LOCAL           2U

#define HL_LINUX_RTA_DST             1U
#define HL_LINUX_RTA_OIF             4U
#define HL_LINUX_RTA_GATEWAY         5U
#define HL_LINUX_RTA_PREFSRC         7U
#define HL_LINUX_RTA_TABLE           15U

#define HL_LINUX_SIOCGIFNAME         0x8910ULL
#define HL_LINUX_SIOCGIFCONF         0x8912ULL
#define HL_LINUX_SIOCGIFFLAGS        0x8913ULL
#define HL_LINUX_SIOCSIFFLAGS        0x8914ULL
#define HL_LINUX_SIOCGIFADDR         0x8915ULL
#define HL_LINUX_SIOCSIFADDR         0x8916ULL
#define HL_LINUX_SIOCGIFBRDADDR      0x8919ULL
#define HL_LINUX_SIOCGIFNETMASK      0x891bULL
#define HL_LINUX_SIOCSIFNETMASK      0x891cULL
#define HL_LINUX_SIOCGIFMTU          0x8921ULL
#define HL_LINUX_SIOCSIFMTU          0x8922ULL
#define HL_LINUX_SIOCGIFHWADDR       0x8927ULL
#define HL_LINUX_SIOCGIFINDEX        0x8933ULL

enum { HL_NET_MAX_IFACES = 64, HL_NET_MAX_V4 = 8, HL_NET_MAX_V6 = 16 };

typedef struct {
    uint32_t ipv4_be, mask4_be, bcast4_be;
    uint8_t prefix4;
} hl_net_v4_t;

typedef struct {
    uint8_t ipv6[16], prefix6, scope6;
} hl_net_v6_t;

/* First ten fields of Linux rtnl_link_stats{,64}, in wire order. */
typedef struct {
    uint64_t rx_packets, tx_packets, rx_bytes, tx_bytes;
    uint64_t rx_errors, tx_errors, rx_dropped, tx_dropped, multicast, collisions;
} hl_net_stats_t;

typedef struct {
    int ifindex;
    char name[16];
    uint32_t flags, mtu, gw4_be, speed;
    uint16_t arphrd;
    uint8_t mac[6];
    hl_net_stats_t stats;
    unsigned n4, n6;
    hl_net_v4_t v4[HL_NET_MAX_V4];
    hl_net_v6_t v6[HL_NET_MAX_V6];
} hl_net_iface_t;

typedef struct {
    uint8_t ifi_family;
    uint8_t __ifi_pad;
    uint16_t ifi_type;
    int32_t ifi_index;
    uint32_t ifi_flags;
    uint32_t ifi_change;
} linux_ifinfomsg_t;

typedef struct {
    uint8_t ifa_family;
    uint8_t ifa_prefixlen;
    uint8_t ifa_flags;
    uint8_t ifa_scope;
    uint32_t ifa_index;
} linux_ifaddrmsg_t;

typedef struct {
    uint32_t ifa_prefered;
    uint32_t ifa_valid;
    uint32_t cstamp;
    uint32_t tstamp;
} linux_ifa_cacheinfo_t;

typedef struct {
    uint8_t rtm_family;
    uint8_t rtm_dst_len;
    uint8_t rtm_src_len;
    uint8_t rtm_tos;
    uint8_t rtm_table;
    uint8_t rtm_protocol;
    uint8_t rtm_scope;
    uint8_t rtm_type;
    uint32_t rtm_flags;
} linux_rtmsg_t;

typedef struct {
    uint16_t nla_len;
    uint16_t nla_type;
} linux_nlattr_t;

typedef struct {
    char ifr_name[16];
    union {
        uint8_t raw[24];
        struct {
            uint16_t family;
            uint16_t port;
            uint32_t addr;
            uint8_t zero[8];
        } sin;
        struct {
            uint16_t family;
            uint8_t data[14];
        } sa;
        int16_t flags;
        int32_t ival;
    } u;
} linux_ifreq_t;

typedef struct {
    int32_t ifc_len;
    uint32_t _pad;
    uint64_t buf_gva;
} linux_ifconf_t;

typedef struct {
    int32_t error;
    linux_nlmsghdr_t msg;
} linux_nlmsgerr_t;

_Static_assert(sizeof(linux_nlmsghdr_t) == 16, "linux_nlmsghdr_t must be 16 bytes");
_Static_assert(sizeof(linux_nlmsgerr_t) == 20, "linux_nlmsgerr_t must be 20 bytes");
_Static_assert(sizeof(linux_nlmsghdr_t) + sizeof(linux_nlmsgerr_t) == 36,
               "NLMSG_ERROR packet must be 36 bytes");
_Static_assert(sizeof(linux_ifinfomsg_t) == 16, "linux_ifinfomsg_t must be 16 bytes");
_Static_assert(sizeof(linux_ifaddrmsg_t) == 8, "linux_ifaddrmsg_t must be 8 bytes");
_Static_assert(sizeof(linux_ifa_cacheinfo_t) == 16, "linux_ifa_cacheinfo_t must be 16 bytes");
_Static_assert(sizeof(linux_rtmsg_t) == 12, "linux_rtmsg_t must be 12 bytes");
_Static_assert(sizeof(linux_nlattr_t) == 4, "linux_nlattr_t must be 4 bytes");
_Static_assert(sizeof(linux_ifreq_t) == 40, "linux_ifreq_t must be 40 bytes");
_Static_assert(sizeof(linux_ifconf_t) == 16, "linux_ifconf_t must be 16 bytes");

static pthread_mutex_t g_net_lock = PTHREAD_MUTEX_INITIALIZER;
typedef struct {
    size_t count;
    int android;
    hl_net_iface_t ifaces[HL_NET_MAX_IFACES];
} hl_net_snapshot_t;

static hl_net_snapshot_t g_net_cache;
static int64_t g_net_cache_ms;

static uint8_t ipv4_mask_prefix(uint32_t mask_be) {
    uint32_t m = ntohl(mask_be);
    uint8_t bits = 0;
    while (m & 0x80000000U) {
        bits++;
        m <<= 1;
    }
    return bits;
}

static uint8_t ipv6_mask_prefix(const uint8_t mask[16]) {
    uint8_t bits = 0;
    for (int i = 0; i < 16; i++) {
        uint8_t b = mask[i];
        if (b == 0xffU) {
            bits = (uint8_t)(bits + 8U);
        } else {
            while (b & 0x80U) {
                bits++;
                b = (uint8_t)(b << 1);
            }
            break;
        }
    }
    return bits;
}

static int darwin_iface_priority(const char *name) {
    if (!name || !name[0]) return 0;
    if (strcmp(name, "en0") == 0) return 400;
    if (strncmp(name, "en", 2) == 0) return 300;
    if (strncmp(name, "bridge", 6) == 0) return 200;
    if (strncmp(name, "utun", 4) == 0) return 50;
    if (strncmp(name, "awdl", 4) == 0 || strncmp(name, "llw", 3) == 0 ||
        strncmp(name, "anpi", 4) == 0 || strncmp(name, "ap", 2) == 0)
        return 10;
    return 150;
}

#ifdef __APPLE__
static uint32_t darwin_default_gateway4(unsigned *index) {
    int mib[] = {CTL_NET, PF_ROUTE, 0, AF_INET, NET_RT_DUMP, 0};
    size_t size = 0;
    if (sysctl(mib, 6, NULL, &size, NULL, 0) < 0 || !size) return 0;
    uint8_t *buf = malloc(size);
    if (!buf) return 0;
    uint32_t gateway = 0;
    if (sysctl(mib, 6, buf, &size, NULL, 0) < 0) goto out;

    for (size_t off = 0; size - off >= sizeof(struct rt_msghdr);) {
        struct rt_msghdr rt;
        memcpy(&rt, buf + off, sizeof(rt));
        if (rt.rtm_msglen < sizeof(rt) || rt.rtm_msglen > size - off) break;
        const uint8_t *addr = buf + off + sizeof(rt);
        size_t len = rt.rtm_msglen - sizeof(rt);
        off += rt.rtm_msglen;
        if (rt.rtm_version != RTM_VERSION ||
            (rt.rtm_flags & (RTF_UP | RTF_GATEWAY | RTF_HOST | RTF_IFSCOPE)) !=
                (RTF_UP | RTF_GATEWAY) ||
            (rt.rtm_addrs & (RTA_DST | RTA_GATEWAY)) != (RTA_DST | RTA_GATEWAY))
            continue;

        /* RTAX_DST and RTAX_GATEWAY come first. Both IPv4 sockaddrs
         * occupy a full, already aligned slot. Masks may be compact. */
        struct sockaddr_in dst, gw;
        if (len < sizeof(dst) + sizeof(gw)) continue;
        memcpy(&dst, addr, sizeof(dst));
        memcpy(&gw, addr + sizeof(dst), sizeof(gw));
        if (dst.sin_len != sizeof(dst) || dst.sin_family != AF_INET ||
            dst.sin_addr.s_addr != INADDR_ANY || gw.sin_len != sizeof(gw) ||
            gw.sin_family != AF_INET || gw.sin_addr.s_addr == INADDR_ANY)
            continue;
        if (rt.rtm_addrs & RTA_NETMASK) {
            const uint8_t *mask = addr + sizeof(dst) + sizeof(gw);
            size_t remaining = len - sizeof(dst) - sizeof(gw);
            if (!remaining || mask[0] > remaining || mask[0] > sizeof(dst)) continue;
            uint32_t bits = 0;
            size_t start = offsetof(struct sockaddr_in, sin_addr);
            if (mask[0] > start) {
                size_t n = mask[0] - start;
                memcpy(&bits, mask + start, n < sizeof(bits) ? n : sizeof(bits));
            }
            if (bits) continue;
        }
        gateway = gw.sin_addr.s_addr;
        if (index) *index = rt.rtm_index;
        break;
    }
out:
    free(buf);
    return gateway;
}
#endif

/* Android's seeded EthernetConfigStore expects eth0, and Android netd's
 * DummyNetwork expects dummy0 (CONFIG_DUMMY=y on Android kernels). */
static void hl_net_android(hl_net_snapshot_t *net) {
    net->android = 1;
    net->count = 3;
    hl_net_iface_t *lo = &net->ifaces[0];
    hl_net_iface_t *eth = &net->ifaces[1];
    hl_net_iface_t *dummy = &net->ifaces[2];
    eth->stats.rx_bytes = eth->stats.tx_bytes = 4096;
    eth->stats.rx_packets = eth->stats.tx_packets = 16;

    dummy->ifindex = 3;
    snprintf(dummy->name, sizeof(dummy->name), "dummy0");
    dummy->flags = HL_LINUX_IFF_UP | HL_LINUX_IFF_BROADCAST |
                   HL_LINUX_IFF_NOARP | HL_LINUX_IFF_RUNNING;
    dummy->mtu = 1500U;
    dummy->arphrd = HL_LINUX_ARPHRD_ETHER;
    dummy->mac[0] = 0x02U;
    dummy->mac[5] = 0x03U;

    lo->ifindex = 1;
    snprintf(lo->name, sizeof(lo->name), "lo");
    lo->flags = HL_LINUX_IFF_UP | HL_LINUX_IFF_LOOPBACK | HL_LINUX_IFF_RUNNING;
    lo->mtu = 65536U;
    lo->arphrd = HL_LINUX_ARPHRD_LOOPBACK;
    lo->n4 = 1;
    lo->v4[0].ipv4_be = htonl(0x7f000001U); /* 127.0.0.1 */
    lo->v4[0].mask4_be = htonl(0xff000000U); /* /8 */
    lo->v4[0].prefix4 = 8U;
    lo->n6 = 1;
    lo->v6[0].ipv6[15] = 1U; /* ::1 */
    lo->v6[0].prefix6 = 128U;
    lo->v6[0].scope6 = HL_LINUX_RT_SCOPE_HOST;

    eth->ifindex = 2;
    snprintf(eth->name, sizeof(eth->name), "eth0");
    eth->flags = HL_LINUX_IFF_UP | HL_LINUX_IFF_BROADCAST |
                 HL_LINUX_IFF_RUNNING | HL_LINUX_IFF_MULTICAST;
    eth->mtu = 1500U;
    eth->arphrd = HL_LINUX_ARPHRD_ETHER;
    eth->mac[0] = 0x02U;
    eth->mac[5] = 0x01U;
    eth->n4 = 1;
    eth->v4[0].ipv4_be = htonl(0x0a00020fU); /* 10.0.2.15 fallback */
    eth->v4[0].mask4_be = htonl(0xffffff00U); /* /24 */
    eth->v4[0].prefix4 = 24U;
    eth->v4[0].bcast4_be = htonl(0x0a0002ffU);
    eth->gw4_be = htonl(0x0a000202U); /* 10.0.2.2 fallback */

    struct ifaddrs *ifa_list = NULL;
    if (getifaddrs(&ifa_list) == 0 && ifa_list) {
        char chosen[IFNAMSIZ] = "";
        int best_prio = -1;
        for (struct ifaddrs *ifa = ifa_list; ifa; ifa = ifa->ifa_next) {
            if (!ifa->ifa_name || !ifa->ifa_addr) continue;
            if ((ifa->ifa_flags & IFF_UP) == 0 || (ifa->ifa_flags & IFF_LOOPBACK) != 0)
                continue;
            if (ifa->ifa_addr->sa_family != AF_INET) continue;
            const struct sockaddr_in *sin =
                (const struct sockaddr_in *)(const void *)ifa->ifa_addr;
            uint32_t ip_h = ntohl(sin->sin_addr.s_addr);
            if ((ip_h >> 24) == 127U || (ip_h >> 16) == 0xa9feU || ip_h == 0U)
                continue;
            int prio = darwin_iface_priority(ifa->ifa_name);
            if (prio > best_prio) {
                best_prio = prio;
                snprintf(chosen, sizeof(chosen), "%s", ifa->ifa_name);
                eth->v4[0].ipv4_be = sin->sin_addr.s_addr;
                uint32_t mask_be = htonl(0xffffff00U);
                if (ifa->ifa_netmask && ifa->ifa_netmask->sa_family == AF_INET) {
                    const struct sockaddr_in *msin =
                        (const struct sockaddr_in *)(const void *)ifa->ifa_netmask;
                    if (msin->sin_addr.s_addr != 0U) mask_be = msin->sin_addr.s_addr;
                }
                eth->v4[0].mask4_be = mask_be;
                eth->v4[0].prefix4 = ipv4_mask_prefix(mask_be);
                if (eth->v4[0].prefix4 == 0U) {
                    eth->v4[0].mask4_be = htonl(0xffffff00U);
                    eth->v4[0].prefix4 = 24U;
                }
                eth->v4[0].bcast4_be = (eth->v4[0].ipv4_be & eth->v4[0].mask4_be) | ~eth->v4[0].mask4_be;
                uint32_t net_h = ntohl(eth->v4[0].ipv4_be) & ntohl(eth->v4[0].mask4_be);
                uint32_t gw_h = (eth->v4[0].prefix4 < 31U) ? (net_h | 1U) : ntohl(eth->v4[0].ipv4_be);
                if (gw_h == ntohl(eth->v4[0].ipv4_be) && eth->v4[0].prefix4 < 31U) {
                    gw_h = net_h | 2U;
                }
                eth->gw4_be = htonl(gw_h);
            }
        }
        if (chosen[0] != '\0') {
#ifdef __APPLE__
            uint32_t gateway = darwin_default_gateway4(NULL);
            if (gateway) eth->gw4_be = gateway;
#endif
            int best_v6_prio = -1;
            for (struct ifaddrs *ifa = ifa_list; ifa; ifa = ifa->ifa_next) {
                if (!ifa->ifa_name || !ifa->ifa_addr) continue;
                if (strcmp(ifa->ifa_name, chosen) != 0) continue;
                if (ifa->ifa_addr->sa_family == AF_LINK) {
                    const struct sockaddr_dl *sdl =
                        (const struct sockaddr_dl *)(const void *)ifa->ifa_addr;
                    if (sdl->sdl_alen == 6) {
                        const uint8_t *ll = (const uint8_t *)LLADDR(sdl);
                        memcpy(eth->mac, ll, 6);
                    }
                } else if (ifa->ifa_addr->sa_family == AF_INET6) {
                    const struct sockaddr_in6 *sin6 =
                        (const struct sockaddr_in6 *)(const void *)ifa->ifa_addr;
                    const uint8_t *b = sin6->sin6_addr.s6_addr;
                    /* Skip loopback and link-local fe80::/10. */
                    if (b[0] == 0xfeU && (b[1] & 0xc0U) == 0x80U) continue;
                    int is_lo6 = 1;
                    for (int k = 0; k < 15; k++) if (b[k] != 0) { is_lo6 = 0; break; }
                    if (is_lo6 && (b[15] == 0U || b[15] == 1U)) continue;
                    int v6_prio = ((b[0] & 0xe0U) == 0x20U) ? 2 : 1; /* Global > ULA */
                    if (v6_prio > best_v6_prio) {
                        best_v6_prio = v6_prio;
                        eth->n6 = 1;
                        memcpy(eth->v6[0].ipv6, b, 16);
                        eth->v6[0].prefix6 = 64U;
                        if (ifa->ifa_netmask && ifa->ifa_netmask->sa_family == AF_INET6) {
                            const struct sockaddr_in6 *msin6 =
                                (const struct sockaddr_in6 *)(const void *)ifa->ifa_netmask;
                            uint8_t p6 = ipv6_mask_prefix(msin6->sin6_addr.s6_addr);
                            if (p6 > 0U && p6 <= 128U) eth->v6[0].prefix6 = p6;
                        }
                        eth->v6[0].scope6 = HL_LINUX_RT_SCOPE_UNIVERSE;
                    }
                }
            }
        }
        freeifaddrs(ifa_list);
    }
}

static const hl_net_iface_t *hl_net_find_name(const hl_net_snapshot_t *net, const char *name) {
    for (size_t i = 0; i < net->count; i++)
        if (!strcmp(net->ifaces[i].name, name)) return &net->ifaces[i];
    return NULL;
}

static const hl_net_iface_t *hl_net_find_index(const hl_net_snapshot_t *net, int index) {
    for (size_t i = 0; i < net->count; i++)
        if (net->ifaces[i].ifindex == index) return &net->ifaces[i];
    return NULL;
}

static void hl_net_collect(hl_net_snapshot_t *net, const struct ifaddrs *list) {
    for (const struct ifaddrs *a = list; a; a = a->ifa_next) {
        if (!a->ifa_name || !a->ifa_addr) continue;
        const char *name = !strcmp(a->ifa_name, "lo0") ? "lo" : a->ifa_name;
        size_t i = 0;
        while (i < net->count && strcmp(net->ifaces[i].name, name)) i++;
        if (i == HL_NET_MAX_IFACES) continue;
        hl_net_iface_t *f = &net->ifaces[i];
        if (i == net->count) {
            unsigned idx = if_nametoindex(a->ifa_name);
            if (!idx) continue; /* Disappeared during enumeration. */
            net->count++;
            f->ifindex = (int)idx;
            snprintf(f->name, sizeof(f->name), "%s", name);
            unsigned flags = a->ifa_flags;
            f->flags = ((flags & IFF_UP) ? HL_LINUX_IFF_UP : 0) |
                       ((flags & IFF_RUNNING) ? HL_LINUX_IFF_RUNNING : 0) |
                       ((flags & IFF_LOOPBACK) ? HL_LINUX_IFF_LOOPBACK : 0) |
                       ((flags & IFF_POINTOPOINT) ? HL_LINUX_IFF_POINTOPOINT : 0) |
                       ((flags & IFF_BROADCAST) ? HL_LINUX_IFF_BROADCAST : 0) |
                       ((flags & IFF_MULTICAST) ? HL_LINUX_IFF_MULTICAST : 0);
            f->arphrd = (flags & IFF_LOOPBACK) ? HL_LINUX_ARPHRD_LOOPBACK :
                        (flags & IFF_POINTOPOINT) ? 65534U : HL_LINUX_ARPHRD_ETHER;
        }
        int family = a->ifa_addr->sa_family;
        if (family == AF_LINK) {
            const struct sockaddr_dl *dl = (const void *)a->ifa_addr;
            if (dl->sdl_alen == 6 && offsetof(struct sockaddr_dl, sdl_data) + dl->sdl_nlen + 6 <= dl->sdl_len)
                memcpy(f->mac, LLADDR(dl), 6);
            if (!a->ifa_data) continue;
            struct if_data d;
            memcpy(&d, a->ifa_data, sizeof(d));
            f->mtu = d.ifi_mtu;
            f->speed = d.ifi_baudrate / 1000000U;
            f->stats = (hl_net_stats_t){
                .rx_bytes = d.ifi_ibytes, .rx_packets = d.ifi_ipackets,
                .rx_errors = d.ifi_ierrors, .rx_dropped = d.ifi_iqdrops,
                .multicast = d.ifi_imcasts, .collisions = d.ifi_collisions,
                .tx_bytes = d.ifi_obytes, .tx_packets = d.ifi_opackets,
                .tx_errors = d.ifi_oerrors
            };
        } else if (family == AF_INET && f->n4 < HL_NET_MAX_V4) {
            hl_net_v4_t *v = &f->v4[f->n4++];
            const struct sockaddr_in *ip = (const void *)a->ifa_addr;
            const struct sockaddr_in *mask = (const void *)a->ifa_netmask;
            v->ipv4_be = ip->sin_addr.s_addr;
            v->mask4_be = mask ? mask->sin_addr.s_addr : UINT32_MAX;
            v->prefix4 = ipv4_mask_prefix(v->mask4_be);
            if (a->ifa_flags & IFF_BROADCAST) {
                const struct sockaddr_in *bc = (const void *)a->ifa_broadaddr;
                v->bcast4_be = bc ? bc->sin_addr.s_addr : v->ipv4_be | ~v->mask4_be;
            }
        } else if (family == AF_INET6 && f->n6 < HL_NET_MAX_V6) {
            hl_net_v6_t *v = &f->v6[f->n6++];
            const struct sockaddr_in6 *ip = (const void *)a->ifa_addr;
            const struct sockaddr_in6 *mask = (const void *)a->ifa_netmask;
            v->prefix6 = mask ? ipv6_mask_prefix(mask->sin6_addr.s6_addr) : 128;
            uint8_t *b = v->ipv6;
            memcpy(b, ip->sin6_addr.s6_addr, 16);
            /* Darwin embeds the zone in the second word of scoped addresses. */
            if ((b[0] == 0xfe && (b[1] & 0xc0) == 0x80) || (b[0] == 0xff && b[1] == 2)) {
                b[2] = b[3] = 0;
                v->scope6 = HL_LINUX_RT_SCOPE_LINK;
            } else {
                v->scope6 = IN6_IS_ADDR_LOOPBACK(&ip->sin6_addr) ?
                    HL_LINUX_RT_SCOPE_HOST : HL_LINUX_RT_SCOPE_UNIVERSE;
            }
        }
    }
}

#ifdef __APPLE__
static void darwin_net_apply_stats64(hl_net_iface_t *f, const struct if_data64 *d,
                                     uint32_t snd_drops) {
    f->speed = (uint32_t)(d->ifi_baudrate / 1000000U);
    f->stats = (hl_net_stats_t){
        .rx_bytes = d->ifi_ibytes, .rx_packets = d->ifi_ipackets,
        .rx_errors = d->ifi_ierrors, .rx_dropped = d->ifi_iqdrops,
        .multicast = d->ifi_imcasts, .collisions = d->ifi_collisions,
        .tx_bytes = d->ifi_obytes, .tx_packets = d->ifi_opackets,
        .tx_errors = d->ifi_oerrors, .tx_dropped = snd_drops
    };
}

/* AF_LINK if_data counters wrap every 4 GiB, and NET_RT_IFLIST2 truncates and
 * quantizes byte counters to 1 KiB for non-Apple-signed binaries (rdar://106029568).
 * Query per-interface IFMIB_IFDATA first for true 64-bit counters, falling back
 * to NET_RT_IFLIST2 only for interfaces whose IFMIB_IFDATA query failed. */
static void darwin_net_stats64(hl_net_snapshot_t *net) {
    uint8_t filled[HL_NET_MAX_IFACES] = {0};
    int missing = 0;

    for (size_t i = 0; i < net->count; i++) {
        hl_net_iface_t *f = &net->ifaces[i];
        int mib[6] = {
            CTL_NET, PF_LINK, NETLINK_GENERIC,
            IFMIB_IFDATA, f->ifindex, IFDATA_GENERAL
        };
        struct ifmibdata ifmd = {0};
        size_t len = sizeof(ifmd);
        if (sysctl(mib, 6, &ifmd, &len, NULL, 0) == 0 &&
            len >= offsetof(struct ifmibdata, ifmd_data) + sizeof(struct if_data64)) {
            darwin_net_apply_stats64(f, &ifmd.ifmd_data, (uint32_t)ifmd.ifmd_snd_drops);
            filled[i] = 1;
        } else {
            missing = 1;
        }
    }

    if (!missing) return;

    int mib[] = {CTL_NET, PF_ROUTE, 0, 0, NET_RT_IFLIST2, 0};
    size_t size = 0;
    uint8_t *buf = NULL;
    for (int attempt = 0; attempt < 3; attempt++) {
        if (sysctl(mib, 6, NULL, &size, NULL, 0) < 0 || !size) {
            free(buf);
            return;
        }
        size += size / 4 + 4096U;
        uint8_t *next = realloc(buf, size);
        if (!next) {
            free(buf);
            return;
        }
        buf = next;
        if (sysctl(mib, 6, buf, &size, NULL, 0) == 0) break;
        if (errno != ENOMEM || attempt == 2) {
            free(buf);
            return;
        }
    }
    if (buf) {
        for (size_t off = 0; size - off >= 4;) {
            uint16_t len;
            memcpy(&len, buf + off, sizeof(len));
            if (len < 4 || len > size - off) break;
            const uint8_t *record = buf + off;
            off += len;
            if (record[2] != RTM_VERSION || record[3] != RTM_IFINFO2 ||
                len < sizeof(struct if_msghdr2)) continue;
            struct if_msghdr2 msg;
            memcpy(&msg, record, sizeof(msg));
            for (size_t i = 0; i < net->count; i++) {
                if (filled[i]) continue;
                hl_net_iface_t *f = &net->ifaces[i];
                if (f->ifindex != msg.ifm_index) continue;
                darwin_net_apply_stats64(f, &msg.ifm_data, (uint32_t)msg.ifm_snd_drops);
                break;
            }
        }
    }
    free(buf);
}
#endif

#define HL_NET_MAX_DUMMIES 8
static hl_net_iface_t g_dummy_ifaces[HL_NET_MAX_DUMMIES];
static int g_dummy_active[HL_NET_MAX_DUMMIES];
static int g_dummy_next_idx = 100;

static void hl_net_upsert_dummy(const char *name, uint32_t flags, uint32_t mtu) {
    if (!name || !name[0]) return;
    pthread_mutex_lock(&g_net_lock);
    int slot = -1;
    for (int i = 0; i < HL_NET_MAX_DUMMIES; i++) {
        if (g_dummy_active[i] && strcmp(g_dummy_ifaces[i].name, name) == 0) {
            slot = i;
            break;
        }
        if (slot < 0 && !g_dummy_active[i]) slot = i;
    }
    if (slot >= 0) {
        if (!g_dummy_active[slot]) {
            memset(&g_dummy_ifaces[slot], 0, sizeof(g_dummy_ifaces[slot]));
            g_dummy_active[slot] = 1;
            g_dummy_ifaces[slot].ifindex = g_dummy_next_idx++;
            snprintf(g_dummy_ifaces[slot].name, sizeof(g_dummy_ifaces[slot].name), "%s", name);
            g_dummy_ifaces[slot].arphrd = HL_LINUX_ARPHRD_ETHER;
            g_dummy_ifaces[slot].mtu = mtu ? mtu : 1500U;
            g_dummy_ifaces[slot].flags = flags ? flags :
                (HL_LINUX_IFF_UP | HL_LINUX_IFF_BROADCAST | HL_LINUX_IFF_NOARP | HL_LINUX_IFF_RUNNING);
            g_dummy_ifaces[slot].mac[0] = 0x02U;
            g_dummy_ifaces[slot].mac[5] = (uint8_t)(0x10U + (uint8_t)slot);
        } else {
            if (flags) g_dummy_ifaces[slot].flags = flags;
            if (mtu) g_dummy_ifaces[slot].mtu = mtu;
        }
        g_net_cache_ms = 0;
    }
    pthread_mutex_unlock(&g_net_lock);
}

static void hl_net_remove_dummy(const char *name, int ifindex) {
    pthread_mutex_lock(&g_net_lock);
    for (int i = 0; i < HL_NET_MAX_DUMMIES; i++) {
        if (!g_dummy_active[i]) continue;
        if ((name && name[0] && strcmp(g_dummy_ifaces[i].name, name) == 0) ||
            (ifindex > 0 && g_dummy_ifaces[i].ifindex == ifindex)) {
            g_dummy_active[i] = 0;
            g_net_cache_ms = 0;
            break;
        }
    }
    pthread_mutex_unlock(&g_net_lock);
}

static void hl_net_merge_dummies_locked(hl_net_snapshot_t *net) {
    for (int i = 0; i < HL_NET_MAX_DUMMIES && net->count < HL_NET_MAX_IFACES; i++) {
        if (!g_dummy_active[i]) continue;
        if (hl_net_find_name(net, g_dummy_ifaces[i].name)) continue;
        net->ifaces[net->count++] = g_dummy_ifaces[i];
    }
}

static void hl_net_snapshot(hl_net_snapshot_t *out) {
    pthread_mutex_lock(&g_net_lock);
    int64_t now = net_now_ms();
    const char *mode = getenv("HL_NET_ANDROID_ETH0");
    int android = mode && !strcmp(mode, "1");
    if (now <= 0 || g_net_cache_ms <= 0 || android != g_net_cache.android ||
        now - g_net_cache_ms >= (android ? 5000U : 250U)) {
        struct ifaddrs *list = NULL;
        if (android || getifaddrs(&list) == 0) {
            memset(&g_net_cache, 0, sizeof(g_net_cache));
            if (android) {
                hl_net_android(&g_net_cache);
            } else {
                hl_net_collect(&g_net_cache, list);
                if (list) freeifaddrs(list);
#ifdef __APPLE__
                darwin_net_stats64(&g_net_cache);
                unsigned index = 0;
                uint32_t gw = darwin_default_gateway4(&index);
                for (size_t i = 0; i < g_net_cache.count; i++)
                    if (g_net_cache.ifaces[i].ifindex == (int)index)
                        g_net_cache.ifaces[i].gw4_be = gw;
#endif
            }
            hl_net_merge_dummies_locked(&g_net_cache);
            g_net_cache_ms = now;
        }
    }
    *out = g_net_cache;
    pthread_mutex_unlock(&g_net_lock);
}

typedef struct {
    uint8_t buf[3584];
    size_t len;
    int reply_fd;
} nl_batch_t;

static void nl_batch_flush(nl_batch_t *b) {
    if (b->len > 0 && b->reply_fd >= 0) {
        (void)send(b->reply_fd, b->buf, b->len, MSG_DONTWAIT);
    }
    b->len = 0;
}

static void nl_batch_push(nl_batch_t *b, const uint8_t *msg, size_t msg_len) {
    size_t aligned = (msg_len + 3U) & ~3U;
    if (aligned > sizeof(b->buf)) return;
    if (b->len + aligned > sizeof(b->buf)) {
        nl_batch_flush(b);
    }
    memcpy(b->buf + b->len, msg, msg_len);
    if (aligned > msg_len) {
        memset(b->buf + b->len + msg_len, 0, aligned - msg_len);
    }
    b->len += aligned;
}

static size_t nl_attr_append(uint8_t *msg, size_t pos, size_t cap,
                             uint16_t type, const void *val, size_t vlen) {
    size_t raw = sizeof(linux_nlattr_t) + vlen;
    size_t aligned = (raw + 3U) & ~3U;
    if (pos + aligned > cap) return pos;
    linux_nlattr_t hdr;
    hdr.nla_len = (uint16_t)raw;
    hdr.nla_type = type;
    memcpy(msg + pos, &hdr, sizeof(hdr));
    if (vlen > 0 && val) {
        memcpy(msg + pos + sizeof(hdr), val, vlen);
    }
    if (aligned > raw) {
        memset(msg + pos + raw, 0, aligned - raw);
    }
    return pos + aligned;
}

static void nl_emit_error(nl_batch_t *b, const linux_nlmsghdr_t *req,
                          uint32_t dst_pid, int32_t err_code) {
    struct {
        linux_nlmsghdr_t h;
        linux_nlmsgerr_t err;
    } ack;
    _Static_assert(sizeof(ack) == 36, "NLMSG_ERROR ACK must be 36 bytes");
    memset(&ack, 0, sizeof(ack));
    ack.h.nlmsg_len = (uint32_t)sizeof(ack);
    ack.h.nlmsg_type = (uint16_t)HL_LINUX_NLMSG_ERROR;
    ack.h.nlmsg_flags = 0;
    ack.h.nlmsg_seq = req->nlmsg_seq;
    ack.h.nlmsg_pid = dst_pid;
    ack.err.error = err_code;
    ack.err.msg = *req;
    nl_batch_push(b, (const uint8_t *)&ack, sizeof(ack));
}

static void nl_emit_done(nl_batch_t *b, const linux_nlmsghdr_t *req, uint32_t dst_pid) {
    struct {
        linux_nlmsghdr_t h;
        int32_t err;
    } done;
    memset(&done, 0, sizeof(done));
    done.h.nlmsg_len = (uint32_t)sizeof(done);
    done.h.nlmsg_type = (uint16_t)HL_LINUX_NLMSG_DONE;
    done.h.nlmsg_flags = (uint16_t)HL_LINUX_NLM_F_MULTI;
    done.h.nlmsg_seq = req->nlmsg_seq;
    done.h.nlmsg_pid = dst_pid;
    done.err = 0;
    nl_batch_push(b, (const uint8_t *)&done, sizeof(done));
}

static void nl_emit_newlink(nl_batch_t *b, const linux_nlmsghdr_t *req,
                            uint32_t dst_pid, uint16_t nl_flags,
                            const hl_net_iface_t *iface, int android) {
    uint8_t msg[512];
    memset(msg, 0, sizeof(msg));
    size_t pos = sizeof(linux_nlmsghdr_t);

    linux_ifinfomsg_t ifi;
    memset(&ifi, 0, sizeof(ifi));
    ifi.ifi_family = 0; /* AF_UNSPEC */
    ifi.ifi_type = iface->arphrd;
    ifi.ifi_index = iface->ifindex;
    ifi.ifi_flags = iface->flags;
    ifi.ifi_change = 0;
    memcpy(msg + pos, &ifi, sizeof(ifi));
    pos += sizeof(ifi);

    size_t nlen = strlen(iface->name) + 1U;
    pos = nl_attr_append(msg, pos, sizeof(msg), (uint16_t)HL_LINUX_IFLA_IFNAME, iface->name, nlen);
    uint32_t mtu = iface->mtu;
    pos = nl_attr_append(msg, pos, sizeof(msg), (uint16_t)HL_LINUX_IFLA_MTU, &mtu, sizeof(mtu));
    uint32_t txq = 1000U;
    pos = nl_attr_append(msg, pos, sizeof(msg), (uint16_t)HL_LINUX_IFLA_TXQLEN, &txq, sizeof(txq));
    uint8_t carrier = !!(iface->flags & HL_LINUX_IFF_RUNNING);
    uint8_t oper = carrier && (iface->flags & HL_LINUX_IFF_UP) ? HL_LINUX_IF_OPER_UP : 2U;
    pos = nl_attr_append(msg, pos, sizeof(msg), (uint16_t)HL_LINUX_IFLA_OPERSTATE, &oper, sizeof(oper));
    pos = nl_attr_append(msg, pos, sizeof(msg), (uint16_t)HL_LINUX_IFLA_CARRIER, &carrier, sizeof(carrier));
    pos = nl_attr_append(msg, pos, sizeof(msg), (uint16_t)HL_LINUX_IFLA_ADDRESS, iface->mac, 6U);
    uint8_t bcast_mac[6];
    memset(bcast_mac, (iface->arphrd == HL_LINUX_ARPHRD_ETHER) ? 0xff : 0x00, sizeof(bcast_mac));
    pos = nl_attr_append(msg, pos, sizeof(msg), (uint16_t)HL_LINUX_IFLA_BROADCAST, bcast_mac, 6U);

    if (!android) {
        uint64_t stats64[25] = {0};
        uint32_t stats[24] = {0};
        memcpy(stats64, &iface->stats, sizeof(iface->stats));
        for (size_t i = 0; i < 24; i++) stats[i] = (uint32_t)stats64[i];
        pos = nl_attr_append(msg, pos, sizeof(msg), HL_LINUX_IFLA_STATS64, stats64, sizeof(stats64));
        pos = nl_attr_append(msg, pos, sizeof(msg), HL_LINUX_IFLA_STATS, stats, sizeof(stats));
    }

    linux_nlmsghdr_t hdr;
    hdr.nlmsg_len = (uint32_t)pos;
    hdr.nlmsg_type = (uint16_t)HL_LINUX_RTM_NEWLINK;
    hdr.nlmsg_flags = nl_flags;
    hdr.nlmsg_seq = req->nlmsg_seq;
    hdr.nlmsg_pid = dst_pid;
    memcpy(msg, &hdr, sizeof(hdr));
    nl_batch_push(b, msg, pos);
}

static void nl_emit_newaddr_v4(nl_batch_t *b, const linux_nlmsghdr_t *req,
                               uint32_t dst_pid, uint16_t nl_flags,
                               const hl_net_iface_t *iface, const hl_net_v4_t *v) {
    uint8_t msg[192];
    memset(msg, 0, sizeof(msg));
    size_t pos = sizeof(linux_nlmsghdr_t);

    linux_ifaddrmsg_t ifa;
    memset(&ifa, 0, sizeof(ifa));
    ifa.ifa_family = HL_LINUX_AF_INET;
    ifa.ifa_prefixlen = v->prefix4;
    ifa.ifa_flags = (uint8_t)HL_LINUX_IFA_F_PERMANENT;
    ifa.ifa_scope = (iface->flags & HL_LINUX_IFF_LOOPBACK)
        ? (uint8_t)HL_LINUX_RT_SCOPE_HOST
        : (uint8_t)HL_LINUX_RT_SCOPE_UNIVERSE;
    ifa.ifa_index = (uint32_t)iface->ifindex;
    memcpy(msg + pos, &ifa, sizeof(ifa));
    pos += sizeof(ifa);

    pos = nl_attr_append(msg, pos, sizeof(msg), (uint16_t)HL_LINUX_IFA_ADDRESS, &v->ipv4_be, 4U);
    pos = nl_attr_append(msg, pos, sizeof(msg), (uint16_t)HL_LINUX_IFA_LOCAL, &v->ipv4_be, 4U);
    if (v->bcast4_be != 0U) {
        pos = nl_attr_append(msg, pos, sizeof(msg), (uint16_t)HL_LINUX_IFA_BROADCAST, &v->bcast4_be, 4U);
    }
    pos = nl_attr_append(msg, pos, sizeof(msg), (uint16_t)HL_LINUX_IFA_LABEL,
                         iface->name, strlen(iface->name) + 1U);
    uint32_t ifa_flags = (uint32_t)HL_LINUX_IFA_F_PERMANENT;
    pos = nl_attr_append(msg, pos, sizeof(msg), (uint16_t)HL_LINUX_IFA_FLAGS,
                         &ifa_flags, sizeof(ifa_flags));
    linux_ifa_cacheinfo_t ci = { 0xFFFFFFFFU, 0xFFFFFFFFU, 100U, 100U };
    pos = nl_attr_append(msg, pos, sizeof(msg), (uint16_t)HL_LINUX_IFA_CACHEINFO,
                         &ci, sizeof(ci));

    linux_nlmsghdr_t hdr;
    hdr.nlmsg_len = (uint32_t)pos;
    hdr.nlmsg_type = (uint16_t)HL_LINUX_RTM_NEWADDR;
    hdr.nlmsg_flags = nl_flags;
    hdr.nlmsg_seq = req->nlmsg_seq;
    hdr.nlmsg_pid = dst_pid;
    memcpy(msg, &hdr, sizeof(hdr));
    nl_batch_push(b, msg, pos);
}

static void nl_emit_newaddr_v6(nl_batch_t *b, const linux_nlmsghdr_t *req,
                               uint32_t dst_pid, uint16_t nl_flags,
                               const hl_net_iface_t *iface, const hl_net_v6_t *v) {
    uint8_t msg[192];
    memset(msg, 0, sizeof(msg));
    size_t pos = sizeof(linux_nlmsghdr_t);

    linux_ifaddrmsg_t ifa;
    memset(&ifa, 0, sizeof(ifa));
    ifa.ifa_family = HL_LINUX_AF_INET6;
    ifa.ifa_prefixlen = v->prefix6;
    ifa.ifa_flags = (uint8_t)HL_LINUX_IFA_F_PERMANENT;
    ifa.ifa_scope = v->scope6;
    ifa.ifa_index = (uint32_t)iface->ifindex;
    memcpy(msg + pos, &ifa, sizeof(ifa));
    pos += sizeof(ifa);

    pos = nl_attr_append(msg, pos, sizeof(msg), (uint16_t)HL_LINUX_IFA_ADDRESS, v->ipv6, 16U);
    /* Match Linux inet6_fill_ifaddr(): emit IFA_LOCAL for IPv6 only on
     * point-to-point (non-broadcast) links such as utun*, where glibc
     * getifaddrs() reads IFA_LOCAL for ifa_addr and IFA_ADDRESS for
     * ifa_dstaddr. On broadcast interfaces (eth0/en0), emitting both causes
     * Android Bionic getifaddrs() to populate ifa_broadaddr with an AF_INET6
     * sockaddr, crashing libcore NetworkInterface.getAll() with a
     * ClassCastException to Inet4Address. */
    if ((iface->flags & HL_LINUX_IFF_POINTOPOINT) != 0U &&
        (iface->flags & HL_LINUX_IFF_BROADCAST) == 0U) {
        pos = nl_attr_append(msg, pos, sizeof(msg), (uint16_t)HL_LINUX_IFA_LOCAL, v->ipv6, 16U);
    }
    uint32_t ifa_flags = (uint32_t)HL_LINUX_IFA_F_PERMANENT;
    pos = nl_attr_append(msg, pos, sizeof(msg), (uint16_t)HL_LINUX_IFA_FLAGS,
                         &ifa_flags, sizeof(ifa_flags));
    linux_ifa_cacheinfo_t ci = { 0xFFFFFFFFU, 0xFFFFFFFFU, 100U, 100U };
    pos = nl_attr_append(msg, pos, sizeof(msg), (uint16_t)HL_LINUX_IFA_CACHEINFO,
                         &ci, sizeof(ci));

    linux_nlmsghdr_t hdr;
    hdr.nlmsg_len = (uint32_t)pos;
    hdr.nlmsg_type = (uint16_t)HL_LINUX_RTM_NEWADDR;
    hdr.nlmsg_flags = nl_flags;
    hdr.nlmsg_seq = req->nlmsg_seq;
    hdr.nlmsg_pid = dst_pid;
    memcpy(msg, &hdr, sizeof(hdr));
    nl_batch_push(b, msg, pos);
}

static void hl_net_subnet6(const hl_net_v6_t *v, uint8_t dst[16]) {
    for (int i = 0; i < 16; i++) {
        int bits = v->prefix6 - 8 * i;
        dst[i] = bits <= 0 ? 0 : bits >= 8 ? v->ipv6[i] : v->ipv6[i] & (0xffU << (8 - bits));
    }
}

/* Aliases and IPv6 privacy addresses can share one connected route. */
static int hl_net_first_subnet4(const hl_net_iface_t *f, unsigned j) {
    const hl_net_v4_t *v = &f->v4[j];
    for (unsigned i = 0; i < j; i++)
        if (f->v4[i].mask4_be == v->mask4_be &&
            !((f->v4[i].ipv4_be ^ v->ipv4_be) & v->mask4_be)) return 0;
    return 1;
}

static int hl_net_first_subnet6(const hl_net_iface_t *f, unsigned j, uint8_t dst[16]) {
    hl_net_subnet6(&f->v6[j], dst);
    for (unsigned i = 0; i < j; i++) {
        if (f->v6[i].prefix6 != f->v6[j].prefix6) continue;
        uint8_t previous[16];
        hl_net_subnet6(&f->v6[i], previous);
        if (!memcmp(previous, dst, 16)) return 0;
    }
    return 1;
}

static void nl_emit_newroute(nl_batch_t *b, const linux_nlmsghdr_t *req, uint32_t dst_pid,
                             const hl_net_iface_t *iface, uint8_t family, uint8_t dst_len,
                             const void *dst, const void *src) {
    int local = !!(iface->flags & HL_LINUX_IFF_LOOPBACK);
    uint32_t oif = (uint32_t)iface->ifindex;
    size_t width = family == HL_LINUX_AF_INET ? 4 : 16;
    uint8_t msg[160];
    memset(msg, 0, sizeof(msg));
    size_t pos = sizeof(linux_nlmsghdr_t);

    linux_rtmsg_t rtm;
    memset(&rtm, 0, sizeof(rtm));
    rtm.rtm_family = family;
    rtm.rtm_dst_len = dst_len;
    rtm.rtm_table = local ? HL_LINUX_RT_TABLE_LOCAL : HL_LINUX_RT_TABLE_MAIN;
    rtm.rtm_protocol = dst ? HL_LINUX_RTPROT_KERNEL : HL_LINUX_RTPROT_BOOT;
    rtm.rtm_scope = local ? HL_LINUX_RT_SCOPE_HOST :
        dst ? HL_LINUX_RT_SCOPE_LINK : HL_LINUX_RT_SCOPE_UNIVERSE;
    rtm.rtm_type = local ? HL_LINUX_RTN_LOCAL : HL_LINUX_RTN_UNICAST;
    memcpy(msg + pos, &rtm, sizeof(rtm));
    pos += sizeof(rtm);

    uint32_t tbl32 = rtm.rtm_table;
    pos = nl_attr_append(msg, pos, sizeof(msg), HL_LINUX_RTA_TABLE, &tbl32, 4U);
    if (dst) {
        pos = nl_attr_append(msg, pos, sizeof(msg), HL_LINUX_RTA_DST, dst, width);
        pos = nl_attr_append(msg, pos, sizeof(msg), HL_LINUX_RTA_PREFSRC, src, width);
    } else {
        pos = nl_attr_append(msg, pos, sizeof(msg), HL_LINUX_RTA_GATEWAY, &iface->gw4_be, 4U);
    }
    pos = nl_attr_append(msg, pos, sizeof(msg), (uint16_t)HL_LINUX_RTA_OIF, &oif, 4U);

    linux_nlmsghdr_t hdr;
    hdr.nlmsg_len = (uint32_t)pos;
    hdr.nlmsg_type = (uint16_t)HL_LINUX_RTM_NEWROUTE;
    hdr.nlmsg_flags = HL_LINUX_NLM_F_MULTI;
    hdr.nlmsg_seq = req->nlmsg_seq;
    hdr.nlmsg_pid = dst_pid;
    memcpy(msg, &hdr, sizeof(hdr));
    nl_batch_push(b, msg, pos);
}

typedef struct {
    uint32_t group_bit;
    size_t len;
    uint8_t buf[2048];
} nl_route_mcast_t;

static uint32_t nl_route_mutation_group(const linux_nlmsghdr_t *req,
                                        const uint8_t *req_bytes, size_t have) {
    uint8_t fam = (have >= sizeof(linux_nlmsghdr_t) + 1U)
                      ? req_bytes[sizeof(linux_nlmsghdr_t)] : 0U;
    switch (req->nlmsg_type) {
    case HL_LINUX_RTM_NEWLINK:
    case HL_LINUX_RTM_DELLINK:
        return HL_LINUX_RTMGRP_LINK;
    case HL_LINUX_RTM_NEWADDR:
    case HL_LINUX_RTM_DELADDR:
        if (fam == HL_LINUX_AF_INET) return HL_LINUX_RTMGRP_IPV4_IFADDR;
        if (fam == HL_LINUX_AF_INET6) return HL_LINUX_RTMGRP_IPV6_IFADDR;
        return 0U;
    case HL_LINUX_RTM_NEWROUTE:
    case HL_LINUX_RTM_DELROUTE:
        if (fam == HL_LINUX_AF_INET) return HL_LINUX_RTMGRP_IPV4_ROUTE;
        if (fam == HL_LINUX_AF_INET6) return HL_LINUX_RTMGRP_IPV6_ROUTE;
        return 0U;
    default:
        return 0U;
    }
}

static void nl_route_build_mcast(const hl_net_snapshot_t *net,
                                 const linux_nlmsghdr_t *req,
                                 const uint8_t *req_bytes, size_t have,
                                 nl_route_mcast_t *mcast) {
    if (!mcast) return;
    mcast->group_bit = 0;
    mcast->len = 0;
    uint32_t group_bit = nl_route_mutation_group(req, req_bytes, have);
    if (group_bit == 0U || have < sizeof(linux_nlmsghdr_t)) return;

    size_t msg_len = have;
    if (req->nlmsg_len >= sizeof(linux_nlmsghdr_t) && req->nlmsg_len <= have) {
        msg_len = (size_t)req->nlmsg_len;
    }
    if (msg_len > sizeof(mcast->buf)) msg_len = sizeof(mcast->buf);

    memcpy(mcast->buf, req_bytes, msg_len);
    size_t pos = (msg_len + 3U) & ~3U;
    if (pos > sizeof(mcast->buf)) pos = msg_len;
    if (pos > msg_len) memset(mcast->buf + msg_len, 0, pos - msg_len);

    /* Ensure RTM_NEWADDR / RTM_DELADDR notifications carry IFA_ADDRESS,
     * IFA_LABEL, IFA_FLAGS, and IFA_CACHEINFO when absent so both
     * NetlinkHandler and Android 13 RtNetlinkAddressMessage.parse()
     * accept the message immediately. */
    if ((req->nlmsg_type == HL_LINUX_RTM_NEWADDR || req->nlmsg_type == HL_LINUX_RTM_DELADDR) &&
        msg_len >= sizeof(linux_nlmsghdr_t) + sizeof(linux_ifaddrmsg_t)) {
        linux_ifaddrmsg_t ifa;
        memcpy(&ifa, mcast->buf + sizeof(linux_nlmsghdr_t), sizeof(ifa));
        int has_addr = 0;
        int has_label = 0;
        int has_flags = 0;
        int has_cacheinfo = 0;
        size_t local_off = 0;
        size_t local_len = 0;
        size_t off = sizeof(linux_nlmsghdr_t) + sizeof(linux_ifaddrmsg_t);
        while (off + sizeof(linux_nlattr_t) <= msg_len) {
            linux_nlattr_t a;
            memcpy(&a, mcast->buf + off, sizeof(a));
            if (a.nla_len < sizeof(linux_nlattr_t) || off + a.nla_len > msg_len) break;
            uint16_t atype = (uint16_t)(a.nla_type & 0x3fffU);
            if (atype == HL_LINUX_IFA_ADDRESS) has_addr = 1;
            else if (atype == HL_LINUX_IFA_LABEL) has_label = 1;
            else if (atype == HL_LINUX_IFA_FLAGS) has_flags = 1;
            else if (atype == HL_LINUX_IFA_CACHEINFO) has_cacheinfo = 1;
            else if (atype == HL_LINUX_IFA_LOCAL && a.nla_len > sizeof(linux_nlattr_t)) {
                local_off = off + sizeof(linux_nlattr_t);
                local_len = a.nla_len - sizeof(linux_nlattr_t);
            }
            size_t step = ((size_t)a.nla_len + 3U) & ~3U;
            if (step == 0U) break;
            off += step;
        }
        if (!has_addr && local_len > 0U && local_len <= 16U) {
            uint8_t addr_copy[16];
            memcpy(addr_copy, mcast->buf + local_off, local_len);
            pos = nl_attr_append(mcast->buf, pos, sizeof(mcast->buf),
                                 (uint16_t)HL_LINUX_IFA_ADDRESS, addr_copy, local_len);
        }
        if (!has_label) {
            const hl_net_iface_t *iface = hl_net_find_index(net, (int)ifa.ifa_index);
            if (iface) {
                pos = nl_attr_append(mcast->buf, pos, sizeof(mcast->buf),
                                     (uint16_t)HL_LINUX_IFA_LABEL,
                                     iface->name, strlen(iface->name) + 1U);
            }
        }
        if (!has_flags) {
            ifa.ifa_flags = (uint8_t)(ifa.ifa_flags | HL_LINUX_IFA_F_PERMANENT);
            memcpy(mcast->buf + sizeof(linux_nlmsghdr_t), &ifa, sizeof(ifa));
            uint32_t ifa_flags = (uint32_t)ifa.ifa_flags | HL_LINUX_IFA_F_PERMANENT;
            pos = nl_attr_append(mcast->buf, pos, sizeof(mcast->buf),
                                 (uint16_t)HL_LINUX_IFA_FLAGS,
                                 &ifa_flags, sizeof(ifa_flags));
        }
        if (!has_cacheinfo) {
            linux_ifa_cacheinfo_t ci = { 0xFFFFFFFFU, 0xFFFFFFFFU, 100U, 100U };
            pos = nl_attr_append(mcast->buf, pos, sizeof(mcast->buf),
                                 (uint16_t)HL_LINUX_IFA_CACHEINFO,
                                 &ci, sizeof(ci));
        }
    }

    linux_nlmsghdr_t nh;
    nh.nlmsg_len = (uint32_t)pos;
    nh.nlmsg_type = req->nlmsg_type;
    nh.nlmsg_flags = 0;
    nh.nlmsg_seq = 0;
    nh.nlmsg_pid = 0;
    memcpy(mcast->buf, &nh, sizeof(nh));
    mcast->group_bit = group_bit;
    mcast->len = pos;
}

static void nl_route_deliver_mcast(const nl_route_mcast_t *mcast) {
    if (!mcast || mcast->group_bit == 0U || mcast->len < sizeof(linux_nlmsghdr_t)) return;
    int cross_ok = 0;
    if (g_active) {
        if (wc_hl_route_broadcast(mcast->group_bit, mcast->buf, mcast->len) >= 0) {
            cross_ok = 1;
        }
    }
    pthread_mutex_lock(&g_nl_lock);
    for (container_netlink_t *cur = g_nl_head; cur; cur = cur->next) {
        if (cur->protocol != LINUX_NETLINK_ROUTE || cur->reply_fd < 0) continue;
        if ((cur->nl_groups & mcast->group_bit) == 0U) continue;
        if (cross_ok && cur->route_sub_id != 0ULL) continue;
        (void)send(cur->reply_fd, mcast->buf, mcast->len, MSG_DONTWAIT);
    }
    pthread_mutex_unlock(&g_nl_lock);
}

static void nl_route_sync_subscription(hl_open_file_t *of) {
    if (!of || !g_active) return;
    pthread_mutex_lock(&g_nl_lock);
    container_netlink_t *nl = nl_find_locked(of);
    if (!nl || nl->protocol != LINUX_NETLINK_ROUTE) {
        pthread_mutex_unlock(&g_nl_lock);
        return;
    }
    uint64_t sub_id = nl->route_sub_id;
    uint32_t groups = nl->nl_groups;
    int dup_fd = -1;
    if (sub_id == 0ULL && groups != 0U && nl->reply_fd >= 0) {
        dup_fd = fcntl(nl->reply_fd, F_DUPFD_CLOEXEC, 0);
    }
    pthread_mutex_unlock(&g_nl_lock);

    if (sub_id == 0ULL && groups == 0U) return;
    if (sub_id == 0ULL && dup_fd < 0) return;

    uint64_t new_sub_id = sub_id;
    int32_t rc = wc_hl_route_subscribe(sub_id, groups, (sub_id == 0ULL) ? dup_fd : -1, &new_sub_id);
    if (dup_fd >= 0) close(dup_fd);
    if (rc == 0) {
        pthread_mutex_lock(&g_nl_lock);
        container_netlink_t *nl2 = nl_find_locked(of);
        if (nl2) nl2->route_sub_id = new_sub_id;
        pthread_mutex_unlock(&g_nl_lock);
    }
}

static void nl_respond_route(int reply_fd, uint32_t dst_pid,
                             const linux_nlmsghdr_t *req,
                             const uint8_t *req_bytes, size_t have,
                             nl_route_mcast_t *mcast_out) {
    hl_net_snapshot_t net;
    hl_net_snapshot(&net);

    nl_batch_t batch;
    batch.len = 0;
    batch.reply_fd = reply_fd;

    /* In Linux rtnetlink, 0x100/0x200 mean NLM_F_ROOT/NLM_F_MATCH (dump) ONLY on
     * RTM_GET* requests ((type & 3) == 2). On RTM_NEW* ((type & 3) == 0), the
     * exact same bits are NLM_F_REPLACE/NLM_F_EXCL — never classify them as dumps,
     * or Android Netd's RTM_NEWADDR/NEWROUTE/NEWRULE receives 20B NLMSG_DONE
     * instead of a 36B NLMSG_ERROR ACK. */
    int is_get = (req->nlmsg_type >= 16U) && ((req->nlmsg_type & 3U) == 2U);
    int is_dump = is_get &&
                  ((req->nlmsg_flags & HL_LINUX_NLM_F_ROOT) != 0 ||
                   (req->nlmsg_flags & HL_LINUX_NLM_F_MATCH) != 0);

    if (req->nlmsg_type == HL_LINUX_RTM_GETLINK) {
        if (is_dump) {
            for (size_t i = 0; i < net.count; i++)
                nl_emit_newlink(&batch, req, dst_pid, HL_LINUX_NLM_F_MULTI, &net.ifaces[i], net.android);
            nl_emit_done(&batch, req, dst_pid);
        } else {
            const hl_net_iface_t *found = NULL;
            int req_idx = 0;
            if (have >= sizeof(linux_nlmsghdr_t) + sizeof(linux_ifinfomsg_t)) {
                linux_ifinfomsg_t q;
                memcpy(&q, req_bytes + sizeof(linux_nlmsghdr_t), sizeof(q));
                req_idx = q.ifi_index;
                if (req_idx > 0) found = hl_net_find_index(&net, req_idx);
                if (!found) {
                    size_t off = sizeof(linux_nlmsghdr_t) + sizeof(linux_ifinfomsg_t);
                    while (off + sizeof(linux_nlattr_t) <= have) {
                        linux_nlattr_t a;
                        memcpy(&a, req_bytes + off, sizeof(a));
                        if (a.nla_len < sizeof(linux_nlattr_t) || off + a.nla_len > have) break;
                        if ((a.nla_type & 0x3fffU) == HL_LINUX_IFLA_IFNAME && a.nla_len > sizeof(a)) {
                            char name_buf[32];
                            size_t sl = a.nla_len - sizeof(a);
                            if (sl >= sizeof(name_buf)) sl = sizeof(name_buf) - 1U;
                            memcpy(name_buf, req_bytes + off + sizeof(a), sl);
                            name_buf[sl] = '\0';
                            found = hl_net_find_name(&net, name_buf);
                            break;
                        }
                        size_t step = ((size_t)a.nla_len + 3U) & ~3U;
                        if (step == 0U) break;
                        off += step;
                    }
                }
            }
            if (found) {
                nl_emit_newlink(&batch, req, dst_pid, 0, found, net.android);
            } else {
                nl_emit_error(&batch, req, dst_pid, -LINUX_ENODEV);
            }
        }
        nl_batch_flush(&batch);
        return;
    }

    if (req->nlmsg_type == HL_LINUX_RTM_GETADDR || req->nlmsg_type == HL_LINUX_RTM_GETROUTE) {
        uint8_t fam = have > sizeof(*req) ? req_bytes[sizeof(*req)] : 0;
        int routes = req->nlmsg_type == HL_LINUX_RTM_GETROUTE;
        if (!fam || fam == HL_LINUX_AF_INET) {
            for (size_t i = 0; i < net.count; i++) {
                /* Android expects the default and connected routes before lo. */
                size_t idx = (net.android && routes && i < 2) ? (1 - i) : i;
                const hl_net_iface_t *f = &net.ifaces[idx];
                if (routes && f->gw4_be)
                    nl_emit_newroute(&batch, req, dst_pid, f, HL_LINUX_AF_INET, 0, NULL, NULL);
                for (unsigned j = 0; j < f->n4; j++) {
                    const hl_net_v4_t *v = &f->v4[j];
                    if (routes) {
                        if (!hl_net_first_subnet4(f, j)) continue;
                        uint32_t dst = v->ipv4_be & v->mask4_be;
                        nl_emit_newroute(&batch, req, dst_pid, f, HL_LINUX_AF_INET,
                                         v->prefix4, &dst, &v->ipv4_be);
                    } else {
                        nl_emit_newaddr_v4(&batch, req, dst_pid, HL_LINUX_NLM_F_MULTI, f, v);
                    }
                }
            }
        }
        if ((!fam || fam == HL_LINUX_AF_INET6) && !(net.android && routes)) {
            for (size_t i = 0; i < net.count; i++) {
                const hl_net_iface_t *f = &net.ifaces[i];
                for (unsigned j = 0; j < f->n6; j++) {
                    const hl_net_v6_t *v = &f->v6[j];
                    if (routes) {
                        uint8_t dst[16];
                        if (!hl_net_first_subnet6(f, j, dst)) continue;
                        nl_emit_newroute(&batch, req, dst_pid, f, HL_LINUX_AF_INET6,
                                         v->prefix6, dst, v->ipv6);
                    } else {
                        nl_emit_newaddr_v6(&batch, req, dst_pid, HL_LINUX_NLM_F_MULTI, f, v);
                    }
                }
            }
        }
        nl_emit_done(&batch, req, dst_pid);
        nl_batch_flush(&batch);
        return;
    }

    if (req->nlmsg_type == HL_LINUX_RTM_GETRULE || is_dump) {
        nl_emit_done(&batch, req, dst_pid);
        nl_batch_flush(&batch);
        return;
    }

    if ((req->nlmsg_flags & HL_LINUX_NLM_F_ACK) != 0 ||
        req->nlmsg_type == HL_LINUX_RTM_NEWLINK || req->nlmsg_type == HL_LINUX_RTM_DELLINK ||
        req->nlmsg_type == HL_LINUX_RTM_SETLINK ||
        req->nlmsg_type == HL_LINUX_RTM_NEWADDR || req->nlmsg_type == HL_LINUX_RTM_DELADDR ||
        req->nlmsg_type == HL_LINUX_RTM_NEWROUTE || req->nlmsg_type == HL_LINUX_RTM_DELROUTE ||
        req->nlmsg_type == HL_LINUX_RTM_NEWRULE || req->nlmsg_type == HL_LINUX_RTM_DELRULE) {
        if ((req->nlmsg_type == HL_LINUX_RTM_NEWLINK || req->nlmsg_type == HL_LINUX_RTM_DELLINK) &&
            have >= sizeof(linux_nlmsghdr_t) + sizeof(linux_ifinfomsg_t)) {
            linux_ifinfomsg_t ifi_req;
            memcpy(&ifi_req, req_bytes + sizeof(linux_nlmsghdr_t), sizeof(ifi_req));
            char ifname[16] = "";
            char kind[16] = "";
            uint32_t req_mtu = 0;
            size_t off = sizeof(linux_nlmsghdr_t) + sizeof(linux_ifinfomsg_t);
            while (off + sizeof(linux_nlattr_t) <= have) {
                linux_nlattr_t a;
                memcpy(&a, req_bytes + off, sizeof(a));
                if (a.nla_len < sizeof(linux_nlattr_t) || off + a.nla_len > have) break;
                uint16_t atype = (uint16_t)(a.nla_type & 0x3fffU);
                const uint8_t *aval = req_bytes + off + sizeof(a);
                size_t alen = a.nla_len - sizeof(a);
                if (atype == HL_LINUX_IFLA_IFNAME && alen > 0) {
                    size_t sl = alen < sizeof(ifname) ? alen : sizeof(ifname) - 1U;
                    memcpy(ifname, aval, sl);
                    ifname[sl] = '\0';
                } else if (atype == HL_LINUX_IFLA_MTU && alen >= 4) {
                    memcpy(&req_mtu, aval, 4);
                } else if (atype == HL_LINUX_IFLA_LINKINFO) {
                    size_t noff = 0;
                    while (noff + sizeof(linux_nlattr_t) <= alen) {
                        linux_nlattr_t na;
                        memcpy(&na, aval + noff, sizeof(na));
                        if (na.nla_len < sizeof(linux_nlattr_t) || noff + na.nla_len > alen) break;
                        if ((na.nla_type & 0x3fffU) == HL_LINUX_IFLA_INFO_KIND && na.nla_len > sizeof(na)) {
                            size_t kl = na.nla_len - sizeof(na);
                            if (kl >= sizeof(kind)) kl = sizeof(kind) - 1U;
                            memcpy(kind, aval + noff + sizeof(na), kl);
                            kind[kl] = '\0';
                        }
                        size_t nstep = ((size_t)na.nla_len + 3U) & ~3U;
                        if (nstep == 0U) break;
                        noff += nstep;
                    }
                }
                size_t step = ((size_t)a.nla_len + 3U) & ~3U;
                if (step == 0U) break;
                off += step;
            }
            if (req->nlmsg_type == HL_LINUX_RTM_NEWLINK &&
                strcmp(kind, "dummy") == 0 && ifname[0] != '\0') {
                uint32_t dflags = ifi_req.ifi_flags ?
                    (ifi_req.ifi_flags | HL_LINUX_IFF_NOARP | HL_LINUX_IFF_BROADCAST) :
                    (HL_LINUX_IFF_UP | HL_LINUX_IFF_BROADCAST | HL_LINUX_IFF_NOARP | HL_LINUX_IFF_RUNNING);
                hl_net_upsert_dummy(ifname, dflags, req_mtu);
            } else if (req->nlmsg_type == HL_LINUX_RTM_DELLINK) {
                hl_net_remove_dummy(ifname, ifi_req.ifi_index);
            }
        }
        nl_route_build_mcast(&net, req, req_bytes, have, mcast_out);
        if ((req->nlmsg_flags & HL_LINUX_NLM_F_ACK) != 0) {
            nl_emit_error(&batch, req, dst_pid, 0);
            nl_batch_flush(&batch);
        }
    }
}

static void nl_respond_locked(container_netlink_t *nl, const uint8_t *hdr_bytes, size_t have,
                              size_t total_len, nl_route_mcast_t *mcast_out) {
    if (mcast_out) {
        mcast_out->group_bit = 0;
        mcast_out->len = 0;
    }
    if (!nl || nl->reply_fd < 0 || have < sizeof(linux_nlmsghdr_t) || total_len < sizeof(linux_nlmsghdr_t))
        return;
    linux_nlmsghdr_t req;
    memcpy(&req, hdr_bytes, sizeof(req));
    uint32_t dst_pid = nl->nl_pid ? nl->nl_pid : (uint32_t)(g_vpid > 0 ? g_vpid : (int32_t)getpid());
    if (nl->protocol == LINUX_NETLINK_ROUTE) {
        if (net_endpoint()) {
            nl_batch_t batch = { .reply_fd = nl->reply_fd };
            uint8_t *wire = malloc(NET_MAX);
            int rc = wire ? net_prepare(nl->net_space) : -LINUX_ENOMEM;
            if (rc == 0 && (have != total_len || have > NET_MAX - 4)) rc = -LINUX_EMSGSIZE;
            if (rc == 0) {
                /* A single dump never references namespace fds. Avoid taking
                 * fd_lock under g_nl_lock or preparing unrelated namespaces. */
                int query = req.nlmsg_len == have &&
                    (req.nlmsg_type == HL_LINUX_RTM_GETLINK || req.nlmsg_type == HL_LINUX_RTM_GETADDR ||
                     req.nlmsg_type == HL_LINUX_RTM_GETROUTE || req.nlmsg_type == HL_LINUX_RTM_GETRULE);
                int prefix = 4;
                if (query) memset(wire, 0, 4);
                else prefix = hl_ns_net_prefix(wire, NET_MAX - have, net_prepare);
                if (prefix < 0) {
                    rc = prefix;
                } else {
                    memcpy(wire + (size_t)prefix, hdr_bytes, have);
                    uint16_t op = !query && (hl_ns_capable(12 /* CAP_NET_ADMIN */) || hl_container_geteuid() == 0)
                        ? NET_MUTATE : NET_QUERY;
                    rc = net_rpc(nl->net_space, op, wire, have + (size_t)prefix, wire, NET_MAX, NULL);
                }
            }
            if (rc < 0) nl_emit_error(&batch, &req, dst_pid, rc);
            for (size_t off = 0; rc > 0 && off + sizeof(req) <= (size_t)rc;) {
                linux_nlmsghdr_t h;
                memcpy(&h, wire + off, sizeof(h));
                if (h.nlmsg_len < sizeof(h) || h.nlmsg_len > (size_t)rc - off) break;
                h.nlmsg_pid = dst_pid;
                memcpy(wire + off, &h, sizeof(h));
                nl_batch_push(&batch, wire + off, h.nlmsg_len);
                off += (h.nlmsg_len + 3U) & ~3U;
            }
            nl_batch_flush(&batch);
            free(wire);
            return;
        }
        nl_respond_route(nl->reply_fd, dst_pid, &req, hdr_bytes, have, mcast_out);
        return;
    }
    /* Non-ROUTE netlink fallback: distinguish mutating NEW requests (NLM_F_CREATE/APPEND
     * or NLM_F_REPLACE+ACK) from NLM_F_DUMP so ACKs always get 36B NLMSG_ERROR(0). */
    nl_batch_t batch;
    batch.len = 0;
    batch.reply_fd = nl->reply_fd;
    int is_create = (req.nlmsg_flags & (HL_LINUX_NLM_F_CREATE | HL_LINUX_NLM_F_APPEND)) != 0;
    int is_dump = !is_create &&
                  ((req.nlmsg_flags & HL_LINUX_NLM_F_DUMP) == HL_LINUX_NLM_F_DUMP ||
                   ((req.nlmsg_flags & HL_LINUX_NLM_F_ROOT) != 0 &&
                    (req.nlmsg_flags & HL_LINUX_NLM_F_ACK) == 0));
    if (is_dump) {
        nl_emit_done(&batch, &req, dst_pid);
        nl_batch_flush(&batch);
    } else if ((req.nlmsg_flags & HL_LINUX_NLM_F_ACK) != 0) {
        nl_emit_error(&batch, &req, dst_pid, 0);
        nl_batch_flush(&batch);
    }
}

int hl_container_net_ioctl(guest_t *g, uint64_t cmd, uint64_t arg) {
    if (!g) return -LINUX_EFAULT;
    if (net_endpoint() && cmd == HL_LINUX_SIOCGIFCONF) {
        linux_ifconf_t ifc;
        if (guest_read(g, arg, &ifc, sizeof(ifc)) < 0) return -LINUX_EFAULT;
        if (ifc.buf_gva && ifc.ifc_len < 0) return -LINUX_EINVAL;
        uint32_t op = (uint32_t)cmd;
        uint8_t data[NET_MAX];
        uint64_t ns = net_space();
        int n = net_prepare(ns);
        if (!n) n = net_rpc(ns, NET_IOCTL, &op, sizeof(op), data, sizeof(data), NULL);
        if (n < 0) return n;
        if (ifc.buf_gva) {
            if (n > ifc.ifc_len) n = ifc.ifc_len;
            n -= n % (int)sizeof(linux_ifreq_t);
            if (guest_write(g, ifc.buf_gva, data, (size_t)n) < 0) return -LINUX_EFAULT;
        }
        ifc.ifc_len = n;
        return guest_write(g, arg, &ifc, sizeof(ifc)) < 0 ? -LINUX_EFAULT : 0;
    }
    if (cmd == HL_LINUX_SIOCGIFCONF) {
        linux_ifconf_t ifc;
        if (guest_read(g, arg, &ifc, sizeof(ifc)) < 0) return -LINUX_EFAULT;
        hl_net_snapshot_t net;
        hl_net_snapshot(&net);
        int32_t needed = 0;
        for (size_t i = 0; i < net.count; i++)
            needed += (int32_t)(net.ifaces[i].n4 * sizeof(linux_ifreq_t));
        if (ifc.buf_gva == 0ULL) {
            ifc.ifc_len = needed;
            if (guest_write(g, arg, &ifc, sizeof(ifc)) < 0) return -LINUX_EFAULT;
            return 0;
        }
        if (ifc.ifc_len < 0) return -LINUX_EINVAL;
        size_t max_entries = (size_t)ifc.ifc_len / sizeof(linux_ifreq_t);
        size_t n = 0;
        for (size_t i = 0; i < net.count; i++) {
            const hl_net_iface_t *f = &net.ifaces[i];
            for (unsigned j = 0; j < f->n4 && n < max_entries; j++) {
                linux_ifreq_t ifr = {0};
                snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", f->name);
                ifr.u.sin.family = HL_LINUX_AF_INET;
                ifr.u.sin.addr = f->v4[j].ipv4_be;
                if (guest_write(g, ifc.buf_gva + n * sizeof(ifr), &ifr, sizeof(ifr)) < 0)
                    return -LINUX_EFAULT;
                n++;
            }
        }
        ifc.ifc_len = (int32_t)(n * sizeof(linux_ifreq_t));
        if (guest_write(g, arg, &ifc, sizeof(ifc)) < 0) return -LINUX_EFAULT;
        return 0;
    }

    switch (cmd) {
    case HL_LINUX_SIOCGIFNAME:
    case HL_LINUX_SIOCGIFFLAGS:
    case HL_LINUX_SIOCSIFFLAGS:
    case HL_LINUX_SIOCGIFADDR:
    case HL_LINUX_SIOCSIFADDR:
    case HL_LINUX_SIOCGIFBRDADDR:
    case HL_LINUX_SIOCGIFNETMASK:
    case HL_LINUX_SIOCSIFNETMASK:
    case HL_LINUX_SIOCGIFMTU:
    case HL_LINUX_SIOCSIFMTU:
    case HL_LINUX_SIOCGIFHWADDR:
    case HL_LINUX_SIOCGIFINDEX:
        break;
    default:
        return -LINUX_ENOTTY;
    }

    linux_ifreq_t ifr;
    if (guest_read(g, arg, &ifr, sizeof(ifr)) < 0) return -LINUX_EFAULT;
    if (net_endpoint()) {
        if ((cmd == HL_LINUX_SIOCSIFFLAGS || cmd == HL_LINUX_SIOCSIFMTU ||
             cmd == HL_LINUX_SIOCSIFADDR || cmd == HL_LINUX_SIOCSIFNETMASK) &&
            !hl_ns_capable(12) && hl_container_geteuid() != 0) return -LINUX_EPERM;
        uint8_t data[4 + sizeof(ifr)];
        memcpy(data, &cmd, 4);
        memcpy(data + 4, &ifr, sizeof(ifr));
        uint64_t ns = net_space();
        int n = net_prepare(ns);
        if (!n) n = net_rpc(ns, NET_IOCTL, data, sizeof(data), &ifr, sizeof(ifr), NULL);
        if (n > 0) {
            if (n != (int)sizeof(ifr)) return -LINUX_EIO;
            return guest_write(g, arg, &ifr, sizeof(ifr)) < 0 ? -LINUX_EFAULT : 0;
        }
        if (n != -LINUX_ENODEV) return n;
        /* Fall through to local snapshot/dummy interfaces when broker lacks dummy0. */
    }
    hl_net_snapshot_t net;
    hl_net_snapshot(&net);

    if (cmd == HL_LINUX_SIOCGIFNAME) {
        const hl_net_iface_t *iface = hl_net_find_index(&net, ifr.u.ival);
        if (!iface) return -LINUX_ENODEV;
        memset(ifr.ifr_name, 0, sizeof(ifr.ifr_name));
        snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", iface->name);
        if (guest_write(g, arg, &ifr, sizeof(ifr)) < 0) return -LINUX_EFAULT;
        return 0;
    }

    char name[17];
    memcpy(name, ifr.ifr_name, 16);
    name[16] = '\0';
    const hl_net_iface_t *iface = hl_net_find_name(&net, name);
    if (!iface) return -LINUX_ENODEV;

    switch (cmd) {
    case HL_LINUX_SIOCSIFFLAGS:
        if (strncmp(name, "dummy", 5) == 0)
            hl_net_upsert_dummy(name, (uint32_t)(uint16_t)ifr.u.flags, 0);
        return 0;
    case HL_LINUX_SIOCSIFMTU:
        if (strncmp(name, "dummy", 5) == 0 && ifr.u.ival > 0)
            hl_net_upsert_dummy(name, 0, (uint32_t)ifr.u.ival);
        return 0;
    case HL_LINUX_SIOCSIFADDR:
    case HL_LINUX_SIOCSIFNETMASK:
        return 0;
    case HL_LINUX_SIOCGIFFLAGS:
        memset(&ifr.u, 0, sizeof(ifr.u));
        ifr.u.flags = (int16_t)iface->flags;
        break;
    case HL_LINUX_SIOCGIFADDR:
        memset(&ifr.u, 0, sizeof(ifr.u));
        ifr.u.sin.family = HL_LINUX_AF_INET;
        if (!iface->n4) return -LINUX_EADDRNOTAVAIL;
        ifr.u.sin.addr = iface->v4[0].ipv4_be;
        break;
    case HL_LINUX_SIOCGIFBRDADDR:
        memset(&ifr.u, 0, sizeof(ifr.u));
        ifr.u.sin.family = HL_LINUX_AF_INET;
        if (!iface->n4) return -LINUX_EADDRNOTAVAIL;
        ifr.u.sin.addr = iface->v4[0].bcast4_be;
        break;
    case HL_LINUX_SIOCGIFNETMASK:
        memset(&ifr.u, 0, sizeof(ifr.u));
        ifr.u.sin.family = HL_LINUX_AF_INET;
        if (!iface->n4) return -LINUX_EADDRNOTAVAIL;
        ifr.u.sin.addr = iface->v4[0].mask4_be;
        break;
    case HL_LINUX_SIOCGIFMTU:
        memset(&ifr.u, 0, sizeof(ifr.u));
        ifr.u.ival = (int32_t)iface->mtu;
        break;
    case HL_LINUX_SIOCGIFHWADDR:
        memset(&ifr.u, 0, sizeof(ifr.u));
        ifr.u.sa.family = iface->arphrd;
        memcpy(ifr.u.sa.data, iface->mac, 6U);
        break;
    case HL_LINUX_SIOCGIFINDEX:
        memset(&ifr.u, 0, sizeof(ifr.u));
        ifr.u.ival = iface->ifindex;
        break;
    default:
        return -LINUX_ENOTTY;
    }

    if (guest_write(g, arg, &ifr, sizeof(ifr)) < 0) return -LINUX_EFAULT;
    return 0;
}

/* ---------- Virtual /sys/class/net, /proc/net, /proc/sys/net ---------- */

static const char *const net_stat_names[] = {
    "rx_packets", "tx_packets", "rx_bytes", "tx_bytes", "rx_errors",
    "tx_errors", "rx_dropped", "tx_dropped", "multicast", "collisions"
};

static int net_format_sysfs_attr(const hl_net_iface_t *iface, const char *attr,
                                 char *buf, size_t cap) {
    if (!strncmp(attr, "statistics/", 11)) {
        uint64_t values[sizeof(net_stat_names) / sizeof(net_stat_names[0])];
        _Static_assert(sizeof(values) == sizeof(iface->stats), "statistics layout");
        memcpy(values, &iface->stats, sizeof(values));
        for (size_t i = 0; i < sizeof(values) / sizeof(values[0]); i++)
            if (!strcmp(attr + 11, net_stat_names[i]))
                return snprintf(buf, cap, "%" PRIu64 "\n", values[i]);
        return -1;
    }
    if (!strcmp(attr, "speed"))
        return snprintf(buf, cap, "%d\n", iface->speed ? (int)iface->speed : -1);
    if (strcmp(attr, "ifindex") == 0)
        return snprintf(buf, cap, "%d\n", iface->ifindex);
    if (strcmp(attr, "flags") == 0)
        return snprintf(buf, cap, "0x%x\n", iface->flags);
    if (strcmp(attr, "operstate") == 0)
        return snprintf(buf, cap, "%s\n", !(iface->flags & HL_LINUX_IFF_UP) ? "down" :
                        (iface->flags & HL_LINUX_IFF_LOOPBACK) ? "unknown" :
                        (iface->flags & HL_LINUX_IFF_RUNNING) ? "up" : "down");
    if (strcmp(attr, "carrier") == 0)
        return snprintf(buf, cap, "%d\n", !!(iface->flags & HL_LINUX_IFF_RUNNING));
    if (strcmp(attr, "type") == 0)
        return snprintf(buf, cap, "%u\n", (unsigned)iface->arphrd);
    if (strcmp(attr, "address") == 0)
        return snprintf(buf, cap, "%02x:%02x:%02x:%02x:%02x:%02x\n",
                        iface->mac[0], iface->mac[1], iface->mac[2],
                        iface->mac[3], iface->mac[4], iface->mac[5]);
    if (strcmp(attr, "mtu") == 0)
        return snprintf(buf, cap, "%u\n", iface->mtu);
    if (strcmp(attr, "tx_queue_len") == 0)
        return snprintf(buf, cap, "1000\n");
    if (strcmp(attr, "addr_assign_type") == 0)
        return snprintf(buf, cap, "0\n");
    if (strcmp(attr, "dormant") == 0)
        return snprintf(buf, cap, "0\n");
    if (strcmp(attr, "link_mode") == 0)
        return snprintf(buf, cap, "0\n");
    return -1;
}

/* Longest row is an IPv6 route, including a 15-character name. */
static size_t net_proc_capacity(void) {
    return net_endpoint() ? NET_MAX + 1U : HL_NET_MAX_IFACES * HL_NET_MAX_V6 * 192U + 1U;
}

static int net_format_proc_file(const char *leaf, char *buf, size_t cap) {
    if (!strcmp(leaf, "psched")) {
        int n = snprintf(buf, cap, "000003e8 00000040 000f4240 3b9aca00\n");
        return (n < 0 || (size_t)n >= cap) ? -LINUX_EMSGSIZE : n;
    }
    if (net_endpoint() && (!strcmp(leaf, "dev") || !strcmp(leaf, "route") ||
                           !strcmp(leaf, "if_inet6") || !strcmp(leaf, "ipv6_route"))) {
        char path[40];
        int len = snprintf(path, sizeof(path), "/proc/net/%s", leaf);
        uint64_t ns = net_space();
        int rc = net_prepare(ns);
        return rc < 0 ? rc : net_rpc(ns, NET_READ, path, (size_t)len, buf, cap, NULL);
    }
    hl_net_snapshot_t net;
    hl_net_snapshot(&net);

    size_t pos = 0;
#define NET_APPEND(...) do { \
    int written = snprintf(buf + pos, cap - pos, __VA_ARGS__); \
    if (written < 0 || (size_t)written >= cap - pos) return -LINUX_EMSGSIZE; \
    pos += (size_t)written; \
} while (0)
    int dev = !strcmp(leaf, "dev"), route = !strcmp(leaf, "route");
    int addr6 = !strcmp(leaf, "if_inet6");
    if (dev) {
        NET_APPEND("Inter-|   Receive                                                |  Transmit\n"
                   " face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n");
    } else if (route) {
        NET_APPEND("Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n");
    } else if (!addr6 && strcmp(leaf, "ipv6_route")) {
        return -1;
    }
    for (size_t i = 0; i < net.count; i++) {
        const hl_net_iface_t *f = &net.ifaces[i];
        if (dev) {
            const hl_net_stats_t *d = &f->stats;
            NET_APPEND("%6s: %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64 " 0 0 0 %" PRIu64
                       " %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64 " 0 %" PRIu64 " 0 0\n",
                       f->name, d->rx_bytes, d->rx_packets, d->rx_errors, d->rx_dropped,
                       d->multicast, d->tx_bytes, d->tx_packets, d->tx_errors, d->tx_dropped,
                       d->collisions);
        } else if (route) {
            if (f->flags & HL_LINUX_IFF_LOOPBACK) continue;
            if (f->gw4_be)
                NET_APPEND("%s\t00000000\t%08X\t0003\t0\t0\t0\t00000000\t0\t0\t0\n",
                           f->name, f->gw4_be);
            for (unsigned j = 0; j < f->n4; j++) {
                const hl_net_v4_t *v = &f->v4[j];
                if (!hl_net_first_subnet4(f, j)) continue;
                NET_APPEND("%s\t%08X\t00000000\t0001\t0\t0\t0\t%08X\t0\t0\t0\n",
                           f->name, v->ipv4_be & v->mask4_be, v->mask4_be);
            }
        } else {
            if (net.android && !addr6 && i != 0) continue;
            for (unsigned j = 0; j < f->n6; j++) {
                const hl_net_v6_t *v = &f->v6[j];
                uint8_t dst[16];
                if (!addr6 && !hl_net_first_subnet6(f, j, dst)) continue;
                const uint8_t *bytes = addr6 ? v->ipv6 : dst;
                char hex[33];
                for (int k = 0; k < 16; k++) snprintf(hex + k * 2, 3, "%02x", bytes[k]);
                if (addr6) {
                    unsigned scope = v->scope6 == HL_LINUX_RT_SCOPE_HOST ? 0x10 :
                                     v->scope6 == HL_LINUX_RT_SCOPE_LINK ? 0x20 : 0;
                    NET_APPEND("%s %02x %02x %02x 80 %8s\n", hex, f->ifindex, v->prefix6, scope, f->name);
                } else {
                    NET_APPEND("%s %02x 00000000000000000000000000000000 00 "
                               "00000000000000000000000000000000 00000000 00000001 00000000 00000001 %8s\n",
                               hex, v->prefix6, f->name);
                }
            }
        }
    }
#undef NET_APPEND
    return (int)pos;
}

static int is_valid_sysctl_iface(const char *seg, size_t len) {
    if ((len == 3 && !memcmp(seg, "all", 3)) || (len == 7 && !memcmp(seg, "default", 7))) return 1;
    if (net_endpoint())
        return (len == 2 && !memcmp(seg, "lo", 2)) || (len == 4 && !memcmp(seg, "eth0", 4));
    hl_net_snapshot_t net;
    hl_net_snapshot(&net);
    for (size_t i = 0; i < net.count; i++)
        if (strlen(net.ifaces[i].name) == len && !memcmp(seg, net.ifaces[i].name, len)) return 1;
    return 0;
}

/* Classify /proc/sys/net[/...] paths:
 * Returns 2 for known dir, 1 for valid sysctl leaf file, -1 for ENOENT, 0 if not /proc/sys/net. */
static int classify_proc_sys_net(const char *norm) {
    if (strcmp(norm, "/proc/sys/net") == 0) return 2;
    if (strncmp(norm, "/proc/sys/net/", 14) != 0) return 0;
    const char *sub = norm + 14;
    if (strcmp(sub, "ipv4") == 0 || strcmp(sub, "ipv6") == 0 ||
        strcmp(sub, "core") == 0 ||
        strcmp(sub, "ipv4/conf") == 0 || strcmp(sub, "ipv6/conf") == 0 ||
        strcmp(sub, "ipv4/neigh") == 0 || strcmp(sub, "ipv6/neigh") == 0) {
        return 2;
    }
    const char *conf_rest = NULL;
    if (strncmp(sub, "ipv4/conf/", 10) == 0) conf_rest = sub + 10;
    else if (strncmp(sub, "ipv6/conf/", 10) == 0) conf_rest = sub + 10;
    else if (strncmp(sub, "ipv4/neigh/", 11) == 0) conf_rest = sub + 11;
    else if (strncmp(sub, "ipv6/neigh/", 11) == 0) conf_rest = sub + 11;
    if (conf_rest) {
        const char *slash = strchr(conf_rest, '/');
        if (!slash) {
            return is_valid_sysctl_iface(conf_rest, strlen(conf_rest)) ? 2 : -1;
        }
        if (!is_valid_sysctl_iface(conf_rest, (size_t)(slash - conf_rest))) return -1;
        return (slash[1] != '\0' && strchr(slash + 1, '/') == NULL) ? 1 : -1;
    }
    return 1;
}

static int net_read_view(const char *path, char *out, size_t cap) {
    uint64_t ns = net_space();
    int rc = net_prepare(ns);
    return rc < 0 ? rc : net_rpc(ns, NET_READ, (void *)path, strlen(path), out, cap, NULL);
}

static int net_view_stat(const char *norm, struct stat *st) {
    const char *sub = norm + 15;
    const char *slash = strchr(sub, '/');
    size_t len = slash ? (size_t)(slash - sub) : strlen(sub);
    if (!len || len >= 16) return -LINUX_ENOENT;
    char path[48], value[128];
    snprintf(path, sizeof(path), "/sys/class/net/%.*s/ifindex", (int)len, sub);
    int rc = net_read_view(path, value, sizeof(value) - 1);
    if (rc < 0) return rc;
    value[rc] = '\0';
    uint32_t index = (uint32_t)strtoul(value, NULL, 10);
    if (!index) return -LINUX_ENOENT;
    memset(st, 0, sizeof(*st));
    st->st_ino = 0x50000010ULL + index;
    st->st_dev = (dev_t)3;
    st->st_mode = S_IFDIR | 0555;
    st->st_nlink = 2;
    if (slash && !strcmp(slash + 1, "statistics")) {
        st->st_ino = 0x50000200ULL + index;
    } else if (slash) {
        rc = net_read_view(norm, value, sizeof(value));
        if (rc < 0) return rc;
        st->st_ino = 0x50000100ULL + 32ULL * index;
        st->st_size = rc;
        st->st_mode = S_IFREG | 0444;
        st->st_nlink = 1;
    }
    return 0;
}

static int net_vfs_fill_dir_entries(const char *norm, wc_hl_dir_entry **out_ents, size_t *out_cnt) {
    hl_net_snapshot_t net;
    const char *dynamic_names[HL_NET_MAX_IFACES + 2] = { "all", "default" };
    static const char *const k_sys_attrs[] = {
        "ifindex", "flags", "operstate", "carrier", "type", "address",
        "mtu", "tx_queue_len", "addr_assign_type", "dormant", "link_mode", "speed", "statistics"
    };
    static const char *const k_proc_net[] = { "dev", "route", "if_inet6", "ipv6_route", "psched" };
    static const char *const k_sys_net_root[] = { "core", "ipv4", "ipv6" };
    static const char *const k_sys_ip[] = { "conf", "neigh" };
    static const char *const k_sys_conf[] = { "all", "default", "lo", "eth0" };

    const char *const *names = NULL;
    size_t n = 0;
    int entries_are_dir = 0;

    if (net_endpoint() && !strcmp(norm, "/sys/class/net")) {
        char *data = malloc(NET_MAX);
        if (!data) return -LINUX_ENOMEM;
        int len = net_read_view(norm, data, NET_MAX);
        if (len <= 0 || data[len - 1]) {
            free(data);
            return len < 0 ? len : -LINUX_EIO;
        }
        for (int j = 0; j < len; j++) if (!data[j]) n++;
        wc_hl_dir_entry *entries = calloc(n, sizeof(*entries));
        if (!entries) { free(data); return -LINUX_ENOMEM; }
        const char *name = data;
        for (size_t j = 0; j < n; j++) {
            snprintf(entries[j].name, sizeof(entries[j].name), "%s", name);
            entries[j].ino = 0x50000010ULL + j;
            entries[j].is_dir = 1;
            name += strlen(name) + 1;
        }
        free(data);
        *out_ents = entries;
        *out_cnt = n;
        return 0;
    }

    if (strcmp(norm, "/sys/class/net") == 0) {
        hl_net_snapshot(&net);
        for (size_t i = 0; i < net.count; i++) dynamic_names[n++] = net.ifaces[i].name;
        names = dynamic_names;
        entries_are_dir = 1;
    } else if (net_endpoint() && !strncmp(norm, "/sys/class/net/", 15)) {
        static const char *const attrs[] = { "ifindex", "iflink", "flags", "operstate", "carrier",
            "type", "address", "mtu", "addr_len", "broadcast", "statistics" };
        if (strchr(norm + 15, '/')) {
            names = net_stat_names;
            n = 8; /* Broker exports the first eight counters. */
        } else {
            names = attrs;
            n = sizeof(attrs) / sizeof(attrs[0]);
        }
    } else if (!strncmp(norm, "/sys/class/net/", 15)) {
        if (strchr(norm + 15, '/')) {
            names = net_stat_names;
            n = sizeof(net_stat_names) / sizeof(net_stat_names[0]);
        } else {
            names = k_sys_attrs;
            n = sizeof(k_sys_attrs) / sizeof(k_sys_attrs[0]);
        }
    } else if (strcmp(norm, "/proc/net") == 0 || strcmp(norm, "/proc/self/net") == 0) {
        names = k_proc_net; n = sizeof(k_proc_net) / sizeof(k_proc_net[0]); entries_are_dir = 0;
    } else if (strcmp(norm, "/proc/sys/net") == 0) {
        names = k_sys_net_root; n = 3; entries_are_dir = 1;
    } else if (strcmp(norm, "/proc/sys/net/ipv4") == 0 || strcmp(norm, "/proc/sys/net/ipv6") == 0) {
        names = k_sys_ip; n = 2; entries_are_dir = 1;
    } else if (strcmp(norm, "/proc/sys/net/ipv4/conf") == 0 ||
               strcmp(norm, "/proc/sys/net/ipv6/conf") == 0 ||
               strcmp(norm, "/proc/sys/net/ipv4/neigh") == 0 ||
               strcmp(norm, "/proc/sys/net/ipv6/neigh") == 0) {
        if (net_endpoint()) {
            names = k_sys_conf;
            n = 4;
        } else {
            hl_net_snapshot(&net);
            n = 2;
            for (size_t i = 0; i < net.count; i++) dynamic_names[n++] = net.ifaces[i].name;
            names = dynamic_names;
        }
        entries_are_dir = 1;
    } else {
        /* Empty synthetic sysctl leaf dir (/proc/sys/net/core or /conf/eth0) */
        *out_ents = NULL;
        *out_cnt = 0;
        return 0;
    }

    wc_hl_dir_entry *ents = calloc(n, sizeof(*ents));
    if (!ents) return -LINUX_ENOMEM;
    for (size_t i = 0; i < n; i++) {
        snprintf(ents[i].name, sizeof(ents[i].name), "%s", names[i]);
        ents[i].ino = 0x50000000ULL + (uint64_t)i + 1ULL;
        ents[i].is_dir = entries_are_dir || !strcmp(names[i], "statistics");
    }
    *out_ents = ents;
    *out_cnt = n;
    return 0;
}

static int net_vfs_stat(const char *norm, struct stat *st) {
    if (net_endpoint() && !strncmp(norm, "/sys/class/net/", 15)) {
        int rc = net_view_stat(norm, st);
        if (rc < 0) { errno = rc == -LINUX_ENOENT ? ENOENT : EIO; return -1; }
        return 0;
    }
    /* Strictly match /sys/class/net[/...] (never /sys/class/drm or /sys/class/input). */
    if (strcmp(norm, "/sys/class/net") == 0) {
        memset(st, 0, sizeof(*st));
        st->st_ino = 0x50000001ULL;
        st->st_dev = (dev_t)3;
        st->st_mode = S_IFDIR | 0555;
        st->st_nlink = 4;
        return 0;
    }
    if (strncmp(norm, "/sys/class/net/", 15) == 0) {
        const char *sub = norm + 15;
        const char *slash = strchr(sub, '/');
        hl_net_snapshot_t net;
        hl_net_snapshot(&net);
        if (!slash) {
            const hl_net_iface_t *iface = hl_net_find_name(&net, sub);
            if (!iface) { errno = ENOENT; return -1; }
            memset(st, 0, sizeof(*st));
            st->st_ino = 0x50000010ULL + (uint64_t)iface->ifindex;
            st->st_dev = (dev_t)3;
            st->st_mode = S_IFDIR | 0555;
            st->st_nlink = 2;
            return 0;
        }
        char iname[32];
        size_t il = (size_t)(slash - sub);
        if (il >= sizeof(iname)) { errno = ENOENT; return -1; }
        memcpy(iname, sub, il);
        iname[il] = '\0';
        const hl_net_iface_t *iface = hl_net_find_name(&net, iname);
        if (!iface) { errno = ENOENT; return -1; }
        if (!strcmp(slash + 1, "statistics")) {
            memset(st, 0, sizeof(*st));
            st->st_ino = 0x50000200ULL + (uint64_t)iface->ifindex;
            st->st_dev = (dev_t)3;
            st->st_mode = S_IFDIR | 0555;
            st->st_nlink = 2;
            return 0;
        }
        char tmp[128];
        int n = net_format_sysfs_attr(iface, slash + 1, tmp, sizeof(tmp));
        if (n < 0) { errno = ENOENT; return -1; }
        memset(st, 0, sizeof(*st));
        st->st_ino = 0x50000100ULL + (uint64_t)iface->ifindex * 32ULL;
        st->st_dev = (dev_t)3;
        st->st_mode = S_IFREG | 0444;
        st->st_size = (off_t)n;
        st->st_nlink = 1;
        return 0;
    }

    const char *pnet = NULL;
    if (strcmp(norm, "/proc/net") == 0 || strcmp(norm, "/proc/self/net") == 0) {
        memset(st, 0, sizeof(*st));
        st->st_ino = 0x51000001ULL;
        st->st_dev = (dev_t)2;
        st->st_mode = S_IFDIR | 0555;
        st->st_nlink = 2;
        return 0;
    }
    if (strncmp(norm, "/proc/net/", 10) == 0) pnet = norm + 10;
    else if (strncmp(norm, "/proc/self/net/", 15) == 0) pnet = norm + 15;
    if (pnet) {
        size_t cap = net_proc_capacity();
        char *tmp = malloc(cap);
        if (!tmp) { errno = ENOMEM; return -1; }
        int n = net_format_proc_file(pnet, tmp, cap);
        free(tmp);
        if (n < 0) return -2;
        memset(st, 0, sizeof(*st));
        st->st_ino = 0x51000010ULL;
        st->st_dev = (dev_t)2;
        st->st_mode = S_IFREG | 0444;
        st->st_size = (off_t)n;
        st->st_nlink = 1;
        return 0;
    }

    int ps = classify_proc_sys_net(norm);
    if (ps != 0) {
        if (ps < 0) { errno = ENOENT; return -1; }
        memset(st, 0, sizeof(*st));
        st->st_ino = 0x52000001ULL;
        st->st_dev = (dev_t)2;
        st->st_mode = (ps == 2) ? (S_IFDIR | 0555) : (S_IFREG | 0644);
        st->st_size = (ps == 2) ? 0 : 2;
        st->st_nlink = (ps == 2) ? 2 : 1;
        return 0;
    }
    return -2;
}

static int64_t net_vfs_install_dir(const char *norm, int is_sysfs, uint64_t ino, int linux_flags) {
    wc_hl_dir_entry *ents = NULL;
    size_t cnt = 0;
    int rc = net_vfs_fill_dir_entries(norm, &ents, &cnt);
    if (rc < 0) return rc;
    int host = make_synthetic_fd(NULL, 0);
    if (host < 0) { free(ents); return linux_errno(); }
    container_file_t *cf = container_file_alloc();
    if (!cf) { free(ents); close(host); return -LINUX_ENOMEM; }
    cf->is_dir = 1;
    cf->is_sysfs = is_sysfs;
    cf->ino = ino;
    cf->count = cnt;
    cf->pos = 0;
    cf->entries = ents;
    snprintf(cf->path, sizeof(cf->path), "%s", norm);
    hl_open_file_t *of = hl_open_file_create(FD_REGULAR, get_container_file_ops(),
        (uint32_t)(linux_flags & ~LINUX_O_CLOEXEC), cf);
    if (!of) { container_file_free(cf); close(host); return -LINUX_ENOMEM; }
    int gfd = hl_fd_install(of, host, (linux_flags & LINUX_O_CLOEXEC) ? LINUX_O_CLOEXEC : 0);
    if (gfd < 0) return -LINUX_EMFILE;
    container_set_fd_linux_flags(gfd, of, linux_flags);
    return gfd;
}

static int64_t net_vfs_install_file(const char *norm, const char *data, size_t len,
                                    int is_sysfs, int is_net_sink, uint64_t ino, int linux_flags) {
    int host = make_synthetic_fd((const uint8_t *)data, len);
    if (host < 0) return linux_errno();
    container_file_t *cf = container_file_alloc();
    if (!cf) { close(host); return -LINUX_ENOMEM; }
    cf->is_dir = 0;
    cf->is_sysfs = is_sysfs;
    cf->is_net_sink = is_net_sink;
    cf->file_size = len;
    cf->ino = ino;
    snprintf(cf->path, sizeof(cf->path), "%s", norm);
    hl_open_file_t *of = hl_open_file_create(FD_REGULAR, get_container_file_ops(),
        (uint32_t)(linux_flags & ~LINUX_O_CLOEXEC), cf);
    if (!of) { container_file_free(cf); close(host); return -LINUX_ENOMEM; }
    int gfd = hl_fd_install(of, host, (linux_flags & LINUX_O_CLOEXEC) ? LINUX_O_CLOEXEC : 0);
    if (gfd < 0) return -LINUX_EMFILE;
    container_set_fd_linux_flags(gfd, of, linux_flags);
    return gfd;
}

static int64_t net_vfs_open(const char *norm, int linux_flags) {
    if (net_endpoint() && !strncmp(norm, "/sys/class/net/", 15)) {
        struct stat st;
        int rc = net_view_stat(norm, &st);
        if (rc < 0) return rc;
        if (S_ISDIR(st.st_mode)) return net_vfs_install_dir(norm, 1, st.st_ino, linux_flags);
        char value[128];
        rc = net_read_view(norm, value, sizeof(value));
        if (rc < 0) return rc;
        return net_vfs_install_file(norm, value, (size_t)rc, 1, 0, st.st_ino, linux_flags);
    }
    if (!strcmp(norm, "/etc/resolv.conf") && !net_space()) {
        const char *system = getenv("HL_SYSTEM_VIEW");
        if (system && !strcmp(system, "1")) {
            if (linux_flags & (LINUX_O_WRONLY | LINUX_O_RDWR)) return -LINUX_EACCES;
            int fd = open("/private/var/run/resolv.conf", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
            if (fd < 0) return INT64_MIN;
            char dns[8192];
            ssize_t n = read(fd, dns, sizeof(dns));
            close(fd);
            if (n <= 0) return INT64_MIN;
            return net_vfs_install_file(norm, dns, (size_t)n, 0, 0, 0x51000020ULL, linux_flags);
        }
    }
    if (strcmp(norm, "/sys/class/net") == 0) {
        return net_vfs_install_dir(norm, 1, 0x50000001ULL, linux_flags);
    }
    if (strncmp(norm, "/sys/class/net/", 15) == 0) {
        const char *sub = norm + 15;
        const char *slash = strchr(sub, '/');
        hl_net_snapshot_t net;
        hl_net_snapshot(&net);
        if (!slash) {
            const hl_net_iface_t *iface = hl_net_find_name(&net, sub);
            if (!iface) return -LINUX_ENOENT;
            return net_vfs_install_dir(norm, 1, 0x50000010ULL + (uint64_t)iface->ifindex, linux_flags);
        }
        char iname[32];
        size_t il = (size_t)(slash - sub);
        if (il >= sizeof(iname)) return -LINUX_ENOENT;
        memcpy(iname, sub, il);
        iname[il] = '\0';
        const hl_net_iface_t *iface = hl_net_find_name(&net, iname);
        if (!iface) return -LINUX_ENOENT;
        if (!strcmp(slash + 1, "statistics"))
            return net_vfs_install_dir(norm, 1, 0x50000200ULL + (uint64_t)iface->ifindex, linux_flags);
        char buf[128];
        int n = net_format_sysfs_attr(iface, slash + 1, buf, sizeof(buf));
        if (n < 0) return -LINUX_ENOENT;
        size_t len = (size_t)n < sizeof(buf) ? (size_t)n : sizeof(buf) - 1U;
        return net_vfs_install_file(norm, buf, len, 1, 0,
            0x50000100ULL + (uint64_t)iface->ifindex * 32ULL, linux_flags);
    }

    if (strcmp(norm, "/proc/net") == 0 || strcmp(norm, "/proc/self/net") == 0) {
        return net_vfs_install_dir(norm, 0, 0x51000001ULL, linux_flags);
    }
    const char *pnet = NULL;
    if (strncmp(norm, "/proc/net/", 10) == 0) pnet = norm + 10;
    else if (strncmp(norm, "/proc/self/net/", 15) == 0) pnet = norm + 15;
    if (pnet) {
        size_t cap = net_proc_capacity();
        char *buf = malloc(cap);
        if (!buf) return -LINUX_ENOMEM;
        int n = net_format_proc_file(pnet, buf, cap);
        int64_t result = INT64_MIN;
        if (n >= 0) {
            size_t len = (size_t)n < cap ? (size_t)n : cap - 1U;
            result = net_vfs_install_file(norm, buf, len, 0, 0, 0x51000010ULL, linux_flags);
        } else if (n != -1) {
            result = n;
        }
        free(buf);
        return result;
    }

    int ps = classify_proc_sys_net(norm);
    if (ps != 0) {
        if (ps < 0) return -LINUX_ENOENT;
        if (ps == 2) {
            return net_vfs_install_dir(norm, 0, 0x52000001ULL, linux_flags);
        }
        const char *val = "0\n";
        return net_vfs_install_file(norm, val, 2U, 0, 1, 0x52000010ULL, linux_flags);
    }
    return INT64_MIN;
}

int64_t hl_container_netlink_socket(int domain, int real_type, int protocol, int nonblock, int cloexec) {
    if (domain != LINUX_AF_NETLINK) {
        /* Isolated namespace (ns != 0) UDP sockets never hold a raw host AF_INET/AF_INET6
         * SOCK_DGRAM FD: back them from birth with a stable local AF_UNIX SOCK_DGRAM mux
         * pair so epoll/poll/kqueue stays valid across bind, connect, and multi-peer sendto,
         * while egress goes through pinned DgramRelayPool proxy FDs (NET_UDP_CONNECT). */
        uint64_t ns = net_endpoint() ? net_space() : 0;
        if (ns != 0 && (domain == HL_LINUX_AF_INET || domain == HL_LINUX_AF_INET6) &&
            real_type == SOCK_DGRAM && (protocol == 0 || protocol == HL_LINUX_IPPROTO_UDP)) {
            int prc = net_prepare(ns);
            if (prc < 0) return prc;
            int pair[2] = { -1, -1 };
            if (socketpair(AF_UNIX, SOCK_DGRAM, 0, pair) < 0) return linux_errno();
            net_tune_unix_dgram(pair[0]);
            net_tune_unix_dgram(pair[1]);
            (void)fcntl(pair[1], F_SETFD, FD_CLOEXEC);
            int tx_fl = fcntl(pair[1], F_GETFL);
            if (tx_fl >= 0) (void)fcntl(pair[1], F_SETFL, tx_fl | O_NONBLOCK);
            if (nonblock) {
                int fl = fcntl(pair[0], F_GETFL);
                if (fl >= 0) (void)fcntl(pair[0], F_SETFL, fl | O_NONBLOCK);
            }
            if (cloexec) (void)fcntl(pair[0], F_SETFD, FD_CLOEXEC);
            hl_descriptor_t *udp_desc = NULL;
            int gfd = hl_wc_socket_alloc_retained(pair[0], 0, -1, &udp_desc);
            if (gfd < 0) {
                close(pair[1]);
                return -LINUX_EMFILE;
            }
            int lflags = (cloexec ? LINUX_O_CLOEXEC : 0) | (nonblock ? LINUX_O_NONBLOCK : 0);
            pthread_mutex_lock(&fd_lock);
            if (fd_table[gfd].desc == udp_desc)
                fd_table[gfd].linux_flags = lflags;
            pthread_mutex_unlock(&fd_lock);
            net_binding_t *b = (udp_desc && udp_desc->of) ? net_binding_alloc(udp_desc->of, ns, 1) : NULL;
            if (!b) {
                close(pair[1]);
                hl_fd_detached_t detached = {0};
                if (hl_fd_remove_exact(gfd, udp_desc, &detached) == 0)
                    hl_fd_detached_finish(&detached);
                if (udp_desc) hl_descriptor_release(udp_desc);
                return -LINUX_ENOMEM;
            }
            b->family = (domain == HL_LINUX_AF_INET6) ? AF_INET6 : AF_INET;
            b->address[0] = (domain == HL_LINUX_AF_INET6) ? 10 : 2;
            b->address[24] = 17;
            b->mux_tx_fd = pair[1];
            pthread_mutex_lock(&g_nl_lock);
            b->next = net_bindings;
            net_bindings = b;
            pthread_mutex_unlock(&g_nl_lock);
            if (udp_desc) hl_descriptor_release(udp_desc);
            return gfd;
        }
        return INT64_MIN;
    }
    (void)real_type;
    if (protocol == LINUX_NETLINK_AUDIT || protocol < 0 || protocol >= 32) {
        return -LINUX_EPROTONOSUPPORT;
    }
    int fd = -1;
    int reply_fd = -1;
    if (protocol == LINUX_NETLINK_KOBJECT_UEVENT) {
        /* Uevent sockets only receive broker datagrams after bind(); keep them
         * unconnected so there is no peer fd that could close and trigger EOF. */
        fd = socket(AF_UNIX, SOCK_DGRAM, 0);
        if (fd < 0) return linux_errno();
    } else {
        int pair[2] = { -1, -1 };
        if (socketpair(AF_UNIX, SOCK_DGRAM, 0, pair) < 0) return linux_errno();
        fd = pair[0];
        reply_fd = pair[1];
        /* The complete multipart dump is queued before the guest can read it. */
        int buf_sz = protocol == LINUX_NETLINK_ROUTE ? 256 * 1024 : 65536;
        (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &buf_sz, sizeof(buf_sz));
        (void)setsockopt(reply_fd, SOL_SOCKET, SO_SNDBUF, &buf_sz, sizeof(buf_sz));
        fcntl(reply_fd, F_SETFD, FD_CLOEXEC);
        int rfl = fcntl(reply_fd, F_GETFL);
        if (rfl >= 0) fcntl(reply_fd, F_SETFL, rfl | O_NONBLOCK);
    }
    if (nonblock) {
        int fl = fcntl(fd, F_GETFL);
        if (fl >= 0) fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    }
    if (cloexec) fcntl(fd, F_SETFD, FD_CLOEXEC);
    hl_descriptor_t *nl_desc = NULL;
    int gfd = hl_wc_socket_alloc_retained(fd, 0, -1, &nl_desc);
    if (gfd < 0) {
        if (reply_fd >= 0) close(reply_fd);
        return -LINUX_EMFILE;
    }
    int lflags = (cloexec ? LINUX_O_CLOEXEC : 0) | (nonblock ? LINUX_O_NONBLOCK : 0);
    pthread_mutex_lock(&fd_lock);
    if (fd_table[gfd].desc == nl_desc)
        fd_table[gfd].linux_flags = lflags;
    pthread_mutex_unlock(&fd_lock);
    if (nl_desc && nl_desc->of) {
        nl_register(nl_desc->of, protocol, reply_fd);
    } else if (reply_fd >= 0) {
        close(reply_fd);
    }
    if (nl_desc) hl_descriptor_release(nl_desc);
    return gfd;
}

/* sys_bind/sys_connect call these hooks before the native network gate.
 * Keep native sockets for host routes. A virtual destination must never
 * fall through to a Darwin connect, even after an RPC failure. */
static int64_t net_inet(guest_t *g, hl_fd_ref_t *ref, uint64_t addr, uint32_t len, int dial, struct sockaddr_storage *dest) {
    if (!net_endpoint() || len < 2) return INT64_MIN;
    int is_mux_udp = 0;
    int b_family = 0;
    uint64_t b_ns = 0;
    pthread_mutex_lock(&g_nl_lock);
    net_binding_t *existing = net_binding_find_locked(ref->of);
    if (existing && existing->is_udp) {
        b_family = existing->family;
        b_ns = existing->ns;
        if (existing->mux_tx_fd >= 0) is_mux_udp = 1;
    }
    pthread_mutex_unlock(&g_nl_lock);

    uint8_t sa[28], wire[24] = {0};
    if (guest_read(g, addr, sa, 2) < 0) return -LINUX_EFAULT;
    if (is_mux_udp && dial && !dest && sa[0] == 0 && sa[1] == 0) {
        /* connect(AF_UNSPEC) dissolves a UDP peer association on Linux. */
        pthread_mutex_lock(&g_nl_lock);
        net_binding_t *b = net_binding_find_locked(ref->of);
        if (b && b->is_udp) {
            b->has_peer = 0;
            b->peer_is_virtual = 0;
            memset(b->peer, 0, sizeof(b->peer));
        }
        pthread_mutex_unlock(&g_nl_lock);
        return 0;
    }
    if (sa[1] || (sa[0] != 2 && sa[0] != 10))
        return is_mux_udp ? -LINUX_EAFNOSUPPORT : INT64_MIN;
    int v6 = sa[0] == 10;
    size_t size = v6 ? 28 : 16;
    if (len < size) return -LINUX_EINVAL;
    if (guest_read(g, addr, sa, size) < 0) return -LINUX_EFAULT;
    int family = b_family;
    socklen_t slen = 0;
    if (!family) {
        struct sockaddr_storage local;
        slen = sizeof(local);
        family = getsockname(ref->host_fd, (struct sockaddr *)&local, &slen) ? 0 : local.ss_family;
#ifdef __APPLE__
        /* An unbound socket need not have a usable local address. Check the
         * socket domain before falling through to the empty-netns gate. */
        if (!family) {
            struct socket_fdinfo info;
            if (proc_pidfdinfo(getpid(), ref->host_fd, PROC_PIDFDSOCKETINFO, &info, sizeof(info)) ==
                (int)sizeof(info)) family = info.psi.soi_family;
        }
#endif
    }
    if (family != (v6 ? AF_INET6 : AF_INET))
        return is_mux_udp ? -LINUX_EAFNOSUPPORT : INT64_MIN;
    memcpy(wire, sa, 4);
    memcpy(wire + 4, sa + (v6 ? 8 : 4), v6 ? 20 : 4);
    uint64_t ns = is_mux_udp ? b_ns : net_space();
    int rc = net_prepare(ns);
    if (rc < 0) return rc;
    if (!dial && ns) return net_reserve(ref, ns, wire);
    if (!ns) {
        uint32_t index = 0;
        if (!dial) {
            if (!net_wire_is_unspecified(wire)) {
                rc = net_rpc(0, NET_PATH, wire, sizeof(wire), &index, sizeof(index), NULL);
                if (rc == (int)sizeof(index) && index == 0) {
                    /* Root-netns bind on a virtual bridge gateway IP (e.g. aardvark-dns 10.89.0.1:53). */
                    return net_reserve(ref, 0, wire);
                }
            }
            rc = net_rpc(0, NET_BIND, wire, sizeof(wire), &index, sizeof(index), NULL);
            if (rc < 0) return rc;
            return INT64_MIN;
        }
        rc = net_rpc(0, NET_PATH, wire, sizeof(wire), &index, sizeof(index), NULL);
        if (rc < 0) return rc;
        if (rc != (int)sizeof(index)) return -LINUX_EPROTO;
        if (index) {
            int level = v6 ? IPPROTO_IPV6 : IPPROTO_IP;
            int option = v6 ? IPV6_BOUND_IF : IP_BOUND_IF;
            if (setsockopt(ref->host_fd, level, option, &index, sizeof(index))) return linux_errno();
            return INT64_MIN;
        }
    }
    /* The coordinator must select the worker and check the route together.
     * A private socket must never fall back to a native host connect. */
    int type = 0;
    slen = sizeof(type);
    if (getsockopt(ref->host_fd, SOL_SOCKET, SO_TYPE, &type, &slen)) return linux_errno();
    if (type != SOCK_STREAM && type != SOCK_DGRAM) return -LINUX_EOPNOTSUPP;
    if (type == SOCK_DGRAM) {
        uint32_t path_index = 0;
        int prc = net_rpc(ns, NET_PATH, wire, sizeof(wire), &path_index, sizeof(path_index), NULL);
        if (prc == (int)sizeof(path_index) && path_index == 0) {
            /* Virtual UDP destination (e.g. bridge gateway DNS 10.89.0.1:53 or container peer). */
            uint8_t local_wire[24] = {0};
            uint64_t bns = ns;
            int erc = net_ensure_virtual_udp(ref, ns, wire[0], local_wire, &bns);
            if (erc < 0) return erc;
            if (!dest) {
                net_binding_set_peer(ref->of, bns, wire, local_wire, 1, 1);
            }
            return 0;
        }
        if (ns != 0) {
            /* Isolated ns != 0 UDP egress: never request a raw host UDP FD via
             * NET_UDP_SOCKET. Open/reuse a pinned AF_UNIX DgramRelayPool proxy FD
             * via NET_UDP_CONNECT and route replies through the socket's mux pair. */
            if (prc < 0) return prc;
            if (prc != (int)sizeof(path_index)) return -LINUX_EPROTO;
            int perc = net_udp_pinned_ensure_peer(ref, ns, wire, 0);
            if (perc < 0) return perc;
            if (!dest) {
                net_binding_set_peer(ref->of, ns, wire, NULL, 1, 0);
            }
            return 0;
        }
    }
    if (dest) {
        if (ns != 0) return -LINUX_EPERM;
        if (type != SOCK_DGRAM) return INT64_MIN;
        /* Use exactly the address checked by the broker, even if a guest
         * thread changes its sockaddr while the RPC is in flight. */
        memcpy(dest, sa, size);
#ifdef __APPLE__
        dest->ss_len = (uint8_t)size;
#endif
        dest->ss_family = family;
        int level = v6 ? IPPROTO_IPV6 : IPPROTO_IP;
        int option = v6 ? IPV6_BOUND_IF : IP_BOUND_IF;
        uint32_t bound = 0, index = 0;
        slen = sizeof(bound);
        if (!getsockopt(ref->host_fd, level, option, &bound, &slen) && bound) {
            rc = net_rpc(ns, NET_PATH, wire, sizeof(wire), &index, sizeof(index), NULL);
            if (rc < 0) return rc;
            if (rc != (int)sizeof(index)) return -LINUX_EPROTO;
            if (index == bound) return 0; /* Preserve source port and pending replies. */
        }
    }
    if (!ref->desc || ref->owns_host_fd) return -LINUX_EBADF;
    int flags = fcntl(ref->host_fd, F_GETFL);
    int descriptor_flags = fcntl(ref->host_fd, F_GETFD);
    if (flags < 0 || descriptor_flags < 0) return linux_errno();
    int connected = -1;
    uint16_t op = (dest && ns == 0) ? NET_UDP_SOCKET : type == SOCK_DGRAM ? NET_UDP_CONNECT : NET_TCP_CONNECT;
    uint8_t wire_reply[24] = {0};
    rc = net_rpc(ns, op, wire, sizeof(wire), wire_reply, sizeof(wire_reply), &connected);
    if (connected < 0) return rc < 0 ? rc : -LINUX_EIO;
    if (rc == -LINUX_EINPROGRESS && !(flags & O_NONBLOCK)) {
        struct pollfd pfd = { .fd = connected, .events = POLLOUT };
        int error = 0;
        slen = sizeof(error);
        thread_guest_leave();
        int pr = poll(&pfd, 1, -1);
        int perr = errno;
        thread_guest_enter();
        if (pr < 0 || getsockopt(connected, SOL_SOCKET, SO_ERROR, &error, &slen) || error) {
            errno = error ? error : (pr < 0 ? perr : errno);
            rc = (int)linux_errno();
            close(connected);
            return rc;
        }
        rc = 0;
    }
    int is_virtual_peer = 0;
    if (op == NET_TCP_CONNECT) {
        struct sockaddr_storage css;
        socklen_t clen = sizeof(css);
        if (getsockname(connected, (struct sockaddr *)&css, &clen) == 0 && css.ss_family == AF_UNIX)
            is_virtual_peer = 1;
    }
    int one = 1;
    if (setsockopt(connected, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one)) ||
        fcntl(connected, F_SETFL, flags & O_NONBLOCK) < 0 ||
        dup2(connected, ref->host_fd) < 0 || fcntl(ref->host_fd, F_SETFD, descriptor_flags) < 0)
        rc = (int)linux_errno();
    close(connected);
    if ((rc == 0 || rc == -LINUX_EINPROGRESS) && is_virtual_peer) {
        net_binding_set_peer(ref->of, ns, wire, NULL, 0, 1);
    }
    return rc < 0 ? rc : 0;
}

int64_t hl_container_netlink_bind(guest_t *g, int fd, uint64_t addr_gva, uint32_t addrlen) {
    hl_fd_ref_t ref = {0};
    if (hl_fd_get_pinned(fd, &ref) < 0) return INT64_MIN;
    pthread_mutex_lock(&g_nl_lock);
    container_netlink_t *nl = nl_find_locked(ref.of);
    if (!nl) {
        pthread_mutex_unlock(&g_nl_lock);
        int64_t rc = net_inet(g, &ref, addr_gva, addrlen, 0, NULL);
        hl_fd_put(&ref);
        return rc;
    }
    if (addrlen < sizeof(linux_sockaddr_nl_t)) {
        pthread_mutex_unlock(&g_nl_lock);
        hl_fd_put(&ref);
        return -LINUX_EINVAL;
    }
    linux_sockaddr_nl_t sa;
    if (guest_read(g, addr_gva, &sa, sizeof(sa)) < 0) {
        pthread_mutex_unlock(&g_nl_lock);
        hl_fd_put(&ref);
        return -LINUX_EFAULT;
    }
    if (sa.nl_family != LINUX_AF_NETLINK) {
        pthread_mutex_unlock(&g_nl_lock);
        hl_fd_put(&ref);
        return -LINUX_EAFNOSUPPORT;
    }
    nl->nl_pid = sa.nl_pid ? sa.nl_pid : (uint32_t)(g_vpid > 0 ? g_vpid : (int32_t)getpid());
    if (sa.nl_groups != 0U) {
        nl->nl_groups |= sa.nl_groups;
    }
    int is_uevent = (nl->protocol == LINUX_NETLINK_KOBJECT_UEVENT);
    int is_route = (nl->protocol == LINUX_NETLINK_ROUTE);
    uint32_t eff_groups = nl->nl_groups;
    pthread_mutex_unlock(&g_nl_lock);
    if (is_route && g_active && eff_groups != 0U) {
        nl_route_sync_subscription(ref.of);
    }
    if (is_uevent && g_active && eff_groups != 0 && ref.host_fd >= 0) {
        int32_t sub_fd = -1;
        if (wc_hl_uevent_subscribe(eff_groups, &sub_fd) == 0 && sub_fd >= 0) {
            int old_fl = fcntl(ref.host_fd, F_GETFL);
            int old_fdfl = fcntl(ref.host_fd, F_GETFD);
            if (old_fl >= 0) {
                int sub_fl = fcntl(sub_fd, F_GETFL);
                if (sub_fl >= 0) {
                    if (old_fl & O_NONBLOCK) fcntl(sub_fd, F_SETFL, sub_fl | O_NONBLOCK);
                    else fcntl(sub_fd, F_SETFL, sub_fl & ~O_NONBLOCK);
                }
            }
            if (dup2(sub_fd, ref.host_fd) >= 0) {
                if (old_fdfl >= 0 && (old_fdfl & FD_CLOEXEC)) {
                    fcntl(ref.host_fd, F_SETFD, FD_CLOEXEC);
                }
                int stale_rfd = -1;
                pthread_mutex_lock(&g_nl_lock);
                container_netlink_t *nl2 = nl_find_locked(ref.of);
                if (nl2 && nl2->reply_fd >= 0) {
                    stale_rfd = nl2->reply_fd;
                    nl2->reply_fd = -1;
                }
                pthread_mutex_unlock(&g_nl_lock);
                if (stale_rfd >= 0) close(stale_rfd);
            }
            close(sub_fd);
        }
    }
    hl_fd_put(&ref);
    return 0;
}

int hl_container_netlink_recover_eof(hl_open_file_t *of, int host_fd) {
    if (!of || host_fd < 0) return -1;
    pthread_mutex_lock(&g_nl_lock);
    container_netlink_t *nl = nl_find_locked(of);
    if (!nl) {
        pthread_mutex_unlock(&g_nl_lock);
        return -1;
    }
    int protocol = nl->protocol;
    uint32_t eff_groups = nl->nl_groups;
    pthread_mutex_unlock(&g_nl_lock);

    int old_fl = fcntl(host_fd, F_GETFL);
    int old_fdfl = fcntl(host_fd, F_GETFD);

    if (protocol == LINUX_NETLINK_KOBJECT_UEVENT) {
        int fresh_fd = -1;
        if (g_active && eff_groups != 0U) {
            int32_t sub_fd = -1;
            if (wc_hl_uevent_subscribe(eff_groups, &sub_fd) == 0 && sub_fd >= 0) {
                fresh_fd = (int)sub_fd;
            }
        }
        if (fresh_fd < 0) {
            fresh_fd = socket(AF_UNIX, SOCK_DGRAM, 0);
            if (fresh_fd < 0) return -1;
        }
        if (old_fl >= 0) {
            int fl = fcntl(fresh_fd, F_GETFL);
            if (fl >= 0) {
                if (old_fl & O_NONBLOCK) (void)fcntl(fresh_fd, F_SETFL, fl | O_NONBLOCK);
                else (void)fcntl(fresh_fd, F_SETFL, fl & ~O_NONBLOCK);
            }
        }
        if (dup2(fresh_fd, host_fd) < 0) {
            close(fresh_fd);
            return -1;
        }
        if (old_fdfl >= 0 && (old_fdfl & FD_CLOEXEC)) {
            (void)fcntl(host_fd, F_SETFD, FD_CLOEXEC);
        }
        if (fresh_fd != host_fd) close(fresh_fd);

        int stale_rfd = -1;
        pthread_mutex_lock(&g_nl_lock);
        container_netlink_t *nl2 = nl_find_locked(of);
        if (nl2 && nl2->reply_fd >= 0) {
            stale_rfd = nl2->reply_fd;
            nl2->reply_fd = -1;
        }
        pthread_mutex_unlock(&g_nl_lock);
        if (stale_rfd >= 0) close(stale_rfd);
        return 0;
    }

    int pair[2] = { -1, -1 };
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, pair) < 0) return -1;
    int is_route = (protocol == LINUX_NETLINK_ROUTE);
    int buf_sz = is_route ? 256 * 1024 : 65536;
    (void)setsockopt(pair[0], SOL_SOCKET, SO_RCVBUF, &buf_sz, sizeof(buf_sz));
    (void)setsockopt(pair[1], SOL_SOCKET, SO_SNDBUF, &buf_sz, sizeof(buf_sz));
    (void)fcntl(pair[1], F_SETFD, FD_CLOEXEC);
    int rfl = fcntl(pair[1], F_GETFL);
    if (rfl >= 0) (void)fcntl(pair[1], F_SETFL, rfl | O_NONBLOCK);
    if (old_fl >= 0) {
        int fl = fcntl(pair[0], F_GETFL);
        if (fl >= 0) {
            if (old_fl & O_NONBLOCK) (void)fcntl(pair[0], F_SETFL, fl | O_NONBLOCK);
            else (void)fcntl(pair[0], F_SETFL, fl & ~O_NONBLOCK);
        }
    }
    if (dup2(pair[0], host_fd) < 0) {
        close(pair[0]);
        close(pair[1]);
        return -1;
    }
    if (old_fdfl >= 0 && (old_fdfl & FD_CLOEXEC)) {
        (void)fcntl(host_fd, F_SETFD, FD_CLOEXEC);
    }
    if (pair[0] != host_fd) close(pair[0]);

    int old_rfd = -1;
    int need_route_sync = 0;
    pthread_mutex_lock(&g_nl_lock);
    container_netlink_t *nl2 = nl_find_locked(of);
    if (!nl2) {
        pthread_mutex_unlock(&g_nl_lock);
        close(pair[1]);
        return -1;
    }
    old_rfd = nl2->reply_fd;
    nl2->reply_fd = pair[1];
    if (is_route && g_active && nl2->nl_groups != 0U) {
        nl2->route_sub_id = 0;
        need_route_sync = 1;
    }
    pthread_mutex_unlock(&g_nl_lock);

    if (old_rfd >= 0) close(old_rfd);
    if (need_route_sync) nl_route_sync_subscription(of);
    return 0;
}

int64_t hl_container_netlink_connect(guest_t *g, int fd, uint64_t addr_gva, uint32_t addrlen) {
    hl_fd_ref_t ref = {0};
    if (hl_fd_get_pinned(fd, &ref) < 0) return INT64_MIN;
    pthread_mutex_lock(&g_nl_lock);
    container_netlink_t *nl = nl_find_locked(ref.of);
    pthread_mutex_unlock(&g_nl_lock);
    int64_t rc = nl ? 0 : net_inet(g, &ref, addr_gva, addrlen, 1, NULL);
    hl_fd_put(&ref);
    if (!nl) return rc;
    if (addrlen < sizeof(linux_sockaddr_nl_t)) return -LINUX_EINVAL;
    linux_sockaddr_nl_t sa;
    if (guest_read(g, addr_gva, &sa, sizeof(sa)) < 0) return -LINUX_EFAULT;
    if (sa.nl_family != LINUX_AF_NETLINK) return -LINUX_EAFNOSUPPORT;
    return 0;
}

int64_t hl_container_netlink_getsockname(guest_t *g, int fd, uint64_t addr_gva, uint64_t addrlen_gva) {
    hl_fd_ref_t ref = {0};
    if (hl_fd_get_pinned(fd, &ref) < 0) return INT64_MIN;
    pthread_mutex_lock(&g_nl_lock);
    container_netlink_t *nl = nl_find_locked(ref.of);
    if (!nl) {
        for (net_binding_t *b = net_bindings; b; b = b->next) {
            if (b->of != ref.of || (!b->has_endpoint && b->address[0] == 0)) continue;
            uint8_t local[28] = {0};
            int v6 = b->address[0] == 10;
            uint32_t actual = v6 ? 28 : 16, cap = 0;
            memcpy(local, b->address, 4);
            memcpy(local + (v6 ? 8 : 4), b->address + 4, v6 ? 20 : 4);
            pthread_mutex_unlock(&g_nl_lock);
            hl_fd_put(&ref);
            if (guest_read(g, addrlen_gva, &cap, sizeof(cap)) < 0 ||
                (cap && guest_write(g, addr_gva, local, cap < actual ? cap : actual) < 0) ||
                guest_write(g, addrlen_gva, &actual, sizeof(actual)) < 0) return -LINUX_EFAULT;
            return 0;
        }
        pthread_mutex_unlock(&g_nl_lock);
        hl_fd_put(&ref);
        return INT64_MIN;
    }
    linux_sockaddr_nl_t sa;
    memset(&sa, 0, sizeof(sa));
    sa.nl_family = LINUX_AF_NETLINK;
    sa.nl_pid = nl->nl_pid ? nl->nl_pid : (uint32_t)(g_vpid > 0 ? g_vpid : (int32_t)getpid());
    sa.nl_groups = nl->nl_groups;
    pthread_mutex_unlock(&g_nl_lock);
    hl_fd_put(&ref);

    uint32_t guest_len = 0;
    if (guest_read(g, addrlen_gva, &guest_len, sizeof(guest_len)) < 0) return -LINUX_EFAULT;
    uint32_t actual = (uint32_t)sizeof(sa);
    uint32_t write_len = guest_len < actual ? guest_len : actual;
    if (write_len > 0 && guest_write(g, addr_gva, &sa, write_len) < 0) return -LINUX_EFAULT;
    if (guest_write(g, addrlen_gva, &actual, sizeof(actual)) < 0) return -LINUX_EFAULT;
    return 0;
}

int64_t hl_container_netlink_setsockopt(int fd, int level, int optname) {
    hl_fd_ref_t ref = {0};
    if (hl_fd_get_pinned(fd, &ref) < 0) return INT64_MIN;
    pthread_mutex_lock(&g_nl_lock);
    container_netlink_t *nl = nl_find_locked(ref.of);
    pthread_mutex_unlock(&g_nl_lock);
    hl_fd_put(&ref);
    if (!nl) return INT64_MIN;
    if (level == LINUX_SOL_NETLINK || level == LINUX_SOL_SOCKET) {
        (void)optname;
        return 0;
    }
    return INT64_MIN;
}

int64_t hl_container_netlink_setsockopt_val(guest_t *g, int fd, int level, int optname,
                                            uint64_t optval_gva, uint32_t optlen) {
    hl_fd_ref_t ref = {0};
    if (hl_fd_get_pinned(fd, &ref) < 0) return INT64_MIN;
    pthread_mutex_lock(&g_nl_lock);
    int is_nl = nl_find_locked(ref.of) != NULL;
    pthread_mutex_unlock(&g_nl_lock);
    if (!is_nl) {
        pthread_mutex_lock(&g_nl_lock);
        net_binding_t *b = net_binding_find_locked(ref.of);
        int is_virt = b != NULL;
        int is_mux_udp = (b && b->is_udp && b->mux_tx_fd >= 0);
        pthread_mutex_unlock(&g_nl_lock);
        if (is_mux_udp) {
            /* Forward timeout and buffer size options to the backing AF_UNIX socket. */
            if (level == LINUX_SOL_SOCKET &&
                (optname == HL_LINUX_SO_RCVTIMEO || optname == HL_LINUX_SO_SNDTIMEO ||
                 optname == HL_LINUX_SO_RCVTIMEO_NEW || optname == HL_LINUX_SO_SNDTIMEO_NEW ||
                 optname == LINUX_SO_SNDBUF || optname == LINUX_SO_RCVBUF)) {
                hl_fd_put(&ref);
                return INT64_MIN;
            }
            if (g && optlen >= (uint32_t)sizeof(int32_t)) {
                int32_t val = 0;
                if (guest_read(g, optval_gva, &val, sizeof(val)) == 0) {
                    pthread_mutex_lock(&g_nl_lock);
                    net_binding_t *b2 = net_binding_find_locked(ref.of);
                    if (b2 && b2->is_udp) {
                        if (level == LINUX_SOL_SOCKET && optname == HL_LINUX_SO_BROADCAST)
                            b2->so_broadcast = (val != 0) ? 1 : 0;
                        else if (level == LINUX_IPPROTO_IP && optname == HL_LINUX_IP_TTL &&
                                 val >= 1 && val <= 255)
                            b2->ip_ttl = val;
                        else if (level == LINUX_IPPROTO_IPV6 && optname == HL_LINUX_IPV6_V6ONLY)
                            b2->ipv6_v6only = (val != 0) ? 1 : 0;
                    }
                    pthread_mutex_unlock(&g_nl_lock);
                }
            }
            hl_fd_put(&ref);
            if (level == LINUX_SOL_SOCKET || level == LINUX_IPPROTO_IP ||
                level == LINUX_IPPROTO_IPV6 || level == HL_LINUX_IPPROTO_UDP) {
                return 0;
            }
            return INT64_MIN;
        }
        hl_fd_put(&ref);
        if (is_virt && (level == LINUX_SOL_SOCKET || level == LINUX_IPPROTO_IP ||
                        level == LINUX_IPPROTO_TCP || level == LINUX_IPPROTO_IPV6 ||
                        level == HL_LINUX_IPPROTO_UDP)) {
            return 0;
        }
        return INT64_MIN;
    }
    if (level == LINUX_SOL_SOCKET && optname == LINUX_SO_PASSCRED) {
        if (!g) {
            hl_fd_put(&ref);
            return -LINUX_EFAULT;
        }
        if (optlen < (uint32_t)sizeof(int32_t)) {
            hl_fd_put(&ref);
            return -LINUX_EINVAL;
        }
        int32_t val = 0;
        if (guest_read(g, optval_gva, &val, sizeof(val)) < 0) {
            hl_fd_put(&ref);
            return -LINUX_EFAULT;
        }
        pthread_mutex_lock(&g_nl_lock);
        container_netlink_t *nl = nl_find_locked(ref.of);
        if (nl) nl->passcred = (val != 0);
        pthread_mutex_unlock(&g_nl_lock);
        hl_fd_put(&ref);
        return 0;
    }
    if (level == LINUX_SOL_NETLINK &&
        (optname == HL_LINUX_NETLINK_ADD_MEMBERSHIP || optname == HL_LINUX_NETLINK_DROP_MEMBERSHIP)) {
        if (!g) {
            hl_fd_put(&ref);
            return -LINUX_EFAULT;
        }
        if (optlen < (uint32_t)sizeof(uint32_t)) {
            hl_fd_put(&ref);
            return -LINUX_EINVAL;
        }
        uint32_t group = 0;
        if (guest_read(g, optval_gva, &group, sizeof(group)) < 0) {
            hl_fd_put(&ref);
            return -LINUX_EFAULT;
        }
        int need_route_sync = 0;
        pthread_mutex_lock(&g_nl_lock);
        container_netlink_t *nl = nl_find_locked(ref.of);
        if (nl && group >= 1U && group <= 32U) {
            uint32_t bit = 1U << (group - 1U);
            if (optname == HL_LINUX_NETLINK_ADD_MEMBERSHIP) {
                nl->nl_groups |= bit;
            } else {
                nl->nl_groups &= ~bit;
            }
            if (nl->protocol == LINUX_NETLINK_ROUTE) {
                need_route_sync = 1;
            }
        }
        pthread_mutex_unlock(&g_nl_lock);
        if (need_route_sync) {
            nl_route_sync_subscription(ref.of);
        }
        hl_fd_put(&ref);
        return 0;
    }
    hl_fd_put(&ref);
    if (level == LINUX_SOL_NETLINK || level == LINUX_SOL_SOCKET) {
        return 0;
    }
    return INT64_MIN;
}

int64_t hl_container_netlink_getsockopt(guest_t *g, int fd, int level, int optname,
                                        uint64_t optval_gva, uint64_t optlen_gva) {
    hl_fd_ref_t ref = {0};
    if (hl_fd_get_pinned(fd, &ref) < 0) return INT64_MIN;
    pthread_mutex_lock(&g_nl_lock);
    container_netlink_t *nl = nl_find_locked(ref.of);
    if (!nl) {
        net_binding_t *b = net_binding_find_locked(ref.of);
        if (b && b->is_udp && b->mux_tx_fd >= 0) {
            int handled = 0;
            int32_t out_val = 0;
            if (level == LINUX_SOL_SOCKET) {
                if (optname == HL_LINUX_SO_DOMAIN) {
                    out_val = (b->family == AF_INET6) ? HL_LINUX_AF_INET6 : HL_LINUX_AF_INET;
                    handled = 1;
                } else if (optname == HL_LINUX_SO_PROTOCOL) {
                    out_val = HL_LINUX_IPPROTO_UDP;
                    handled = 1;
                } else if (optname == HL_LINUX_SO_TYPE) {
                    out_val = SOCK_DGRAM;
                    handled = 1;
                } else if (optname == HL_LINUX_SO_ERROR) {
                    out_val = 0;
                    handled = 1;
                } else if (optname == HL_LINUX_SO_BROADCAST) {
                    out_val = b->so_broadcast ? 1 : 0;
                    handled = 1;
                }
            } else if (level == LINUX_IPPROTO_IP) {
                out_val = (optname == HL_LINUX_IP_TTL) ? (b->ip_ttl > 0 ? b->ip_ttl : 64) : 0;
                handled = 1;
            } else if (level == LINUX_IPPROTO_IPV6) {
                out_val = (optname == HL_LINUX_IPV6_V6ONLY) ? (b->ipv6_v6only ? 1 : 0) : 0;
                handled = 1;
            } else if (level == HL_LINUX_IPPROTO_UDP) {
                out_val = 0;
                handled = 1;
            }
            pthread_mutex_unlock(&g_nl_lock);
            hl_fd_put(&ref);
            if (!handled) return INT64_MIN;
            if (!g) return -LINUX_EFAULT;
            uint32_t len = 0;
            if (guest_read(g, optlen_gva, &len, sizeof(len)) < 0) return -LINUX_EFAULT;
            if ((int32_t)len < 0) return -LINUX_EINVAL;
            if (len > (uint32_t)sizeof(out_val)) len = (uint32_t)sizeof(out_val);
            if ((len > 0 && guest_write(g, optval_gva, &out_val, len) < 0) ||
                guest_write(g, optlen_gva, &len, sizeof(len)) < 0) {
                return -LINUX_EFAULT;
            }
            return 0;
        }
        pthread_mutex_unlock(&g_nl_lock);
        hl_fd_put(&ref);
        return INT64_MIN;
    }
    if (level == LINUX_SOL_SOCKET && optname == LINUX_SO_PASSCRED) {
        int32_t enabled = nl->passcred ? 1 : 0;
        pthread_mutex_unlock(&g_nl_lock);
        hl_fd_put(&ref);
        if (!g) return -LINUX_EFAULT;
        uint32_t len = 0;
        if (guest_read(g, optlen_gva, &len, sizeof(len)) < 0) return -LINUX_EFAULT;
        if (len > (uint32_t)sizeof(enabled)) len = (uint32_t)sizeof(enabled);
        if ((len > 0 && guest_write(g, optval_gva, &enabled, len) < 0) ||
            guest_write(g, optlen_gva, &len, sizeof(len)) < 0) {
            return -LINUX_EFAULT;
        }
        return 0;
    }
    pthread_mutex_unlock(&g_nl_lock);
    hl_fd_put(&ref);
    return INT64_MIN;
}

int hl_container_netlink_recv_meta(hl_open_file_t *of, int *protocol_out,
                                   uint32_t *nl_groups_out, int *passcred_out) {
    if (!of) return 0;
    pthread_mutex_lock(&g_nl_lock);
    container_netlink_t *nl = nl_find_locked(of);
    if (!nl) {
        pthread_mutex_unlock(&g_nl_lock);
        return 0;
    }
    if (protocol_out) *protocol_out = nl->protocol;
    if (nl_groups_out) *nl_groups_out = nl->nl_groups;
    if (passcred_out) *passcred_out = nl->passcred;
    pthread_mutex_unlock(&g_nl_lock);
    return 1;
}

int64_t hl_container_netlink_sendto(int fd, uint64_t len) {
    hl_fd_ref_t ref = {0};
    if (hl_fd_get_pinned(fd, &ref) < 0) return INT64_MIN;
    pthread_mutex_lock(&g_nl_lock);
    container_netlink_t *nl = nl_find_locked(ref.of);
    pthread_mutex_unlock(&g_nl_lock);
    hl_fd_put(&ref);
    if (!nl) return INT64_MIN;
    return (int64_t)len;
}

static int64_t net_udp_send_virtual(hl_fd_ref_t *ref, uint64_t ns,
                                    const uint8_t dst_wire[24],
                                    const uint8_t *payload, size_t len) {
    if (len > NET_MAX - 48) return -LINUX_EMSGSIZE;
    uint8_t local_wire[24] = {0};
    uint64_t bns = ns;
    int erc = net_ensure_virtual_udp(ref, ns, dst_wire[0], local_wire, &bns);
    if (erc < 0) return erc;
    uint8_t *frame = malloc(48 + len);
    if (!frame) return -LINUX_ENOMEM;
    memcpy(frame, local_wire, 24);
    memcpy(frame + 24, dst_wire, 24);
    if (len > 0) memcpy(frame + 48, payload, len);
    int rc = net_rpc(bns, NET_UDP_SEND, frame, 48 + len, NULL, 0, NULL);
    free(frame);
    return rc < 0 ? rc : (int64_t)len;
}

static int64_t net_udp_recv_virtual(hl_fd_ref_t *ref, int linux_flags,
                                    uint8_t *out_buf, size_t out_cap,
                                    uint8_t src_wire_out[24], size_t *pkt_len_out) {
    if (linux_flags & 0x2000 /* MSG_ERRQUEUE */) return -LINUX_EAGAIN;
    int fd_flags = fcntl(ref->host_fd, F_GETFL);
    if (fd_flags < 0) return linux_errno();
    int nonblock = ((fd_flags & O_NONBLOCK) != 0) || ((linux_flags & 0x40 /* MSG_DONTWAIT */) != 0);
    int recv_flags = MSG_DONTWAIT | ((linux_flags & 0x02 /* MSG_PEEK */) ? MSG_PEEK : 0);
    int64_t deadline_ms = -1;
    if (!nonblock) {
        struct timeval tv = {0};
        socklen_t tvlen = sizeof(tv);
        if (getsockopt(ref->host_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, &tvlen) == 0 &&
            (tv.tv_sec > 0 || tv.tv_usec > 0)) {
            int64_t now = net_now_ms();
            if (now >= 0) {
                int64_t add_ms = (int64_t)tv.tv_sec * 1000 + (tv.tv_usec + 999) / 1000;
                deadline_ms = now + (add_ms > 0 ? add_ms : 1);
            }
        }
    }
    uint8_t *pkt = malloc(24 + 65536);
    if (!pkt) return -LINUX_ENOMEM;
    ssize_t n;
    for (;;) {
        n = recv(ref->host_fd, pkt, 24 + 65536, recv_flags);
        if (n >= 0) break;
        if ((errno == EAGAIN || errno == EWOULDBLOCK) && !nonblock) {
            int wait_ms = 100;
            if (deadline_ms >= 0) {
                int64_t now = net_now_ms();
                if (now < 0 || now >= deadline_ms) {
                    free(pkt);
                    return -LINUX_EAGAIN;
                }
                int64_t rem = deadline_ms - now;
                if (rem < wait_ms) wait_ms = (int)rem;
            }
            struct pollfd pfd = { .fd = ref->host_fd, .events = POLLIN };
            thread_guest_leave();
            int pr = poll(&pfd, 1, wait_ms);
            int perr = errno;
            thread_guest_enter();
            if (pr < 0 && perr != EINTR) {
                free(pkt);
                errno = perr;
                return linux_errno();
            }
            if (signal_pending()) {
                free(pkt);
                return -LINUX_EINTR;
            }
            continue;
        }
        int err = (int)linux_errno();
        free(pkt);
        return err;
    }
    if (n < 24) {
        free(pkt);
        return -LINUX_EIO;
    }
    memcpy(src_wire_out, pkt, 24);
    size_t plen = (size_t)(n - 24);
    size_t copy_len = plen < out_cap ? plen : out_cap;
    if (copy_len > 0 && out_buf) memcpy(out_buf, pkt + 24, copy_len);
    if (pkt_len_out) *pkt_len_out = plen;
    free(pkt);
    return (linux_flags & 0x20 /* MSG_TRUNC */) ? (int64_t)plen : (int64_t)copy_len;
}

int64_t hl_container_net_listen(int fd, int backlog) {
    (void)backlog;
    if (!net_endpoint()) return INT64_MIN;
    hl_fd_ref_t ref = {0};
    if (hl_fd_get_pinned(fd, &ref) < 0) return INT64_MIN;
    uint64_t ns = 0;
    uint8_t addr[24] = {0};
    int already = 0;
    pthread_mutex_lock(&g_nl_lock);
    net_binding_t *b = net_binding_find_locked(ref.of);
    if (!b || b->is_udp || !b->has_endpoint) {
        pthread_mutex_unlock(&g_nl_lock);
        hl_fd_put(&ref);
        return INT64_MIN;
    }
    ns = b->ns;
    memcpy(addr, b->address, 24);
    already = b->listening;
    pthread_mutex_unlock(&g_nl_lock);
    if (already) {
        hl_fd_put(&ref);
        return 0;
    }
    int notify_fd = -1;
    int rc = net_rpc(ns, NET_TCP_LISTEN, addr, 24, addr, 24, &notify_fd);
    if (rc < 0 || notify_fd < 0) {
        if (notify_fd >= 0) close(notify_fd);
        hl_fd_put(&ref);
        return rc < 0 ? rc : -LINUX_EIO;
    }
    int inst = net_install_virtual_fd(&ref, notify_fd);
    if (inst < 0) {
        hl_fd_put(&ref);
        return inst;
    }
    pthread_mutex_lock(&g_nl_lock);
    b = net_binding_find_locked(ref.of);
    if (b) {
        memcpy(b->address, addr, 24);
        b->listening = 1;
    }
    pthread_mutex_unlock(&g_nl_lock);
    hl_fd_put(&ref);
    return 0;
}

int64_t hl_container_net_accept(guest_t *g, int fd, uint64_t addr_gva,
                                uint64_t addrlen_gva, int nonblock, int cloexec) {
    if (!net_endpoint()) return INT64_MIN;
    hl_fd_ref_t ref = {0};
    if (hl_fd_get_pinned(fd, &ref) < 0) return INT64_MIN;
    uint64_t ns = 0;
    uint8_t addr[24] = {0};
    int listening = 0;
    pthread_mutex_lock(&g_nl_lock);
    net_binding_t *b = net_binding_find_locked(ref.of);
    if (!b || b->is_udp || !b->has_endpoint) {
        pthread_mutex_unlock(&g_nl_lock);
        hl_fd_put(&ref);
        return INT64_MIN;
    }
    ns = b->ns;
    memcpy(addr, b->address, 24);
    listening = b->listening;
    pthread_mutex_unlock(&g_nl_lock);
    if (!listening) {
        hl_fd_put(&ref);
        return -LINUX_EINVAL;
    }
    int32_t cap_len = 0;
    if (addr_gva != 0) {
        if (!addrlen_gva || guest_read(g, addrlen_gva, &cap_len, sizeof(cap_len)) < 0) {
            hl_fd_put(&ref);
            return -LINUX_EFAULT;
        }
        if (cap_len < 0) {
            hl_fd_put(&ref);
            return -LINUX_EINVAL;
        }
    }
    int fd_flags = fcntl(ref.host_fd, F_GETFL);
    int srv_nonblock = (fd_flags >= 0 && (fd_flags & O_NONBLOCK) != 0);
    uint8_t peer_wire[24] = {0};
    int acc_fd = -1;
    int rc;
    for (;;) {
        acc_fd = -1;
        rc = net_rpc(ns, NET_TCP_ACCEPT, addr, 24, peer_wire, sizeof(peer_wire), &acc_fd);
        if (rc >= 0 && acc_fd >= 0) break;
        if (acc_fd >= 0) close(acc_fd);
        if (rc == -LINUX_EAGAIN && !srv_nonblock) {
            struct pollfd pfd = { .fd = ref.host_fd, .events = POLLIN };
            thread_guest_leave();
            int pr = poll(&pfd, 1, 100);
            int perr = errno;
            thread_guest_enter();
            if (pr < 0 && perr != EINTR) {
                hl_fd_put(&ref);
                errno = perr;
                return linux_errno();
            }
            if (signal_pending()) {
                hl_fd_put(&ref);
                return -LINUX_EINTR;
            }
            continue;
        }
        hl_fd_put(&ref);
        return rc < 0 ? rc : -LINUX_EIO;
    }
    hl_fd_put(&ref);

    int one = 1;
    (void)setsockopt(acc_fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
    if (nonblock) (void)fcntl(acc_fd, F_SETFL, O_NONBLOCK);
    else (void)fcntl(acc_fd, F_SETFL, 0);
    if (cloexec) (void)fcntl(acc_fd, F_SETFD, FD_CLOEXEC);
    else (void)fcntl(acc_fd, F_SETFD, 0);

    hl_descriptor_t *acc_desc = NULL;
    int gfd = hl_wc_socket_alloc_retained(acc_fd, 0, -1, &acc_desc);
    if (gfd < 0) {
        /* hl_wc_socket_alloc_retained already closed acc_fd on every error path. */
        return -LINUX_EMFILE;
    }
    int lflags = (cloexec ? LINUX_O_CLOEXEC : 0) | (nonblock ? LINUX_O_NONBLOCK : 0);
    pthread_mutex_lock(&fd_lock);
    if (fd_table[gfd].desc == acc_desc)
        fd_table[gfd].linux_flags = lflags;
    pthread_mutex_unlock(&fd_lock);
    if (acc_desc && acc_desc->of) {
        net_binding_set_peer(acc_desc->of, ns, peer_wire, addr, 0, 1);
    }
    if (addr_gva != 0 && addrlen_gva != 0) {
        uint8_t lsa[28];
        uint32_t actual = net_wire_to_linux_sa(peer_wire, lsa);
        uint32_t copy_len = (uint32_t)cap_len < actual ? (uint32_t)cap_len : actual;
        if ((copy_len > 0 && guest_write(g, addr_gva, lsa, copy_len) < 0) ||
            guest_write(g, addrlen_gva, &actual, sizeof(actual)) < 0) {
            hl_fd_detached_t detached = {0};
            if (hl_fd_remove_exact(gfd, acc_desc, &detached) == 0)
                hl_fd_detached_finish(&detached);
            if (acc_desc) hl_descriptor_release(acc_desc);
            return -LINUX_EFAULT;
        }
    }
    if (acc_desc) hl_descriptor_release(acc_desc);
    return gfd;
}

int64_t hl_container_net_getpeername(guest_t *g, int fd, uint64_t addr_gva,
                                     uint64_t addrlen_gva) {
    hl_fd_ref_t ref = {0};
    if (hl_fd_get_pinned(fd, &ref) < 0) return INT64_MIN;
    pthread_mutex_lock(&g_nl_lock);
    net_binding_t *b = net_binding_find_locked(ref.of);
    if (!b || !b->has_peer) {
        int unconnected_mux = (b && b->is_udp && b->mux_tx_fd >= 0);
        pthread_mutex_unlock(&g_nl_lock);
        hl_fd_put(&ref);
        return unconnected_mux ? -HL_LINUX_ENOTCONN : INT64_MIN;
    }
    uint8_t peer_wire[24];
    memcpy(peer_wire, b->peer, 24);
    pthread_mutex_unlock(&g_nl_lock);
    hl_fd_put(&ref);

    uint32_t cap = 0;
    if (!addrlen_gva || guest_read(g, addrlen_gva, &cap, sizeof(cap)) < 0)
        return -LINUX_EFAULT;
    if ((int32_t)cap < 0) return -LINUX_EINVAL;
    if (!addr_gva && cap > 0) return -LINUX_EFAULT;
    uint8_t lsa[28];
    uint32_t actual = net_wire_to_linux_sa(peer_wire, lsa);
    uint32_t wlen = cap < actual ? cap : actual;
    if ((wlen > 0 && guest_write(g, addr_gva, lsa, wlen) < 0) ||
        guest_write(g, addrlen_gva, &actual, sizeof(actual)) < 0)
        return -LINUX_EFAULT;
    return 0;
}

static int net_host_fd_inet_family(int host_fd) {
    struct sockaddr_storage local;
    socklen_t slen = sizeof(local);
    int family = getsockname(host_fd, (struct sockaddr *)&local, &slen) ? 0 : local.ss_family;
#ifdef __APPLE__
    if (!family) {
        struct socket_fdinfo info;
        if (proc_pidfdinfo(getpid(), host_fd, PROC_PIDFDSOCKETINFO, &info, sizeof(info)) ==
            (int)sizeof(info)) family = info.psi.soi_family;
    }
#endif
    return family;
}

int64_t hl_container_net_sendto(guest_t *g, int fd, uint64_t buf_gva, uint64_t len,
                                int flags, uint64_t dest_gva, uint32_t addrlen) {
    if (!net_endpoint()) return INT64_MIN;
    hl_fd_ref_t ref = {0};
    if (hl_fd_get_pinned(fd, &ref) < 0) return INT64_MIN;
    pthread_mutex_lock(&g_nl_lock);
    int is_nl = nl_find_locked(ref.of) != NULL;
    net_binding_t *b = net_binding_find_locked(ref.of);
    int is_virt_udp = (b && b->is_udp);
    int is_mux_udp = (b && b->is_udp && b->mux_tx_fd >= 0);
    int has_peer = (b && b->has_peer);
    int peer_is_virtual = (b && b->peer_is_virtual);
    int b_family = b ? b->family : 0;
    uint64_t bns = b ? b->ns : 0;
    uint8_t saved_peer[24] = {0};
    if (has_peer) memcpy(saved_peer, b->peer, 24);
    pthread_mutex_unlock(&g_nl_lock);
    if (is_nl) {
        hl_fd_put(&ref);
        return INT64_MIN;
    }

    uint8_t dst_wire[24] = {0};
    uint8_t sa[28] = {0};
    int v6 = 0;
    if (dest_gva && addrlen > 0) {
        int ssz = net_read_guest_wire(g, dest_gva, addrlen, dst_wire, sa, &v6);
        if (ssz == INT32_MIN) {
            hl_fd_put(&ref);
            return is_mux_udp ? -LINUX_EAFNOSUPPORT : INT64_MIN;
        }
        if (ssz < 0) {
            hl_fd_put(&ref);
            return ssz;
        }
        int want_family = v6 ? AF_INET6 : AF_INET;
        if (is_mux_udp && b_family && b_family != want_family) {
            hl_fd_put(&ref);
            return -LINUX_EAFNOSUPPORT;
        }
        uint64_t ns = is_virt_udp ? bns : net_space();
        int prc = net_prepare(ns);
        if (prc < 0) {
            hl_fd_put(&ref);
            return prc;
        }
        uint32_t path_index = 0;
        int idx_rc = net_rpc(ns, NET_PATH, dst_wire, 24, &path_index, sizeof(path_index), NULL);
        if (is_virt_udp || (idx_rc == (int)sizeof(path_index) && path_index == 0)) {
            if (idx_rc < 0) {
                hl_fd_put(&ref);
                return idx_rc;
            }
            if (path_index == 0) {
                int stype = 0;
                socklen_t sl = sizeof(stype);
                if (getsockopt(ref.host_fd, SOL_SOCKET, SO_TYPE, &stype, &sl) == 0 &&
                    stype == SOCK_DGRAM) {
                    if (len > NET_MAX - 48) {
                        hl_fd_put(&ref);
                        return -LINUX_EMSGSIZE;
                    }
                    uint8_t *data = malloc(len ? (size_t)len : 1);
                    if (!data) {
                        hl_fd_put(&ref);
                        return -LINUX_ENOMEM;
                    }
                    int64_t rc = (len && guest_read(g, buf_gva, data, len) < 0)
                        ? -LINUX_EFAULT
                        : net_udp_send_virtual(&ref, ns, dst_wire, data, (size_t)len);
                    free(data);
                    hl_fd_put(&ref);
                    return rc;
                }
            }
        }
        /* Non-virtual destination in isolated private netns (ns != 0):
         * route via pinned AF_UNIX DgramRelayPool proxy (NET_UDP_CONNECT),
         * never raw NET_UDP_SOCKET host FDs. */
        if (ns != 0) {
            int stype = 0;
            socklen_t sl = sizeof(stype);
            if (!is_mux_udp) {
                if (getsockopt(ref.host_fd, SOL_SOCKET, SO_TYPE, &stype, &sl) != 0 ||
                    stype != SOCK_DGRAM) {
                    hl_fd_put(&ref);
                    return INT64_MIN;
                }
                int hfam = b_family ? b_family : net_host_fd_inet_family(ref.host_fd);
                if (hfam != want_family) {
                    hl_fd_put(&ref);
                    return INT64_MIN;
                }
            }
            if (idx_rc < 0) {
                hl_fd_put(&ref);
                return idx_rc;
            }
            if (idx_rc != (int)sizeof(path_index)) {
                hl_fd_put(&ref);
                return -LINUX_EPROTO;
            }
            if (len > 65535) {
                hl_fd_put(&ref);
                return -LINUX_EMSGSIZE;
            }
            uint8_t *data = malloc(len ? (size_t)len : 1);
            if (!data) {
                hl_fd_put(&ref);
                return -LINUX_ENOMEM;
            }
            int64_t rc = (len && guest_read(g, buf_gva, data, len) < 0)
                ? -LINUX_EFAULT
                : net_udp_send_pinned(&ref, ns, dst_wire, data, (size_t)len, flags);
            free(data);
            hl_fd_put(&ref);
            return rc;
        }
        hl_fd_put(&ref);
        return INT64_MIN;
    }

    if (is_virt_udp) {
        if (!has_peer) {
            hl_fd_put(&ref);
            return -LINUX_EDESTADDRREQ;
        }
        size_t max_len = (is_mux_udp && !peer_is_virtual) ? 65535 : (NET_MAX - 48);
        if (len > max_len) {
            hl_fd_put(&ref);
            return -LINUX_EMSGSIZE;
        }
        uint8_t *data = malloc(len ? (size_t)len : 1);
        if (!data) {
            hl_fd_put(&ref);
            return -LINUX_ENOMEM;
        }
        int64_t rc = (len && guest_read(g, buf_gva, data, len) < 0)
            ? -LINUX_EFAULT
            : ((is_mux_udp && !peer_is_virtual)
                ? net_udp_send_pinned(&ref, bns, saved_peer, data, (size_t)len, flags)
                : net_udp_send_virtual(&ref, bns, saved_peer, data, (size_t)len));
        free(data);
        hl_fd_put(&ref);
        return rc;
    }
    hl_fd_put(&ref);
    return INT64_MIN;
}

int64_t hl_container_net_recvfrom(guest_t *g, int fd, uint64_t buf_gva, uint64_t len,
                                  int flags, uint64_t src_gva, uint64_t addrlen_gva) {
    hl_fd_ref_t ref = {0};
    if (hl_fd_get_pinned(fd, &ref) < 0) return INT64_MIN;
    pthread_mutex_lock(&g_nl_lock);
    net_binding_t *b = net_binding_find_locked(ref.of);
    int is_virt_udp = (b && b->is_udp && (b->has_endpoint || b->mux_tx_fd >= 0));
    pthread_mutex_unlock(&g_nl_lock);
    if (!is_virt_udp) {
        hl_fd_put(&ref);
        return INT64_MIN;
    }
    int32_t cap_len = 0;
    if (src_gva && addrlen_gva) {
        if (guest_read(g, addrlen_gva, &cap_len, sizeof(cap_len)) < 0) {
            hl_fd_put(&ref);
            return -LINUX_EFAULT;
        }
        if (cap_len < 0) {
            hl_fd_put(&ref);
            return -LINUX_EINVAL;
        }
    }
    size_t want = len > 65536 ? 65536 : (size_t)len;
    uint8_t *tmp = malloc(want ? want : 1);
    if (!tmp) {
        hl_fd_put(&ref);
        return -LINUX_ENOMEM;
    }
    uint8_t src_wire[24] = {0};
    size_t pkt_len = 0;
    int64_t rc = net_udp_recv_virtual(&ref, flags, tmp, want, src_wire, &pkt_len);
    hl_fd_put(&ref);
    if (rc < 0) {
        free(tmp);
        return rc;
    }
    size_t copy_len = pkt_len < want ? pkt_len : want;
    if (copy_len > 0 && guest_write(g, buf_gva, tmp, copy_len) < 0) {
        free(tmp);
        return -LINUX_EFAULT;
    }
    free(tmp);
    if (src_gva && addrlen_gva) {
        uint8_t lsa[28];
        uint32_t actual = net_wire_to_linux_sa(src_wire, lsa);
        uint32_t wlen = (uint32_t)cap_len < actual ? (uint32_t)cap_len : actual;
        if ((wlen > 0 && guest_write(g, src_gva, lsa, wlen) < 0) ||
            guest_write(g, addrlen_gva, &actual, sizeof(actual)) < 0) {
            return -LINUX_EFAULT;
        }
    }
    return rc;
}

int64_t hl_container_net_sendmsg(guest_t *g, int fd, uint64_t msg_gva, int flags) {
    if (!net_endpoint()) return INT64_MIN;
    hl_fd_ref_t ref = {0};
    if (hl_fd_get_pinned(fd, &ref) < 0) return INT64_MIN;
    pthread_mutex_lock(&g_nl_lock);
    int is_nl = nl_find_locked(ref.of) != NULL;
    net_binding_t *b = net_binding_find_locked(ref.of);
    int is_virt_udp = (b && b->is_udp);
    int is_mux_udp = (b && b->is_udp && b->mux_tx_fd >= 0);
    int has_peer = (b && b->has_peer);
    int b_family = b ? b->family : 0;
    uint64_t bns = b ? b->ns : 0;
    uint8_t saved_peer[24] = {0};
    if (has_peer) memcpy(saved_peer, b->peer, 24);
    pthread_mutex_unlock(&g_nl_lock);
    if (is_nl) {
        hl_fd_put(&ref);
        return INT64_MIN;
    }

    linux_msghdr_t lmsg;
    if (guest_read(g, msg_gva, &lmsg, sizeof(lmsg)) < 0) {
        hl_fd_put(&ref);
        return -LINUX_EFAULT;
    }
    if (lmsg.msg_name && (int32_t)lmsg.msg_namelen < 0) {
        hl_fd_put(&ref);
        return -LINUX_EINVAL;
    }
    uint8_t dst_wire[24] = {0};
    int have_dst = 0;
    int v6 = 0;
    uint64_t ns = is_virt_udp ? bns : net_space();
    if (lmsg.msg_name && lmsg.msg_namelen > 0) {
        int ssz = net_read_guest_wire(g, lmsg.msg_name, lmsg.msg_namelen, dst_wire, NULL, &v6);
        if (ssz == INT32_MIN) {
            hl_fd_put(&ref);
            return is_mux_udp ? -LINUX_EAFNOSUPPORT : INT64_MIN;
        }
        if (ssz < 0) {
            hl_fd_put(&ref);
            return ssz;
        }
        have_dst = 1;
    } else if (is_virt_udp && has_peer) {
        memcpy(dst_wire, saved_peer, 24);
        v6 = (dst_wire[0] == 10);
        have_dst = 1;
    }
    if (!have_dst) {
        hl_fd_put(&ref);
        return is_virt_udp ? -LINUX_EDESTADDRREQ : INT64_MIN;
    }
    int want_family = v6 ? AF_INET6 : AF_INET;
    if (is_mux_udp && b_family && b_family != want_family) {
        hl_fd_put(&ref);
        return -LINUX_EAFNOSUPPORT;
    }
    int prc = net_prepare(ns);
    if (prc < 0) {
        hl_fd_put(&ref);
        return prc;
    }
    uint32_t path_index = 0;
    int idx_rc = net_rpc(ns, NET_PATH, dst_wire, 24, &path_index, sizeof(path_index), NULL);
    int use_pinned = 0;
    if (idx_rc == (int)sizeof(path_index) && path_index == 0) {
        use_pinned = 0;
    } else if (ns != 0) {
        if (!is_mux_udp) {
            int stype = 0;
            socklen_t sl = sizeof(stype);
            if (getsockopt(ref.host_fd, SOL_SOCKET, SO_TYPE, &stype, &sl) != 0 ||
                stype != SOCK_DGRAM) {
                hl_fd_put(&ref);
                return INT64_MIN;
            }
            int hfam = b_family ? b_family : net_host_fd_inet_family(ref.host_fd);
            if (hfam != want_family) {
                hl_fd_put(&ref);
                return INT64_MIN;
            }
        }
        if (idx_rc < 0) {
            hl_fd_put(&ref);
            return idx_rc;
        }
        if (idx_rc != (int)sizeof(path_index)) {
            hl_fd_put(&ref);
            return -LINUX_EPROTO;
        }
        use_pinned = 1;
    } else {
        if (!is_virt_udp) {
            hl_fd_put(&ref);
            return INT64_MIN;
        }
        if (idx_rc < 0) {
            hl_fd_put(&ref);
            return idx_rc;
        }
        hl_fd_put(&ref);
        return INT64_MIN;
    }
    int stype = 0;
    socklen_t sl = sizeof(stype);
    if (getsockopt(ref.host_fd, SOL_SOCKET, SO_TYPE, &stype, &sl) != 0 || stype != SOCK_DGRAM) {
        hl_fd_put(&ref);
        return INT64_MIN;
    }
    if (lmsg.msg_iovlen > 1024) {
        hl_fd_put(&ref);
        return -LINUX_EMSGSIZE;
    }
    size_t max_payload = use_pinned ? 65535 : (NET_MAX - 48);
    uint8_t *buf = malloc(max_payload ? max_payload : 1);
    if (!buf) {
        hl_fd_put(&ref);
        return -LINUX_ENOMEM;
    }
    size_t total = 0;
    for (uint64_t i = 0; i < lmsg.msg_iovlen; i++) {
        struct { uint64_t base; uint64_t len; } iov;
        if (guest_read(g, lmsg.msg_iov + i * sizeof(iov), &iov, sizeof(iov)) < 0) {
            free(buf);
            hl_fd_put(&ref);
            return -LINUX_EFAULT;
        }
        if (iov.len > max_payload - total) {
            free(buf);
            hl_fd_put(&ref);
            return -LINUX_EMSGSIZE;
        }
        if (iov.len > 0 && guest_read(g, iov.base, buf + total, iov.len) < 0) {
            free(buf);
            hl_fd_put(&ref);
            return -LINUX_EFAULT;
        }
        total += (size_t)iov.len;
    }
    int64_t rc = use_pinned
        ? net_udp_send_pinned(&ref, ns, dst_wire, buf, total, flags)
        : net_udp_send_virtual(&ref, ns, dst_wire, buf, total);
    free(buf);
    hl_fd_put(&ref);
    return rc;
}

int64_t hl_container_net_recvmsg(guest_t *g, int fd, uint64_t msg_gva, int flags) {
    hl_fd_ref_t ref = {0};
    if (hl_fd_get_pinned(fd, &ref) < 0) return INT64_MIN;
    pthread_mutex_lock(&g_nl_lock);
    net_binding_t *b = net_binding_find_locked(ref.of);
    int is_virt_udp = (b && b->is_udp && (b->has_endpoint || b->mux_tx_fd >= 0));
    pthread_mutex_unlock(&g_nl_lock);
    if (!is_virt_udp) {
        hl_fd_put(&ref);
        return INT64_MIN;
    }
    linux_msghdr_t lmsg;
    if (guest_read(g, msg_gva, &lmsg, sizeof(lmsg)) < 0) {
        hl_fd_put(&ref);
        return -LINUX_EFAULT;
    }
    if ((lmsg.msg_name && (int32_t)lmsg.msg_namelen < 0) || lmsg.msg_iovlen > 1024) {
        hl_fd_put(&ref);
        return -LINUX_EINVAL;
    }
    uint8_t *tmp = malloc(65536);
    if (!tmp) {
        hl_fd_put(&ref);
        return -LINUX_ENOMEM;
    }
    uint8_t src_wire[24] = {0};
    size_t pkt_len = 0;
    int64_t rc = net_udp_recv_virtual(&ref, flags, tmp, 65536, src_wire, &pkt_len);
    hl_fd_put(&ref);
    if (rc < 0) {
        free(tmp);
        return rc;
    }
    size_t written = 0;
    for (uint64_t i = 0; i < lmsg.msg_iovlen && written < pkt_len; i++) {
        struct { uint64_t base; uint64_t len; } iov;
        if (guest_read(g, lmsg.msg_iov + i * sizeof(iov), &iov, sizeof(iov)) < 0) {
            free(tmp);
            return -LINUX_EFAULT;
        }
        size_t rem = pkt_len - written;
        size_t chunk = (iov.len < rem) ? (size_t)iov.len : rem;
        if (chunk > 0 && guest_write(g, iov.base, tmp + written, chunk) < 0) {
            free(tmp);
            return -LINUX_EFAULT;
        }
        written += chunk;
    }
    free(tmp);
    int32_t out_flags = (written < pkt_len) ? 0x20 /* MSG_TRUNC */ : 0;
    if (lmsg.msg_name && lmsg.msg_namelen > 0) {
        uint8_t lsa[28];
        uint32_t actual = net_wire_to_linux_sa(src_wire, lsa);
        uint32_t wlen = lmsg.msg_namelen < actual ? lmsg.msg_namelen : actual;
        if (wlen > 0 && guest_write(g, lmsg.msg_name, lsa, wlen) < 0)
            return -LINUX_EFAULT;
        lmsg.msg_namelen = actual;
    } else {
        lmsg.msg_namelen = 0;
    }
    lmsg.msg_controllen = 0;
    lmsg.msg_flags = out_flags;
    if (guest_write(g, msg_gva, &lmsg, sizeof(lmsg)) < 0)
        return -LINUX_EFAULT;
    return (flags & 0x20 /* MSG_TRUNC */) ? (int64_t)pkt_len : (int64_t)written;
}

int64_t hl_container_net_write(guest_t *g, int fd, uint64_t buf_gva, uint64_t len) {
    return hl_container_net_sendto(g, fd, buf_gva, len, 0, 0, 0);
}

int64_t hl_container_net_read(guest_t *g, int fd, uint64_t buf_gva, uint64_t len) {
    return hl_container_net_recvfrom(g, fd, buf_gva, len, 0, 0, 0);
}

/* Fallback hook for SYS_sendto in isolated netns: never invokes raw host
 * sendto(AF_INET) or NET_UDP_SOCKET; routes via pinned DgramRelayPool proxy. */
static int64_t net_sendto(guest_t *g, hl_fd_ref_t *ref, uint64_t buf, uint64_t len) {
    if (!current_thread || !current_thread->vcpu_valid || !net_endpoint()) return INT64_MIN;
    hv_vcpu_t cpu = current_thread->vcpu;
    uint64_t nr, flags, dest, size;
    if (hv_vcpu_get_reg(cpu, HV_REG_X8, &nr) || nr != SYS_sendto ||
        hv_vcpu_get_reg(cpu, HV_REG_X4, &dest) || !dest ||
        hv_vcpu_get_reg(cpu, HV_REG_X5, &size) || !size ||
        hv_vcpu_get_reg(cpu, HV_REG_X3, &flags) || !net_space()) return INT64_MIN;
    uint8_t dst_wire[24] = {0};
    int v6 = 0;
    int ssz = net_read_guest_wire(g, dest, (uint32_t)size, dst_wire, NULL, &v6);
    if (ssz == INT32_MIN) return INT64_MIN;
    if (ssz < 0) return ssz;
    int stype = 0;
    socklen_t sl = sizeof(stype);
    if (getsockopt(ref->host_fd, SOL_SOCKET, SO_TYPE, &stype, &sl) != 0 || stype != SOCK_DGRAM)
        return INT64_MIN;
    uint64_t ns = net_space();
    int prc = net_prepare(ns);
    if (prc < 0) return prc;
    uint32_t path_index = 0;
    int idx_rc = net_rpc(ns, NET_PATH, dst_wire, 24, &path_index, sizeof(path_index), NULL);
    if (idx_rc < 0) return idx_rc;
    if (idx_rc != (int)sizeof(path_index)) return -LINUX_EPROTO;
    size_t max_len = (path_index == 0) ? (NET_MAX - 48) : 65535;
    if (len > max_len) return -LINUX_EMSGSIZE;
    uint8_t *data = malloc(len ? (size_t)len : 1);
    if (!data) return -LINUX_ENOMEM;
    int64_t rc = (len && guest_read(g, buf, data, len) < 0)
        ? -LINUX_EFAULT
        : (path_index == 0
            ? net_udp_send_virtual(ref, ns, dst_wire, data, (size_t)len)
            : net_udp_send_pinned(ref, ns, dst_wire, data, (size_t)len, (int)flags));
    free(data);
    return rc;
}

int64_t hl_container_netlink_sendto_buf(guest_t *g, int fd, uint64_t buf_gva, uint64_t len) {
    hl_fd_ref_t ref = {0};
    if (hl_fd_get_pinned(fd, &ref) < 0) return INT64_MIN;
    pthread_mutex_lock(&g_nl_lock);
    container_netlink_t *nl = nl_find_locked(ref.of);
    if (!nl) {
        pthread_mutex_unlock(&g_nl_lock);
        int64_t rc = net_sendto(g, &ref, buf_gva, len);
        hl_fd_put(&ref);
        return rc;
    }
    uint8_t small[2048];
    size_t cap = nl->protocol == LINUX_NETLINK_ROUTE && net_endpoint() ? NET_MAX - 4 : sizeof(small);
    size_t want = len < cap ? (size_t)len : cap;
    uint8_t *hdr = want <= sizeof(small) ? small : malloc(want);
    if (!hdr) {
        pthread_mutex_unlock(&g_nl_lock);
        hl_fd_put(&ref);
        return -LINUX_ENOMEM;
    }
    size_t have = 0;
    if (want > 0 && guest_read(g, buf_gva, hdr, want) == 0) have = want;
    nl_route_mcast_t mcast;
    nl_respond_locked(nl, hdr, have, (size_t)len, &mcast);
    pthread_mutex_unlock(&g_nl_lock);
    if (hdr != small) free(hdr);
    nl_route_deliver_mcast(&mcast);
    hl_fd_put(&ref);
    return (int64_t)len;
}

int64_t hl_container_netlink_send_iov(int fd, const struct iovec *iov, int iovcnt) {
    hl_fd_ref_t ref = {0};
    if (hl_fd_get_pinned(fd, &ref) < 0) return INT64_MIN;
    pthread_mutex_lock(&g_nl_lock);
    container_netlink_t *nl = nl_find_locked(ref.of);
    if (!nl) {
        net_binding_t *b = net_binding_find_locked(ref.of);
        if (b && b->is_udp && (b->mux_tx_fd >= 0 || b->has_endpoint)) {
            int has_peer = b->has_peer;
            int peer_is_virtual = b->peer_is_virtual;
            int is_mux_udp = (b->mux_tx_fd >= 0);
            uint64_t bns = b->ns;
            uint8_t saved_peer[24];
            memcpy(saved_peer, b->peer, 24);
            pthread_mutex_unlock(&g_nl_lock);
            if (!has_peer) {
                hl_fd_put(&ref);
                return -LINUX_EDESTADDRREQ;
            }
            size_t max_len = (is_mux_udp && !peer_is_virtual) ? 65535 : (NET_MAX - 48);
            size_t total = 0;
            for (int i = 0; i < iovcnt; i++) {
                if (iov[i].iov_len > max_len - total) {
                    hl_fd_put(&ref);
                    return -LINUX_EMSGSIZE;
                }
                total += iov[i].iov_len;
            }
            uint8_t *buf = malloc(total ? total : 1);
            if (!buf) {
                hl_fd_put(&ref);
                return -LINUX_ENOMEM;
            }
            size_t off = 0;
            for (int i = 0; i < iovcnt; i++) {
                if (iov[i].iov_base && iov[i].iov_len > 0) {
                    memcpy(buf + off, iov[i].iov_base, iov[i].iov_len);
                    off += iov[i].iov_len;
                }
            }
            int64_t rc = (is_mux_udp && !peer_is_virtual)
                ? net_udp_send_pinned(&ref, bns, saved_peer, buf, total, 0)
                : net_udp_send_virtual(&ref, bns, saved_peer, buf, total);
            free(buf);
            hl_fd_put(&ref);
            return rc;
        }
        pthread_mutex_unlock(&g_nl_lock);
        hl_fd_put(&ref);
        return INT64_MIN;
    }
    uint8_t small[2048];
    size_t cap = nl->protocol == LINUX_NETLINK_ROUTE && net_endpoint() ? NET_MAX - 4 : sizeof(small);
    uint8_t *hdr = cap == sizeof(small) ? small : malloc(cap);
    if (!hdr) {
        pthread_mutex_unlock(&g_nl_lock);
        hl_fd_put(&ref);
        return -LINUX_ENOMEM;
    }
    size_t have = 0;
    size_t total = 0;
    for (int i = 0; i < iovcnt; i++) {
        if (iov[i].iov_base && iov[i].iov_len > 0) {
            if (have < cap) {
                size_t take = cap - have;
                if (take > iov[i].iov_len) take = iov[i].iov_len;
                memcpy(hdr + have, iov[i].iov_base, take);
                have += take;
            }
            total += iov[i].iov_len;
        }
    }
    nl_route_mcast_t mcast;
    nl_respond_locked(nl, hdr, have, total, &mcast);
    pthread_mutex_unlock(&g_nl_lock);
    if (hdr != small) free(hdr);
    nl_route_deliver_mcast(&mcast);
    hl_fd_put(&ref);
    return (int64_t)total;
}

/* =========================================================================
 * Linux pidfd_open / pidfd_send_signal / /proc/self/fdinfo/<pidfd>
 * ========================================================================= */

#define HL_PIDFD_MAX 512
#define HL_PIDFD_XFER_MAGIC 0x31444650484c5748ULL /* distinct from WHLD / eventfd */
#define HL_PIDFD_XFER_SIZE  4096

typedef struct {
    uint64_t magic;
    int64_t  target_pid;
    uint32_t flags;
    uint32_t reserved;
} hl_pidfd_xfer_t;

#define LINUX_PIDFD_INFO_PID    (1ULL << 0)
#define LINUX_PIDFD_INFO_CREDS  (1ULL << 1)

typedef struct {
    uint64_t mask;
    uint64_t cgroupid;
    uint32_t pid;
    uint32_t tgid;
    uint32_t ppid;
    uint32_t ruid;
    uint32_t rgid;
    uint32_t euid;
    uint32_t egid;
    uint32_t suid;
    uint32_t sgid;
    uint32_t fsuid;
    uint32_t fsgid;
    int32_t  exit_code;
} linux_pidfd_info_t;

_Static_assert(sizeof(linux_pidfd_info_t) == 64, "linux_pidfd_info_t ABI size");

static pthread_mutex_t g_pidfd_lock = PTHREAD_MUTEX_INITIALIZER;
static container_pidfd_t *g_pidfd_slots[HL_PIDFD_MAX];

/* Called under g_pidfd_lock by both the local reaper and the process watch. */
static void pidfd_mark_exited(container_pidfd_t *st) {
    if (st->write_fd >= 0) {
        close(st->write_fd);
        st->write_fd = -1;
    }
}

static void pidfd_process_exit(void *context) {
    pthread_mutex_lock(&g_pidfd_lock);
    pidfd_mark_exited(context);
    pthread_mutex_unlock(&g_pidfd_lock);
}

static void pidfd_destroy(hl_open_file_t *of) {
    if (!of || !of->state) return;
    container_pidfd_t *st = of->state;
    pthread_mutex_lock(&g_pidfd_lock);
    if (st->slot >= 0 && st->slot < HL_PIDFD_MAX && g_pidfd_slots[st->slot] == st) {
        g_pidfd_slots[st->slot] = NULL;
    }
    pidfd_mark_exited(st);
    pthread_mutex_unlock(&g_pidfd_lock);
    dispatch_source_t watch = st->exit_watch;
    if (watch) {
        /* The cancel handler frees st after any in-flight callback. */
        dispatch_source_cancel(watch);
        dispatch_release(watch);
    } else {
        free(st);
    }
    of->state = NULL;
}

static int64_t pidfd_ioctl(hl_open_file_t *of, int host_fd, guest_t *g,
                           uint64_t cmd, uint64_t arg) {
    (void)host_fd;
    if (!of || !of->state) return -LINUX_EBADF;
    container_pidfd_t *st = of->state;
    uint32_t c = (uint32_t)cmd;
    uint32_t type = (c >> 8) & 0xffu;
    uint32_t nr = c & 0xffu;
    uint32_t size = (c >> 16) & 0x3fffu;
    /* PIDFD_GET_INFO = _IOWR(0xff, 11, struct pidfd_info) */
    if (type == 0xffu && nr == 11u) {
        if (size < sizeof(linux_pidfd_info_t) || arg == 0) return -LINUX_EINVAL;
        linux_pidfd_info_t info;
        if (guest_read(g, arg, &info, sizeof(info)) < 0) return -LINUX_EFAULT;
        memset(&info, 0, sizeof(info));
        info.mask = LINUX_PIDFD_INFO_PID | LINUX_PIDFD_INFO_CREDS;
        info.pid = (uint32_t)st->target_pid;
        info.tgid = (uint32_t)st->target_pid;
        if (st->target_pid == proc_get_pid()) {
            int64_t self_ppid = proc_get_ppid();
            info.ppid = (self_ppid > 0) ? (uint32_t)self_ppid : 0;
            if (hl_container_vcred_active()) {
                hl_container_getresuid(&info.ruid, &info.euid, &info.suid);
                hl_container_getresgid(&info.rgid, &info.egid, &info.sgid);
            } else {
                info.ruid = info.euid = info.suid = hl_ns_uid();
                info.rgid = info.egid = info.sgid = hl_ns_gid();
            }
            info.fsuid = info.euid;
            info.fsgid = info.egid;
        } else if (g_active) {
            if (st->target_pid <= 0 || st->target_pid > INT32_MAX) return -LINUX_ESRCH;
            int32_t ppid = 0;
            int qrc = hl_container_query_proc_stat((int32_t)st->target_pid, &ppid, NULL);
            if (qrc < 0) return -LINUX_ESRCH;
            info.ppid = (ppid > 0) ? (uint32_t)ppid : 0;
            uint32_t vuid = hl_ns_uid();
            uint32_t vgid = hl_ns_gid();
            int32_t hpid = hl_container_resolve_pid((int32_t)st->target_pid);
            if (hpid > 0) {
                int32_t vpid = (int32_t)st->target_pid;
                (void)hl_container_get_peer_cred(hpid, &vpid, &vuid, &vgid);
            }
            info.ruid = info.euid = info.suid = info.fsuid = vuid;
            info.rgid = info.egid = info.sgid = info.fsgid = vgid;
        } else {
            if (st->target_pid <= 0 || st->target_pid > INT32_MAX) return -LINUX_ESRCH;
            host_proc_info_t hp;
            if (!host_query_proc((int32_t)st->target_pid, &hp)) return -LINUX_ESRCH;
            info.ppid = (hp.ppid > 0) ? (uint32_t)hp.ppid : 0;
            if (hl_container_vcred_active()) {
                uint32_t vuid = hl_container_geteuid();
                uint32_t vgid = hl_container_getegid();
                info.ruid = info.euid = info.suid = info.fsuid = vuid;
                info.rgid = info.egid = info.sgid = info.fsgid = vgid;
            } else {
                info.ruid = hp.ruid;
                info.euid = info.fsuid = hp.euid;
                info.suid = hp.suid;
                info.rgid = hp.rgid;
                info.egid = info.fsgid = hp.egid;
                info.sgid = hp.sgid;
            }
        }
        if (guest_write(g, arg, &info, sizeof(info)) < 0) return -LINUX_EFAULT;
        return 0;
    }
    return -LINUX_ENOTTY;
}

static const hl_fd_ops_t container_pidfd_ops = {
    .ioctl = pidfd_ioctl,
    .destroy = pidfd_destroy,
};

static int pidfd_install_for_pid(int64_t pid, uint32_t flags, int cloexec,
                                 hl_descriptor_t **identity) {
    /* Daemonized processes (notably conmon) aren't our waitpid children.
     * Resolve before publishing a pipe that would otherwise never wake. */
    int32_t host_pid = 0;
    if (g_active && pid != proc_get_pid()) {
        if (pid <= 0 || pid > INT32_MAX) { errno = ESRCH; return -1; }
        host_pid = wc_hl_container_resolve_pid((int32_t)pid);
        if (host_pid == -EPERM) {
            /* Unprivileged cross-UID pidfd_open: fall back to non-disclosing
             * OP_PID_EXISTS only on -EPERM so conmon/podman DISPATCH_SOURCE_TYPE_PROC
             * exit watches stay alive whenever resolve_pid succeeds (Trap #3/#7). */
            if (wc_hl_container_pid_exists((int32_t)pid) != 0) {
                errno = ESRCH;
                return -1;
            }
            host_pid = 0;
        } else if (host_pid <= 0) {
            errno = host_pid < 0 ? -host_pid : ESRCH;
            return -1;
        }
    }
    int pfd[2] = { -1, -1 };
    if (pipe(pfd) < 0) return -1;
    fcntl(pfd[0], F_SETFD, FD_CLOEXEC);
    fcntl(pfd[1], F_SETFD, FD_CLOEXEC);
    int nb = (flags & 0x800U) != 0;
    if (nb) {
        fcntl(pfd[0], F_SETFL, O_NONBLOCK);
        fcntl(pfd[1], F_SETFL, O_NONBLOCK);
    }

    container_pidfd_t *st = calloc(1, sizeof(*st));
    if (!st) {
        close(pfd[0]);
        close(pfd[1]);
        errno = ENOMEM;
        return -1;
    }
    st->target_pid = pid;
    st->write_fd = pfd[1];
    st->slot = -1;

    uint32_t status_flags = nb ? LINUX_O_NONBLOCK : 0;
    hl_open_file_t *of = hl_open_file_create(FD_PIPE, &container_pidfd_ops, status_flags, st);
    if (!of) {
        free(st);
        close(pfd[0]);
        close(pfd[1]);
        errno = ENOMEM;
        return -1;
    }
    pthread_mutex_lock(&g_pidfd_lock);
    for (int i = 0; i < HL_PIDFD_MAX; i++) {
        if (!g_pidfd_slots[i]) {
            g_pidfd_slots[i] = st;
            st->slot = i;
            break;
        }
    }
    pthread_mutex_unlock(&g_pidfd_lock);
    if (st->slot < 0) {
        hl_open_file_release(of);
        close(pfd[0]);
        errno = EMFILE;
        return -1;
    }

    if (host_pid > 0) {
        /* Darwin dispatch also delivers PROC_EXIT if the process has
         * already disappeared when the kernel registers the watch. */
        st->exit_watch = dispatch_source_create(DISPATCH_SOURCE_TYPE_PROC,
            (uintptr_t)host_pid, DISPATCH_PROC_EXIT, dispatch_get_global_queue(0, 0));
        if (!st->exit_watch) {
            hl_open_file_release(of);
            close(pfd[0]);
            errno = ENOMEM;
            return -1;
        }
        dispatch_set_context(st->exit_watch, st);
        dispatch_source_set_event_handler_f(st->exit_watch, pidfd_process_exit);
        dispatch_source_set_cancel_handler_f(st->exit_watch, free);
        dispatch_resume(st->exit_watch);
    }
    int gfd = hl_fd_install_retained(of, pfd[0], cloexec ? LINUX_O_CLOEXEC : 0, identity);
    if (gfd < 0) {
        errno = EMFILE;
        return -1;
    }
    return gfd;
}

static int pidfd_send_fd(hl_open_file_t *of) {
    if (!of || of->ops != &container_pidfd_ops || !of->state) return -2;
    container_pidfd_t *st = of->state;
    char tmpl[] = "/tmp/hl-pidfd-XXXXXX";
    int fd = mkstemp(tmpl);
    if (fd < 0) return -1;
    unlink(tmpl);
    fcntl(fd, F_SETFD, FD_CLOEXEC);
    hl_pidfd_xfer_t hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic = HL_PIDFD_XFER_MAGIC;
    hdr.target_pid = st->target_pid;
    if (pwrite(fd, &hdr, sizeof(hdr), 0) != (ssize_t)sizeof(hdr) ||
        ftruncate(fd, HL_PIDFD_XFER_SIZE) < 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }
    return fd;
}

static int pidfd_adopt_fd(int host_fd, int cloexec, hl_descriptor_t **identity) {
    struct stat st;
    if (fstat(host_fd, &st) < 0 || !S_ISREG(st.st_mode) || st.st_size != HL_PIDFD_XFER_SIZE)
        return -2;
    hl_pidfd_xfer_t hdr;
    if (pread(host_fd, &hdr, sizeof(hdr), 0) != (ssize_t)sizeof(hdr))
        return -2;
    if (hdr.magic != HL_PIDFD_XFER_MAGIC || hdr.target_pid <= 0)
        return -2;
    int gfd = pidfd_install_for_pid(hdr.target_pid, hdr.flags, cloexec, identity);
    if (gfd >= 0) close(host_fd);
    return gfd;
}

int64_t hl_container_pidfd_open(int64_t pid, uint32_t flags) {
    if (pid <= 0) return -LINUX_EINVAL;
    /* Accept PIDFD_NONBLOCK (0x800) and PIDFD_THREAD (0x80). */
    if (flags & ~(uint32_t)(0x800U | 0x80U)) return -LINUX_EINVAL;
    int64_t our_pid = proc_get_pid();
    if (pid != our_pid) {
        int alive = ((flags & 0x80U) && thread_tid_alive(pid));
        if (!alive && proc_signal_child(pid, 0) < 0)
            return -LINUX_ESRCH;
    }
    int gfd = pidfd_install_for_pid(pid, flags, 1, NULL);
    return gfd < 0 ? linux_errno() : gfd;
}

int64_t hl_container_pidfd_get_pid(int pidfd) {
    hl_fd_ref_t ref = {0};
    if (hl_fd_get(pidfd, &ref) < 0) return -LINUX_EBADF;
    int64_t res = -LINUX_EINVAL;
    if (ref.of && ref.of->ops == &container_pidfd_ops && ref.of->state) {
        container_pidfd_t *st = ref.of->state;
        res = st->target_pid;
    }
    hl_fd_put(&ref);
    return res;
}

int64_t hl_container_pidfd_send_signal(int pidfd, int sig, uint32_t flags) {
    if (flags != 0) return -LINUX_EINVAL;
    if (sig < 0 || sig > 64) return -LINUX_EINVAL;
    int64_t target = hl_container_pidfd_get_pid(pidfd);
    if (target < 0) return target;
    int64_t our_pid = proc_get_pid();
    if (sig == 0) {
        if (target == our_pid) return 0;
        return proc_signal_child(target, 0);
    }
    if (target == our_pid) {
        if (sig == 9) _exit(128 + 9);
        signal_queue(sig);
        return 0;
    }
    return proc_signal_child(target, sig);
}

void hl_container_pidfd_notify_exit(int64_t exited_pid) {
    if (exited_pid <= 0) return;
    pthread_mutex_lock(&g_pidfd_lock);
    for (int i = 0; i < HL_PIDFD_MAX; i++) {
        container_pidfd_t *st = g_pidfd_slots[i];
        if (st && st->target_pid == exited_pid) pidfd_mark_exited(st);
    }
    pthread_mutex_unlock(&g_pidfd_lock);
}

static int64_t pidfd_try_open_fdinfo(const char *path, int linux_flags) {
    const char *rest = NULL;
    if (strncmp(path, "/proc/self/fdinfo/", 18) == 0) {
        rest = path + 18;
    } else if (strncmp(path, "/proc/thread-self/fdinfo/", 25) == 0) {
        rest = path + 25;
    } else if (strncmp(path, "/proc/", 6) == 0) {
        const char *p = path + 6;
        if (*p >= '1' && *p <= '9') {
            char *pid_end = NULL;
            long pid_val = strtol(p, &pid_end, 10);
            if (pid_end && strncmp(pid_end, "/fdinfo/", 8) == 0 &&
                pid_val == proc_get_pid()) {
                rest = pid_end + 8;
            }
        }
    }
    if (!rest || rest[0] < '0' || rest[0] > '9') return INT64_MIN;
    char *end = NULL;
    long fd_num = strtol(rest, &end, 10);
    if (!end || *end != '\0' || fd_num < 0 || fd_num >= FD_TABLE_SIZE) return INT64_MIN;
    int64_t target_pid = hl_container_pidfd_get_pid((int)fd_num);
    if (target_pid < 0) return INT64_MIN;
    char body[256];
    int n = snprintf(body, sizeof(body),
        "pos:\t0\nflags:\t02000000\nmnt_id:\t0\nino:\t1\nPid:\t%lld\nNSpid:\t%lld\n",
        (long long)target_pid, (long long)target_pid);
    if (n <= 0 || (size_t)n >= sizeof(body)) return -LINUX_EIO;
    int host = make_synthetic_fd((const uint8_t *)body, (size_t)n);
    if (host < 0) return linux_errno();
    hl_open_file_t *of = hl_open_file_create(FD_REGULAR, &hl_fd_ops_host_file,
        (uint32_t)(linux_flags & ~LINUX_O_CLOEXEC), NULL);
    if (!of) { close(host); return -LINUX_ENOMEM; }
    int gfd = hl_fd_install(of, host, (linux_flags & LINUX_O_CLOEXEC) ? LINUX_O_CLOEXEC : 0);
    if (gfd < 0) return -LINUX_EMFILE;
    container_set_fd_linux_flags(gfd, of, linux_flags);
    return gfd;
}
