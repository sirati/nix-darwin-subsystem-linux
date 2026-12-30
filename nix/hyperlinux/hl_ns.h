/* hl_ns.h — Linux namespaces, capabilities and the shared fs struct for hl
 *
 * Each hl process is one Linux process. A fork family shares a namespace
 * registry and, with CLONE_FS, an fs struct through unlinked POSIX shm.
 * Each member maps the same objects, so updates to uid_map, hostname,
 * chroot, chdir and umask are visible to other members. Fork transfers
 * the backing descriptors over its private socket. Exec keeps them.
 *
 * Identity stays the native macOS uid/gid. User namespaces only change how
 * that identity is reported to the guest and which capabilities the guest
 * holds for namespace operations.
 */
#ifndef HL_NS_H
#define HL_NS_H

#include <stdint.h>
#include <stddef.h>
#include <sys/types.h>

typedef struct guest guest_t;
struct stat;

/* uapi/linux/sched.h */
#define HL_CLONE_NEWTIME   0x00000080ULL
#define HL_CLONE_VM        0x00000100ULL
#define HL_CLONE_FS        0x00000200ULL
#define HL_CLONE_FILES     0x00000400ULL
#define HL_CLONE_SIGHAND   0x00000800ULL
#define HL_CLONE_VFORK     0x00004000ULL
#define HL_CLONE_THREAD    0x00010000ULL
#define HL_CLONE_NEWNS     0x00020000ULL
#define HL_CLONE_SYSVSEM   0x00040000ULL
#define HL_CLONE_SETTLS    0x00080000ULL
#define HL_CLONE_PARENT_SETTID  0x00100000ULL
#define HL_CLONE_CHILD_CLEARTID 0x00200000ULL
#define HL_CLONE_CHILD_SETTID   0x01000000ULL
#define HL_CLONE_NEWCGROUP 0x02000000ULL
#define HL_CLONE_NEWUTS    0x04000000ULL
#define HL_CLONE_NEWIPC    0x08000000ULL
#define HL_CLONE_NEWUSER   0x10000000ULL
#define HL_CLONE_NEWPID    0x20000000ULL
#define HL_CLONE_NEWNET    0x40000000ULL
#define HL_CLONE_NEWNS_ANY (HL_CLONE_NEWNS | HL_CLONE_NEWCGROUP | HL_CLONE_NEWUTS | \
                            HL_CLONE_NEWIPC | HL_CLONE_NEWUSER | HL_CLONE_NEWPID | \
                            HL_CLONE_NEWNET)

/* uapi/linux/capability.h */
#define HL_CAP_SETGID      6
#define HL_CAP_SETUID      7
#define HL_CAP_SETPCAP     8
#define HL_CAP_NET_ADMIN  12
#define HL_CAP_NET_RAW    13
#define HL_CAP_SYS_CHROOT 18
#define HL_CAP_SYS_ADMIN  21
#define HL_CAP_SYS_NICE   23
#define HL_CAP_MKNOD      27
#define HL_CAP_SYSLOG     34
#define HL_CAP_LAST_CAP   40

/* uapi/linux/securebits.h */
#define HL_SECBIT_NOROOT                      (1U << 0)
#define HL_SECBIT_NOROOT_LOCKED               (1U << 1)
#define HL_SECBIT_NO_SETUID_FIXUP             (1U << 2)
#define HL_SECBIT_NO_SETUID_FIXUP_LOCKED      (1U << 3)
#define HL_SECBIT_KEEP_CAPS                   (1U << 4)
#define HL_SECBIT_KEEP_CAPS_LOCKED            (1U << 5)
#define HL_SECBIT_NO_CAP_AMBIENT_RAISE        (1U << 6)
#define HL_SECBIT_NO_CAP_AMBIENT_RAISE_LOCKED (1U << 7)

/* Called once by the initial process (not by fork children). */
void hl_ns_init(void);
/* Republish the calling process's guest PID in the shared ns task table
 * (e.g. after hl_container_init() assigns a container vpid). */
void hl_ns_republish_pid(int64_t pid);
/* Persist the active mount namespace's VFS mount table and overlay records so
 * forked/exec'd children or processes joining via setns(CLONE_NEWNS) adopt them. */
void hl_ns_save_mnt_vfs(void);
/* Active mount namespace ID for the calling thread (initial or dynamic). */
uint32_t hl_ns_active_mnt_id(void);
/* Restore overlay mount records from the active mount namespace's sidecar file.
 * Returns 0 on verified load, -1 if unavailable or invalid (leaving current state intact). */
int hl_ns_restore_mnt_overlays(void);
/* Post-fork mount-namespace synchronization (saves newly unshared CLONE_NEWNS
 * VFS + overlay state or refreshes inherited overlay state). */
void hl_ns_post_fork_sync(void);

/* ---- identity in the caller's user namespace (from_kuid_munged) ---- */
uint32_t hl_ns_uid(void);
uint32_t hl_ns_gid(void);
uint32_t hl_ns_uid_from_native(uint32_t native);
uint32_t hl_ns_gid_from_native(uint32_t native);
/* Native id for an id named by the guest, or UINT32_MAX when unmapped. */
uint32_t hl_ns_uid_to_native(uint32_t uid);
uint32_t hl_ns_gid_to_native(uint32_t gid);

/* Effective capability in the caller's own user namespace. */
int hl_ns_capable(int cap);
/* Update the calling thread's capabilities on a UID transition
 * (Linux cap_emulate_setxuid / cap_task_fix_setuid semantics). */
void hl_ns_on_uid_change(uint32_t old_euid, uint32_t new_ruid,
                         uint32_t new_euid, uint32_t new_suid);
/* Optional per-thread capability table hooks for clone/exit. */
void hl_ns_thread_inherit(int64_t parent_tid, int64_t child_tid);
void hl_ns_thread_exit(int64_t tid);

/* ---- syscalls ---- */
int64_t hl_ns_unshare(uint64_t flags);
int64_t hl_ns_setns(int fd, uint32_t mask);
int64_t hl_ns_mount(guest_t *g, uint64_t src, uint64_t dst, uint64_t flags, int unmount);
int64_t hl_ns_readlinkat(guest_t *g, int dirfd, uint64_t path_gva,
                         uint64_t buf, uint64_t size);
int64_t hl_ns_statfs(guest_t *g, int fd, uint64_t path_gva, uint64_t buf);
/* Return the byte length of the broker fd map, or a negative Linux errno. */
int hl_ns_net_prefix(uint8_t *wire, size_t capacity, int (*prepare)(uint64_t));
int hl_ns_fd_stat(int fd, struct stat *st);
int hl_ns_fd_export(int fd);
int hl_ns_fd_import(int fd, int tag, int flags);
void hl_ns_fd_notify_close(int fd);
void hl_ns_fd_notify_dup(int newfd);
int64_t hl_ns_capget(guest_t *g, uint64_t hdr_gva, uint64_t data_gva);
int64_t hl_ns_capset(guest_t *g, uint64_t hdr_gva, uint64_t data_gva);
/* prctl options owned here (capability bounding/ambient sets, keepcaps).
 * Returns 1 and sets *result when handled. */
int hl_ns_prctl(int option, uint64_t a2, uint64_t a3, uint64_t a4,
                uint64_t a5, int64_t *result);
int64_t hl_ns_sethostname(guest_t *g, uint64_t name_gva, uint64_t len, int domain);
/* Fill nodename/domainname from a non-initial UTS namespace. */
void hl_ns_uts(char *nodename, char *domainname, size_t len);
int64_t hl_ns_getgroups(guest_t *g, int size, uint64_t list_gva);
int64_t hl_ns_setgroups(guest_t *g, int size, uint64_t list_gva);
int64_t hl_ns_umask(uint32_t mask);
int64_t hl_ns_chroot(const char *path);

/* ---- clone/fork ---- */
/* Linux copy_process flag rules and capability checks for a clone that
 * creates a new hl process (vm_clone=0) or shares the VM (vm_clone=1). */
int64_t hl_ns_clone_check(uint64_t flags, int vm_clone);
/* Parent side: create the child's new namespaces and send its state.
 * child_tid is the guest pid the parent assigned. */
int64_t hl_ns_fork_send(int sock, uint64_t flags, int64_t child_tid);
/* Child side: adopt the state; returns the pid/ppid the child sees. */
int hl_ns_fork_receive(int sock, int64_t *pid, int64_t *ppid);
/* Allocate the guest pid for a new child in the caller's active pid
 * namespace, or 0 to use the process-local allocator. */
int64_t hl_ns_alloc_pid(void);
/* Translate a peer's host PID into the calling process's active PID namespace
 * (for SOCK_SEQPACKET SCM_CREDENTIALS across PID namespaces). Returns the
 * translated PID, 0 if invisible in our PID namespace, or fallback_pid if
 * sender_host is not a known task in our namespace registry. */
int32_t hl_ns_translate_host_pid(pid_t sender_host, int32_t fallback_pid);
/* True when pid names a live process visible in the caller's active PID
 * namespace (self, same PID namespace, or child PID namespace tracked in
 * the shared ns store). */
int hl_ns_pid_exists(int64_t pid);
/* After exec: recompute capabilities (no file capabilities, no setuid). */
void hl_ns_exec_commit(int no_new_privs);
/* Before exit: an init process takes its pid namespace down. */
void hl_ns_exit(void);

/* ---- /proc/self/ns/NAME, uid_map, gid_map, setgroups ---- */
/* Returns a guest fd, a negative errno, or INT64_MIN when not handled. */
int64_t hl_ns_proc_open(const char *path, int linux_flags);
/* Returns length, -1 with errno, or -2 when not handled. */
int hl_ns_proc_readlink(const char *path, char *buf, size_t bufsiz);
/* Returns 0 (filled), -1 with errno, or -2 when not handled. */
int hl_ns_proc_stat(const char *path, int follow, struct stat *st);
/* Lines for /proc/self/status. */
int hl_ns_status_lines(char *buf, size_t len);

/* ---- fs struct: root, cwd and umask (CLONE_FS) ---- */
enum { HL_NS_ROOT_NONE = 0, HL_NS_ROOT_DIR = 1, HL_NS_ROOT_EMPTY = 2 };
int hl_ns_root_kind(void);
/* Copy the root guest path (real space). */
void hl_ns_root_copy(char *out, size_t len);
/* Compose a path under the caller's root. base_dir is the real-space
 * directory a relative path starts from (cwd or a dirfd); NULL for absolute
 * paths. Sets *empty when the result is the root of an empty root. */
int hl_ns_root_compose(const char *base_dir, const char *path, char *out,
                       size_t len, int *empty);
/* stat("/") inside a dead fdinfo root: 0 (filled) or -2. */
int hl_ns_dead_root_stat(const char *path, struct stat *st);
/* View of a real-space path from inside the root (getcwd, /proc/self/cwd). */
void hl_ns_root_view(const char *real, char *out, size_t len);
/* Native host directory standing in for an empty root (stable, read-only). */
const char *hl_ns_empty_root_host(void);
/* Shared cwd: returns 1 when the fs struct is shared and the call was
 * served from it, 0 when vfs keeps its private cwd. */
int hl_ns_fs_cwd_get(char *out, size_t len);
int hl_ns_fs_cwd_set(const char *cwd);
/* Apply a sibling's umask change before the next syscall. */
void hl_ns_fs_sync(void);
/* True when absolute paths must not take the --sysroot shortcut or the
 * pre-resolution /proc, /dev and shm intercepts. */
int hl_ns_path_confined(void);
/* True when this process owns a private mount namespace (CLONE_NEWNS or
 * pivot_root), inherited across fork via ns_blob_t. */
int hl_ns_in_private_mnt_ns(void);
/* True when the calling thread has a per-thread private mount namespace override
 * (from multi-threaded unshare(CLONE_NEWNS) or setns(CLONE_NEWNS)) while the
 * process-base mount namespace is still the initial mount namespace. */
int hl_ns_thread_private_mnt_ns(void);
void hl_ns_mark_private_mnt_ns(void);

/* ---- network and IPC namespaces ---- */
int hl_ns_net_isolated(void);
/* Suffix for the abstract AF_UNIX directory ("" in the initial netns). */
const char *hl_ns_net_suffix(void);
/* Gate an AF_INET/AF_INET6 address operation in an isolated netns.
 * op: 0 bind, 1 connect, 2 sendto. Returns 0 to proceed natively, 1 when
 * the call succeeded without a native effect, or a negative errno. */
int hl_ns_net_gate(int op, int family, const void *linux_sa, uint32_t len);
/* SysV shm in a non-initial IPC namespace. Returns 0 when the initial
 * namespace applies; otherwise 1 with *result a host shmid or -errno. */
int hl_ns_shmget(int64_t key, size_t size, int host_flags, int64_t *result);
/* 0 when shmid belongs to the caller's IPC namespace, else -EINVAL. */
int hl_ns_shm_visible(int shmid);
void hl_ns_shm_removed(int shmid);

#endif /* HL_NS_H */
