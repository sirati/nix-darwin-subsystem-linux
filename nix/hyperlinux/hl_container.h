#ifndef HL_CONTAINER_H
#define HL_CONTAINER_H

#include <stdint.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include "guest.h"
#include "fd_object.h"
#include "vfs.h"

void hl_container_init(const char *elf_path);
void hl_container_init_child(void);
void hl_container_post_fork(void);
void hl_container_update_exec(const char *guest_path, const char *const *argv, int argc);
void hl_container_sync_binds(void);
int32_t hl_container_pre_register_child(pid_t child_host_pid, uint64_t clone_flags);
/* Synchronize process-wide namespace unshare/setns transitions with wc-hl-manager.
 * Returns 0 on success (or when manager is inactive), or negative Linux errno. */
int64_t hl_container_unshare(uint64_t flags);
#define HL_IDMAP_UID       0
#define HL_IDMAP_GID       1
#define HL_IDMAP_SETGROUPS 2
/* Best-effort sync of /proc/<pid|self>/{uid_map,gid_map,setgroups} writes to wc-hl-manager. */
void hl_container_sync_proc_idmap(int32_t target_pid, int which,
                                  const uint8_t *data, size_t len);
void hl_container_exit(int wait_status);
void hl_container_devices_register(void);
int hl_container_active(void);
int32_t hl_container_vpid(void);
int32_t hl_container_vtid(void);
/* Resolve a container virtual PID to its native host PID (>0), or negative Linux errno. */
int32_t hl_container_resolve_pid(int32_t vpid);
/* Non-disclosing PID-namespace liveness check (1 if visible & alive, 0 otherwise). */
int hl_container_pid_exists(int32_t vpid);
/* Query live parent PID / process group ID from wc-hl-manager (>0), or -1 if unavailable. */
int32_t hl_container_get_ppid(void);
int32_t hl_container_get_pgid(int32_t target_vpid);

/* Virtual UID/GID tracking (active only when HL_VIRTUAL_ROOT=1 or HL_VIRTUAL_UID/GID is set). */
int hl_container_vcred_active(void);
uint32_t hl_container_getuid(void);
uint32_t hl_container_geteuid(void);
uint32_t hl_container_getgid(void);
uint32_t hl_container_getegid(void);
void hl_container_getresuid(uint32_t *ruid, uint32_t *euid, uint32_t *suid);
void hl_container_getresgid(uint32_t *rgid, uint32_t *egid, uint32_t *sgid);
int64_t hl_container_setuid(uint32_t uid);
int64_t hl_container_setgid(uint32_t gid);
int64_t hl_container_setreuid(uint32_t ruid, uint32_t euid);
int64_t hl_container_setregid(uint32_t rgid, uint32_t egid);
int64_t hl_container_setresuid(uint32_t ruid, uint32_t euid, uint32_t suid);
int64_t hl_container_setresgid(uint32_t rgid, uint32_t egid, uint32_t sgid);
int64_t hl_container_setgroups(guest_t *g, int size, uint64_t list_gva);
int64_t hl_container_getgroups(guest_t *g, int size, uint64_t list_gva);
int hl_container_in_group(uint32_t gid);
int hl_container_get_peer_cred(int32_t host_pid, int32_t *out_pid,
                               uint32_t *out_uid, uint32_t *out_gid);
char **hl_container_fork_envp(char *const *base_env);
void hl_container_fork_envp_free(char **envp);

/* prctl hook: returns 1 if handled (writing *result), 0 otherwise. */
int hl_container_prctl(guest_t *g, int option, uint64_t a2, int64_t *result);

/* ARM64 mount / umount2 handlers. */
#define HL_OVERLAY_MAX_MOUNTS 32

typedef struct {
    int32_t  active;
    int32_t  ro;
    uint32_t owner_mnt_id;
    uint32_t _pad;
    char     dst_key[HL_VFS_PATH_MAX];
    char     merged_dir[HL_VFS_PATH_MAX];
    char     upper_host[HL_VFS_PATH_MAX];
} hl_overlay_record_t;

int64_t hl_container_mount(guest_t *g, uint64_t src_gva, uint64_t dst_gva,
                           uint64_t fstype_gva, uint64_t flags, uint64_t data_gva);
int64_t hl_container_umount2(guest_t *g, uint64_t dst_gva, int flags);
int hl_container_overlay_has_active(void);
int hl_container_overlay_export(hl_overlay_record_t *out, int max_count);
void hl_container_overlay_import(const hl_overlay_record_t *in, int count, int replace);
void hl_container_overlay_on_mutate_host(const char *host_path);
void hl_container_overlay_on_mutate_fd(int host_fd);
void hl_container_overlay_on_guest_fd_retire(int gfd);
void hl_container_overlay_flush_open_fds(void);
void hl_container_overlay_on_unlink_host(const char *host_path);
void hl_container_overlay_on_rename_host(const char *old_host, const char *new_host);
void hl_container_register_fuse_mount(const char *src, const char *dst,
                                      const char *fstype, const char *data);
void hl_container_unregister_fuse_mount(const char *dst);

/* Resolve a path relative to an open container directory fd (cgroup dir).
 * Returns 1 if resolved into out_path, 0 if dirfd is not a container dir. */
int hl_container_resolve_dirfd(int dirfd, const char *rel_path, char *out_path, size_t out_cap);
/* Export/restore an open container virtual directory fd (e.g. /proc, /proc/<pid>,
 * /sys/fs/cgroup/...) across fork()/clone() so dirfd-anchored *at() syscalls work
 * in forked children and after chroot() confinement. */
int hl_container_dirfd_export(int gfd, char *path_out, size_t path_cap, int *is_cgroup_out);
int hl_container_dirfd_restore(int gfd, const char *path, int is_cgroup, int linux_flags);
/* Rewrite /proc/<pid|self>/root and subpaths to / so peer inspection (PipeWire module-access, etc.) works. */
int hl_container_rewrite_proc_root(const char *path, char *out_path, size_t out_cap);

/* Virtual cgroupfs v2 + container /proc + /dev/binderfs VFS hooks.
 * Return INT64_MIN when path is not owned by the container runtime. */
int64_t hl_container_open(const char *path, int linux_flags);
int64_t hl_container_mkdir(const char *path);
int64_t hl_container_rmdir(const char *path, int linux_flags);
/* Returns 0 on hit, -1 on error (with host errno), -2 when not intercepted. */
int hl_container_stat(const char *path, struct stat *st);
/* Returns 1 if guest_fd is an open container file/dir (filling st), 0 otherwise. */
int hl_container_fstat_meta(int guest_fd, struct stat *st);
/* Track container mount IDs per guest fd so statx(STATX_MNT_ID) works for systemd. */
void hl_container_record_fd_mnt(int guest_fd, int dirfd, const char *path);
uint64_t hl_container_mount_id(int dirfd, const char *path);
int hl_container_is_mount_root(int dirfd, const char *path);
/* Returns 1 on hit (setting *fs_type_out to Linux statfs f_type), 0 otherwise. */
int hl_container_statfs(const char *path, uint64_t *fs_type_out);
int hl_container_fstatfs(int guest_fd, uint64_t *fs_type_out);
/* Returns >= 0 bytes written or negative Linux errno, or INT64_MIN if not a container dir. */
int64_t hl_container_getdents64(guest_t *g, int fd, uint64_t buf_gva, uint64_t count);
/* Returns >= 0 / negative Linux errno if fd is a container dir, or INT64_MIN otherwise. */
int64_t hl_container_lseek_dir(int fd, int64_t offset, int whence);
/* Returns link length >= 0, -1 on error (with host errno), or -2 when not intercepted. */
int hl_container_readlink(const char *path, char *buf, size_t bufsiz);
/* Evaluate container host-exec policy for a native Mach-O binary.
 * Returns WC_HL_HOST_EXEC_UNRESTRICTED (2), WC_HL_HOST_EXEC_SANDBOXED (1, filling sbpl_out),
 * or a negative Linux errno (-LINUX_EPERM, etc.). */
int hl_container_host_exec_prepare(const char *host_path, char *sbpl_out, size_t sbpl_cap);

/* cgroup.events inotify watch hook: returns 1 and sets *pipe_fd_out on hit, 0 otherwise, <0 on error. */
int hl_container_inotify_watch(const char *path, int *pipe_fd_out);

/* Cross-box local peer-to-peer eventfd (3-FD [backing, read, write] transfer)
 * cleanly separated from 1-FD pidfd SCM_RIGHTS / Binder transfer. */
int64_t hl_container_eventfd2(unsigned int initval, int flags);
/* Exports 3 CLOEXEC fds [backing, read, write] into out_fds: returns 1 if eventfd, 0 if not, -1 on error. */
int hl_container_eventfd_export_fds(hl_open_file_t *of, int out_fds[3]);
/* Returns 1 if host_fd is a CrossEventFd backing page (EVENTFD_MAGIC + non-zero id), 0 otherwise. */
int hl_container_eventfd_is_backing_fd(int host_fd);
/* Adopts 3 peer-to-peer eventfd descriptors into 1 guest fd (>= 0, closing all 3 on success),
 * returns -2 if not an eventfd, or -1 on error (caller closes all 3). */
int hl_container_eventfd_adopt_fds(int backing_fd, int read_fd, int write_fd,
                                   int cloexec, hl_descriptor_t **identity);
/* 1-FD pidfd SCM_RIGHTS / Binder transfer helpers (returns -2 if not a pidfd). */
int hl_container_pidfd_send_fd(hl_open_file_t *of);
int hl_container_pidfd_adopt_fd(int host_fd, int cloexec, hl_descriptor_t **identity);

/* Cross-box virtual evdev (/dev/input/event0..1) SCM_RIGHTS transfer helpers (returns -2 if not evdev). */
int hl_container_evdev_send_fd(hl_open_file_t *of);
void hl_container_evdev_cancel_send_fd(hl_open_file_t *of);
int hl_container_evdev_adopt_fd(int host_fd, int cloexec, hl_descriptor_t **identity);

/* Android Binder safe MAP_SHARED mmap & fork-isolation hooks. */
int64_t hl_container_binder_mmap(guest_t *g, int fd, uint64_t addr, uint64_t length, int prot, int flags);
int hl_container_is_binder_of(const hl_open_file_t *of);
int hl_container_install_detached_binder(int gfd, int linux_flags);
void hl_container_binder_detach_on_fork(void);

/* AF_NETLINK container socket helpers: return guest result/errno, or INT64_MIN if not a container netlink socket. */
int hl_container_is_netlink(hl_open_file_t *of);
void hl_container_netlink_drop(hl_open_file_t *of);
int64_t hl_container_netlink_socket(int domain, int real_type, int protocol, int nonblock, int cloexec);
int64_t hl_container_netlink_bind(guest_t *g, int fd, uint64_t addr_gva, uint32_t addrlen);
int hl_container_netlink_recover_eof(hl_open_file_t *of, int host_fd);
int64_t hl_container_netlink_connect(guest_t *g, int fd, uint64_t addr_gva, uint32_t addrlen);
int64_t hl_container_netlink_getsockname(guest_t *g, int fd, uint64_t addr_gva, uint64_t addrlen_gva);
int64_t hl_container_netlink_setsockopt(int fd, int level, int optname);
int64_t hl_container_netlink_setsockopt_val(guest_t *g, int fd, int level, int optname,
                                            uint64_t optval_gva, uint32_t optlen);
int64_t hl_container_netlink_getsockopt(guest_t *g, int fd, int level, int optname,
                                        uint64_t optval_gva, uint64_t optlen_gva);
int hl_container_netlink_recv_meta(hl_open_file_t *of, int *protocol_out,
                                   uint32_t *nl_groups_out, int *passcred_out);
int64_t hl_container_netlink_sendto(int fd, uint64_t len);
int64_t hl_container_netlink_sendto_buf(guest_t *g, int fd, uint64_t buf_gva, uint64_t len);
int64_t hl_container_netlink_send_iov(int fd, const struct iovec *iov, int iovcnt);

/* Virtual network-broker socket hooks (bridge gateway DNS + container peer TCP/UDP).
 * Return guest result/errno, or INT64_MIN if fd is not a virtual broker socket. */
int64_t hl_container_net_listen(int fd, int backlog);
int64_t hl_container_net_accept(guest_t *g, int fd, uint64_t addr_gva,
                                uint64_t addrlen_gva, int nonblock, int cloexec);
int64_t hl_container_net_getpeername(guest_t *g, int fd, uint64_t addr_gva,
                                     uint64_t addrlen_gva);
int64_t hl_container_net_sendto(guest_t *g, int fd, uint64_t buf_gva, uint64_t len,
                                int flags, uint64_t dest_gva, uint32_t addrlen);
int64_t hl_container_net_recvfrom(guest_t *g, int fd, uint64_t buf_gva, uint64_t len,
                                  int flags, uint64_t src_gva, uint64_t addrlen_gva);
int64_t hl_container_net_sendmsg(guest_t *g, int fd, uint64_t msg_gva, int flags);
int64_t hl_container_net_recvmsg(guest_t *g, int fd, uint64_t msg_gva, int flags);
int64_t hl_container_net_write(guest_t *g, int fd, uint64_t buf_gva, uint64_t len);
int64_t hl_container_net_read(guest_t *g, int fd, uint64_t buf_gva, uint64_t len);

/* Network interface ioctl handler (SIOCGIF* / SIOCSIF*) for lo and eth0.
 * Returns 0 on success, -LINUX_ENODEV for unknown interfaces, or -LINUX_ENOTTY
 * when cmd is not a supported network ioctl. Works even when g_active == 0. */
int hl_container_net_ioctl(guest_t *g, uint64_t cmd, uint64_t arg);

/* pidfd_open / pidfd_send_signal / waitid(P_PIDFD) support for systemd 261. */
int64_t hl_container_pidfd_open(int64_t pid, uint32_t flags);
int64_t hl_container_pidfd_get_pid(int pidfd);
int64_t hl_container_pidfd_send_signal(int pidfd, int sig, uint32_t flags);
void hl_container_pidfd_notify_exit(int64_t exited_pid);

#endif /* HL_CONTAINER_H */
