#ifndef WC_HYPERLINUX_H
#define WC_HYPERLINUX_H
#include <stddef.h>
#include <stdint.h>
/* Native ABI. Never install this library into the Linux ELF closure.
 * All errors are negative HOST errno, translated by the hl C adapter.
 * No call unwinds through C, launches processes, or copies guest payloads. */
typedef struct wc_hl_backing wc_hl_backing;
typedef struct {
    void *base;
    uint64_t mapped_len;
    uint64_t data_offset;
    uint64_t len;
    uint64_t file_offset;
} wc_hl_mapping;
int32_t wc_hl_backing_map(int32_t fd, uint64_t offset, uint64_t len,
    int32_t writable, wc_hl_backing **out, wc_hl_mapping *info);
/* Each mapping retains its own fd. Release only after removing HVF mappings.
 * Closing a guest descriptor does not release a live backing handle. */
void wc_hl_backing_release(wc_hl_backing *handle);
/* CLOEXEC duplicate for SCM_RIGHTS fork transfer, owned by caller. */
int32_t wc_hl_backing_export_fd(const wc_hl_backing *handle, int32_t *out);
typedef struct wc_hl_drm wc_hl_drm;
typedef struct {
    void *context;
    int32_t (*read)(void *, uint64_t, uint8_t *, uint64_t);
    int32_t (*write)(void *, uint64_t, const uint8_t *, uint64_t);
    int32_t (*token)(void *, int32_t, uint8_t *, uint64_t);
    int32_t (*relay)(void *, int32_t, const uint8_t *, uint64_t);
} wc_hl_drm_callbacks;
int32_t wc_hl_drm_open(uint32_t uid, uint32_t pid, wc_hl_drm **out);
int32_t wc_hl_drm_ioctl(wc_hl_drm *, uint32_t uid, uint32_t pid,
    uint32_t cmd, uint64_t arg, wc_hl_drm_callbacks);
int32_t wc_hl_drm_transfer_ref(wc_hl_drm *handle, int32_t delta);
void wc_hl_drm_release(wc_hl_drm *);
int32_t wc_hl_token_validate(const uint8_t *, uint64_t);
int32_t wc_hl_prime_register(int32_t, const uint8_t *, uint64_t, void **);
void *wc_hl_prime_clone(const void *);
void wc_hl_prime_release(void *);

/* Rust seccomp classic-BPF passthrough (replaces C BPF engine). */
typedef struct {
    uint16_t code;
    uint8_t jt;
    uint8_t jf;
    uint32_t k;
} wc_hl_sock_filter;

typedef struct {
    int32_t nr;
    uint32_t arch;
    uint64_t instruction_pointer;
    uint64_t args[6];
} wc_hl_seccomp_data;

int32_t wc_hl_bpf_validate(const wc_hl_sock_filter *insns, size_t len);
uint32_t wc_hl_bpf_run(const wc_hl_sock_filter *insns, size_t len, const wc_hl_seccomp_data *data);
int32_t wc_hl_seccomp_action_avail(uint32_t action);
uint32_t wc_hl_seccomp_normalize(uint32_t val);

/* Native Rust container manager passthrough (cgroups v2, namespaces, systemd, eventfd). */
typedef struct {
    uint64_t ino;
    int32_t is_dir;
    uint32_t mode;
    uint64_t size;
    uint64_t nlink;
} wc_hl_vfs_stat;

typedef struct {
    char guest_path[4096];
    char host_path[4096];
} wc_hl_bind_entry;

typedef struct {
    uint64_t ino;
    uint8_t is_dir;
    char name[256];
} wc_hl_dir_entry;

typedef struct {
    uint8_t is_reply;
    int32_t sender_vpid;
    uint32_t sender_uid;
    uint64_t target_ptr;
    uint64_t cookie;
    uint32_t code;
    uint32_t flags;
    size_t payload_len;
    size_t offsets_count;
    size_t fds_count;
} wc_hl_binder_msg;

/* Binder v2 message kinds (wc_hl_binder_msg_v2.kind). */
#define WC_HL_BINDER_MSG_TRANSACTION 0u
#define WC_HL_BINDER_MSG_REPLY       1u
#define WC_HL_BINDER_MSG_DEAD_REPLY  2u
#define WC_HL_BINDER_MSG_DEAD_BINDER 3u
#define WC_HL_BINDER_MSG_REF_NOTIFY  4u

/* Binder looper operations (wc_hl_binder_looper). */
#define WC_HL_BINDER_LOOPER_ENTER       0u
#define WC_HL_BINDER_LOOPER_REGISTER    1u
#define WC_HL_BINDER_LOOPER_EXIT        2u
#define WC_HL_BINDER_LOOPER_THREAD_EXIT 3u

#define WC_HL_BINDER_MAX_FDS 64u

typedef struct {
    uint64_t binder_ptr;
    uint64_t cookie;
    uint8_t strong;
    uint8_t _pad[7];
} wc_hl_binder_ref_event;

typedef struct {
    uint8_t kind;
    uint8_t is_reply;
    uint8_t has_more;
    uint8_t spawn_looper;
    int32_t sender_vpid;
    uint32_t sender_uid;
    uint32_t code;
    uint32_t flags;
    uint32_t _pad;
    uint64_t target_ptr;
    uint64_t cookie;
    uint64_t death_cookie;
    size_t payload_len;
    size_t offsets_count;
    size_t sg_len;
    size_t fds_count;
    size_t ref_events_count;
} wc_hl_binder_msg_v2;

typedef struct wc_hl_eventfd wc_hl_eventfd;

int32_t wc_hl_container_connect(const char *socket_path);
int32_t wc_hl_container_is_connected(void);
void wc_hl_container_disconnect(void);
int32_t wc_hl_container_register(int32_t host_pid, int32_t parent_vpid, uint64_t clone_flags,
    const char *comm, const char *exe);
int32_t wc_hl_container_update_exec(int32_t vpid, const char *comm, const char *exe,
    const char *const *argv, size_t argc);
int32_t wc_hl_container_exit(int32_t vpid, int32_t wait_status);
int32_t wc_hl_container_unshare(int32_t vpid, uint64_t flags);
int32_t wc_hl_container_set_subreaper(int32_t vpid, int32_t enable);
int32_t wc_hl_container_get_subreaper(int32_t vpid);
int32_t wc_hl_container_wait_child(int32_t caller_vpid, int32_t target_vpid,
    int32_t *out_pid, int32_t *out_status);
int32_t wc_hl_container_resolve_pid(int32_t vpid);
int32_t wc_hl_container_mount(int32_t vpid, const char *source, const char *target,
    const char *fstype, const char *options);
int32_t wc_hl_container_umount(int32_t vpid, const char *target);
int32_t wc_hl_container_list_binds(int32_t vpid, wc_hl_bind_entry *entries_out,
    size_t cap, size_t *out_count);
int32_t wc_hl_container_set_cred(int32_t vpid, uint32_t ruid, uint32_t euid, uint32_t suid,
    uint32_t rgid, uint32_t egid, uint32_t sgid);
int32_t wc_hl_container_get_peer_cred(int32_t host_pid, int32_t *out_vpid,
    uint32_t *out_uid, uint32_t *out_gid);

int32_t wc_hl_cgroup_mkdir(const char *rel_path);
int32_t wc_hl_cgroup_rmdir(const char *rel_path);
int32_t wc_hl_cgroup_stat(const char *rel_path, wc_hl_vfs_stat *out_stat);
int32_t wc_hl_cgroup_readdir(const char *rel_path, wc_hl_dir_entry *entries_out,
    size_t cap, size_t *out_count);
int32_t wc_hl_cgroup_read(const char *rel_path, uint8_t *buf, size_t cap, size_t *out_len);
int32_t wc_hl_cgroup_write(int32_t caller_vpid, const char *rel_path,
    const uint8_t *data, size_t len, int32_t *kill_pids_out, size_t kill_cap,
    size_t *out_kill_count);
int32_t wc_hl_cgroup_watch(const char *rel_path, int32_t *out_fd);

int32_t wc_hl_proc_read(int32_t caller_vpid, const char *path,
    uint8_t *buf, size_t cap, size_t *out_len);
int32_t wc_hl_proc_write(int32_t caller_vpid, const char *path,
    const uint8_t *data, size_t len);
int32_t wc_hl_proc_readlink(int32_t caller_vpid, const char *path,
    uint8_t *buf, size_t cap, size_t *out_len);
int32_t wc_hl_proc_readdir(const char *path, wc_hl_dir_entry *entries_out,
    size_t cap, size_t *out_count);

int32_t wc_hl_eventfd_create(uint64_t initval, uint32_t flags,
    wc_hl_eventfd **out_handle, int32_t *out_poll_fd, uint64_t *out_id);
int32_t wc_hl_eventfd_lookup(uint64_t id, wc_hl_eventfd **out_handle, int32_t *out_poll_fd);
int32_t wc_hl_eventfd_read(const wc_hl_eventfd *handle, int32_t nonblock, uint64_t *out_val);
int32_t wc_hl_eventfd_write(const wc_hl_eventfd *handle, uint64_t val);
int32_t wc_hl_eventfd_export_fd(const wc_hl_eventfd *handle);
int32_t wc_hl_eventfd_adopt_fd(int32_t host_fd, wc_hl_eventfd **out_handle, int32_t *out_poll_fd);
void wc_hl_eventfd_release(wc_hl_eventfd *handle);

/* Android Binder IPC passthrough (ARM64 Lepton / Waydroid). */
int32_t wc_hl_binder_open(uint8_t domain, int32_t vpid, int32_t *out_wake_fd);
int32_t wc_hl_binder_close(uint8_t domain, int32_t vpid);
int32_t wc_hl_binder_set_max_threads(uint8_t domain, int32_t vpid, uint32_t max_threads);
int32_t wc_hl_binder_set_context_mgr(uint8_t domain, int32_t vpid);
int32_t wc_hl_binder_transact(uint8_t domain, int32_t sender_vpid, uint32_t sender_uid,
    uint32_t target_handle, uint32_t code, uint32_t flags,
    const uint8_t *payload, size_t payload_len,
    const uint64_t *offsets, size_t offsets_count,
    const int32_t *send_fds, size_t send_fds_count);
int32_t wc_hl_binder_reply(uint8_t domain, int32_t sender_vpid, uint32_t sender_uid,
    uint32_t code, uint32_t flags,
    const uint8_t *payload, size_t payload_len,
    const uint64_t *offsets, size_t offsets_count,
    const int32_t *send_fds, size_t send_fds_count);
int32_t wc_hl_binder_recv(uint8_t domain, int32_t vpid, wc_hl_binder_msg *out_meta,
    uint8_t *payload_buf, size_t payload_cap,
    uint64_t *offsets_buf, size_t offsets_cap,
    int32_t *fds_buf, size_t fds_cap);

/* Android 13 / HIDL Binder v2 IPC passthrough (per-open client_id, per-thread
 * vtid, scatter-gather sg_buf, up to 64 fds, 1 MB+ parcels, looper pool /
 * BR_SPAWN_LOOPER, death notifications, and BR_INCREFS/BR_ACQUIRE events). */
int32_t wc_hl_binder_open_v2(uint8_t domain, int32_t vpid,
    uint64_t *out_client_id, int32_t *out_wake_fd);
int32_t wc_hl_binder_close_v2(uint8_t domain, uint64_t client_id);
int32_t wc_hl_binder_set_max_threads_v2(uint8_t domain, uint64_t client_id,
    int32_t vpid, uint32_t max_threads);
int32_t wc_hl_binder_set_context_mgr_v2(uint8_t domain, uint64_t client_id, int32_t vpid);
int32_t wc_hl_binder_looper(uint8_t domain, uint64_t client_id,
    int32_t vpid, int32_t vtid, uint8_t op);
int32_t wc_hl_binder_request_death(uint8_t domain, uint64_t client_id,
    int32_t vpid, uint32_t handle, uint64_t cookie);
int32_t wc_hl_binder_clear_death(uint8_t domain, uint64_t client_id,
    int32_t vpid, uint32_t handle, uint64_t cookie);
int32_t wc_hl_binder_transact_v2(uint8_t domain, uint64_t client_id,
    int32_t sender_vpid, int32_t sender_vtid, uint32_t sender_uid,
    uint32_t target_handle, uint32_t code, uint32_t flags,
    const uint8_t *payload, size_t payload_len,
    const uint64_t *offsets, size_t offsets_count,
    const uint8_t *sg_buf, size_t sg_len,
    const int32_t *send_fds, size_t send_fds_count);
int32_t wc_hl_binder_reply_v2(uint8_t domain, uint64_t client_id,
    int32_t sender_vpid, int32_t sender_vtid, uint32_t sender_uid,
    uint32_t code, uint32_t flags,
    const uint8_t *payload, size_t payload_len,
    const uint64_t *offsets, size_t offsets_count,
    const uint8_t *sg_buf, size_t sg_len,
    const int32_t *send_fds, size_t send_fds_count);
int32_t wc_hl_binder_recv_v2(uint8_t domain, uint64_t client_id,
    int32_t vpid, int32_t vtid,
    wc_hl_binder_msg_v2 *out_meta,
    uint8_t *payload_buf, size_t payload_cap,
    uint64_t *offsets_buf, size_t offsets_cap,
    uint8_t *sg_buf, size_t sg_cap,
    int32_t *fds_buf, size_t fds_cap,
    wc_hl_binder_ref_event *ref_events_buf, size_t ref_events_cap);

/* macOS native Mach-O host-exec confinement (policy gate + Seatbelt SBPL).
 * Seatbelt MUST ONLY be applied in the pre-exec Mach-O child path, NEVER on hl. */
#define WC_HL_HOST_EXEC_DENIED       0u
#define WC_HL_HOST_EXEC_SANDBOXED    1u
#define WC_HL_HOST_EXEC_UNRESTRICTED 2u

#define WC_HL_CAP_MACOS_EXEC (1ULL << 63)

#define WC_HL_RESTRICT_NON_INITIAL_NS   (1u << 0)
#define WC_HL_RESTRICT_SECCOMP_ACTIVE   (1u << 1)
#define WC_HL_RESTRICT_NO_NEW_PRIVS     (1u << 2)
#define WC_HL_RESTRICT_NET_ISOLATED     (1u << 3)
#define WC_HL_RESTRICT_SECCOMP_NO_FORK  (1u << 4)
#define WC_HL_RESTRICT_SECCOMP_NO_EXEC  (1u << 5)
#define WC_HL_RESTRICT_SECCOMP_NO_NET   (1u << 6)

typedef struct {
    const char *host_path;
    const char *container_path;
    uint8_t read_only;
    uint8_t no_exec;
    uint8_t _pad[6];
} wc_hl_host_bind_mount;

typedef struct {
    uint32_t policy;
    uint32_t restriction_flags;
    uint64_t caps;
    const char *target_binary;
    const wc_hl_host_bind_mount *mounts;
    size_t mounts_count;
    const char *const *unix_sockets;
    size_t unix_sockets_count;
    const char *const *mach_prefixes;
    size_t mach_prefixes_count;
} wc_hl_host_exec_spec;

/* Returns WC_HL_HOST_EXEC_SANDBOXED (1), WC_HL_HOST_EXEC_UNRESTRICTED (2), or -errno (-EPERM/-EINVAL). */
int32_t wc_hl_host_exec_check(const wc_hl_host_exec_spec *spec);
/* Writes NUL-terminated SBPL profile into buf (cap > *out_len), or returns -ERANGE with required *out_len.
 * Pass buf=NULL, cap=0 to query required length. Returns -EPERM when denied. */
int32_t wc_hl_host_exec_sbpl(const wc_hl_host_exec_spec *spec, char *buf, size_t cap, size_t *out_len);

/* Container-manager-backed host-exec helpers (when connected via wc_hl_container_connect). */
int32_t wc_hl_container_host_exec_check(int32_t vpid, const char *target_binary);
int32_t wc_hl_container_host_exec_sbpl(int32_t vpid, const char *target_binary,
    char *buf, size_t cap, size_t *out_len);
int32_t wc_hl_container_host_exec_drop_cap(int32_t vpid);
int32_t wc_hl_container_register_native_child(int32_t parent_vpid, int32_t child_host_pid,
    const char *comm, const char *exe);

/* Virtual KMS Phase 3: DevTransferHeader probe, cross-box DRM, evdev, uevent. */
#define WC_HL_DEV_TRANSFER_DRM_PRIMARY    1u
#define WC_HL_DEV_TRANSFER_DRM_RENDER     2u
#define WC_HL_DEV_TRANSFER_EVDEV_KEYBOARD 3u
#define WC_HL_DEV_TRANSFER_EVDEV_POINTER  4u

int32_t wc_hl_dev_probe_transfer_fd(int32_t raw_fd, uint8_t *out_kind,
    uint32_t *out_major, uint32_t *out_minor, uint64_t *out_handle_id);

int32_t wc_hl_evdev_open(uint8_t kind, uint64_t *out_id,
    int32_t *out_wake_fd, int32_t *out_transfer_fd);
int32_t wc_hl_evdev_attach(uint64_t id, uint8_t *out_kind,
    int32_t *out_wake_fd, int32_t *out_transfer_fd);
int32_t wc_hl_evdev_close(uint64_t id);
int32_t wc_hl_evdev_transfer_ref(uint64_t id, int32_t delta);
int32_t wc_hl_evdev_ioctl(uint64_t id, uint32_t cmd,
    const uint8_t *in_data, size_t in_len,
    uint8_t *out_data, size_t out_cap, size_t *out_len);
int32_t wc_hl_evdev_read(uint64_t id, uint8_t *buf, size_t cap);
uint32_t wc_hl_evdev_poll(uint64_t id);

int32_t wc_hl_uevent_subscribe(uint32_t nl_groups, int32_t *out_fd);
int32_t wc_hl_route_subscribe(uint64_t sub_id, uint32_t nl_groups, int32_t reply_fd,
    uint64_t *out_sub_id);
int32_t wc_hl_route_broadcast(uint32_t group_bit, const uint8_t *payload, size_t payload_len);
#endif
