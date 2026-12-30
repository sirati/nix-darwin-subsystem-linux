#ifndef HL_WC_DRM_H
#define HL_WC_DRM_H

#include <stddef.h>
#include <stdint.h>
#include "wc_hyperlinux.h"
#include "fd_object.h"

typedef struct guest guest_t;

/* Backing kind in wc_hl_drm_scanout_commit.backing_kind. */
#define WC_HL_DRM_BACKING_NONE  0u
#define WC_HL_DRM_BACKING_PRIME 1u
#define WC_HL_DRM_BACKING_DUMB  2u

typedef int32_t (*wc_hl_drm_prime_export_fn)(
    void *context,
    uint32_t pid,
    uint64_t gem_id,
    uint8_t is_dumb,
    uint32_t flags,
    const uint8_t *token_bytes,
    uint64_t token_len,
    uint64_t dumb_offset,
    uint64_t dumb_size);

typedef int32_t (*wc_hl_drm_prime_token_fd_fn)(
    void *context,
    int32_t guest_fd,
    uint8_t *out_token,
    uint64_t token_cap,
    int32_t *out_host_fd);

typedef int32_t (*wc_hl_drm_prime_adopt_export_fn)(
    void *context,
    uint32_t pid,
    uint64_t gem_id,
    uint8_t is_dumb,
    uint32_t flags,
    int32_t host_fd,
    const uint8_t *token_bytes,
    uint64_t token_len,
    uint64_t dumb_size);

typedef struct {
    uint64_t gem_id;
    uint32_t width;
    uint32_t height;
    uint32_t bpp;
    uint32_t pitch;
    uint64_t size;
    uint64_t mmap_offset;
    uint32_t has_backing;
    uint32_t _pad;
} wc_hl_drm_dumb_info;

typedef struct {
    uint64_t commit_seq;
    uint32_t vblank_seq;
    uint32_t crtc_id;
    uint8_t active;
    uint8_t is_modeset;
    uint8_t cursor_enabled;
    uint8_t _pad0;
    uint32_t fb_id;
    uint32_t gem_handle;
    uint32_t backing_kind;
    uint64_t gem_id;
    uint32_t width;
    uint32_t height;
    uint32_t stride;
    uint32_t fourcc;
    uint64_t modifier;
    uint32_t mode_width;
    uint32_t mode_height;
    uint32_t mode_vrefresh;
    uint32_t src_x;
    uint32_t src_y;
    uint32_t src_w;
    uint32_t src_h;
    int32_t crtc_x;
    int32_t crtc_y;
    uint32_t crtc_w;
    uint32_t crtc_h;
    uint32_t token_len;
    uint64_t dumb_offset;
    uint64_t dumb_size;
    uint8_t token_bytes[448];
    uint32_t cursor_fb_id;
    uint32_t cursor_width;
    uint32_t cursor_height;
    int32_t cursor_x;
    int32_t cursor_y;
    int32_t cursor_hot_x;
    int32_t cursor_hot_y;
    uint32_t _pad1;
    uint64_t cursor_gem_id;
} wc_hl_drm_scanout_commit;

/* Phase 2/3 virtual KMS Rust FFI extensions (all errors are negative host errno). */
int32_t wc_hl_drm_open_primary(uint32_t uid, uint32_t pid, wc_hl_drm **out);
int32_t wc_hl_drm_attach_fd(uint64_t fh, int32_t transfer_fd, wc_hl_drm **out_handle,
    int32_t *out_is_primary, int32_t *out_wake_fd, int32_t *out_transfer_fd);
int32_t wc_hl_drm_attach(uint64_t fh, wc_hl_drm **out_handle,
    int32_t *out_is_primary, int32_t *out_wake_fd, int32_t *out_transfer_fd);
int32_t wc_hl_drm_export_wake_fd(wc_hl_drm *handle);
int32_t wc_hl_drm_export_transfer_fd(wc_hl_drm *handle);
int32_t wc_hl_drm_transfer_ref(wc_hl_drm *handle, int32_t delta);
int32_t wc_hl_drm_set_prime_exporter(wc_hl_drm *handle,
    wc_hl_drm_prime_export_fn export_fn, void *context);
int32_t wc_hl_drm_set_prime_token_fd_fn(wc_hl_drm *handle,
    wc_hl_drm_prime_token_fd_fn func, void *context);
int32_t wc_hl_drm_set_prime_adopt_exporter(wc_hl_drm *handle,
    wc_hl_drm_prime_adopt_export_fn func, void *context);
int32_t wc_hl_drm_read_events(wc_hl_drm *handle, uint8_t *buf, size_t cap);
uint32_t wc_hl_drm_poll_events(wc_hl_drm *handle, int32_t wake_fd);
int32_t wc_hl_drm_dumb_mmap(wc_hl_drm *handle, uint64_t offset,
    wc_hl_drm_dumb_info *out_info, int32_t *out_backing_fd);
int32_t wc_hl_drm_dumb_mmap_info(wc_hl_drm *handle, uint64_t offset,
    wc_hl_drm_dumb_info *out);
int32_t wc_hl_drm_dumb_get_backing_fd(uint64_t gem_id, int32_t *out_fd);
int32_t wc_hl_drm_dumb_attach_backing_fd(uint64_t gem_id, int32_t backing_fd,
    int32_t *out_fd);
int32_t wc_hl_drm_latest_commit(wc_hl_drm_scanout_commit *out);
int32_t wc_hl_drm_drain_commits(wc_hl_drm_scanout_commit *out, size_t cap,
    size_t *out_count);

/* HyperLinux virtual DRM device registration & hooks. */
void hl_wc_drm_register(void);
int hl_wc_drm_has_open(void);

/* Cross-box SCM_RIGHTS FD_DEVICE transfer helpers (returns -2 if not DRM). */
int hl_wc_drm_send_fd(hl_open_file_t *of);
void hl_wc_drm_cancel_send_fd(hl_open_file_t *of);
int hl_wc_drm_adopt_fd(int host_fd, int cloexec, hl_descriptor_t **identity);

/* Dumb-buffer MAP_SHARED mmap hook for /dev/dri/card0.
 * Returns INT64_MIN if fd is not an open DRM node; otherwise returns the
 * mapped guest VA or a negative Linux errno. Caller must hold mmap_lock
 * (and must not hold fd_lock). */
int64_t hl_wc_drm_mmap(guest_t *g, int fd, uint64_t addr, uint64_t length,
                       int prot, int flags, int64_t offset);

#endif
