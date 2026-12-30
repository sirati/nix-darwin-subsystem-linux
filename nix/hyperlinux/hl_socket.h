#ifndef HL_WC_SOCKET_H
#define HL_WC_SOCKET_H
#include "fd_object.h"
#include <stdint.h>
#include <sys/socket.h>
typedef struct { int32_t pid; uint32_t uid, gid; } hl_wc_ucred;
int hl_wc_socket_alloc(int);
int hl_wc_socket_alloc_retained(int, int, int, hl_descriptor_t **);
int hl_wc_socket_pair_metadata(int [2]);
int hl_wc_socket_native_close(int);
int hl_wc_socket_state_watch(hl_open_file_t *);
ssize_t hl_wc_socket_record_attempt(hl_open_file_t *, int, struct msghdr *, int, int);
int hl_wc_socket_read_closed(hl_open_file_t *, int);
int hl_wc_socket_shutdown_pair(hl_open_file_t *, int, int);
void hl_wc_socket_drop(hl_open_file_t *);
int hl_wc_socket_set(int, int);
int hl_wc_socket_get(int, int *);
int hl_wc_socket_enabled(hl_open_file_t *);
int hl_wc_socket_peer(int, hl_wc_ucred *);
int hl_wc_socket_same_runtime(int);
void hl_wc_socket_mark_same_runtime(hl_open_file_t *);
int hl_wc_socket_is_same_runtime_of(hl_open_file_t *);
/* Export returns a retained native state fd, -1/no state, -2/error. */
int hl_wc_socket_export(int);
int hl_wc_socket_import(int, int);
int hl_wc_socket_is_state(int);
/* Linux SCM_MAX_FD is 253 per message. A socket travels with its state fd. */
#define HL_WC_SCM_MAX 253
#define HL_WC_SCM_NATIVE_MAX (2 * HL_WC_SCM_MAX)
typedef struct {
    hl_open_file_t *of;
    hl_open_file_t *chan_of;
    uint32_t target_gen;
    uint16_t fd_index;
    uint8_t side;
    uint8_t chan_side;
    uint8_t short_ttl;
} hl_wc_socket_inflight_ref;
typedef struct {
    int fds[HL_WC_SCM_NATIVE_MAX];
    hl_descriptor_t *descriptors[HL_WC_SCM_NATIVE_MAX];
    unsigned count;
    hl_wc_socket_inflight_ref inflight[HL_WC_SCM_MAX];
    unsigned inflight_count;
} hl_wc_socket_transfers;
void hl_wc_socket_received_end(hl_wc_socket_transfers *);
void hl_wc_socket_transfer_end(hl_wc_socket_transfers *);
void hl_wc_socket_transfer_commit(hl_wc_socket_transfers *);
int hl_wc_socket_binder_prepare_send(hl_open_file_t *, int, hl_wc_socket_transfers *);
void hl_wc_socket_note_received(hl_open_file_t *);
void hl_wc_socket_reap_inflight(void);
int hl_wc_socket_has_self_inflight(hl_open_file_t *);
int hl_wc_socket_transfer(int, hl_open_file_t *, const int *, unsigned, int *, unsigned *, hl_wc_socket_transfers *, int, int);
int hl_wc_socket_receive(int, int *, unsigned, int *, unsigned *, int, int, hl_wc_socket_transfers *);
void hl_wc_socket_received_close(hl_wc_socket_transfers *, int);
void hl_wc_socket_received_commit(hl_wc_socket_transfers *);
typedef struct { struct msghdr *message; } hl_wc_socket_native_guard;
void hl_wc_socket_native_end(hl_wc_socket_native_guard *);
int hl_wc_socket_seqpacket(int);
int hl_wc_socket_seqpacket_of(hl_open_file_t *);
void hl_wc_socket_mark_named_seqpacket(hl_open_file_t *);
int hl_wc_socket_named_seqpacket_of(hl_open_file_t *);
ssize_t hl_wc_named_seqpacket_send(hl_open_file_t *, int, const struct msghdr *, int);
ssize_t hl_wc_named_seqpacket_recv(hl_open_file_t *, int, struct msghdr *, int, int, int *);
ssize_t hl_wc_named_seqpacket_io(hl_open_file_t *, int, struct iovec *, int, int);
int hl_wc_socket_seqpacket_nonblock_get(hl_open_file_t *);
void hl_wc_socket_seqpacket_nonblock_set(hl_open_file_t *, int);
int hl_wc_socket_private_file(void);
void hl_wc_socket_dgram_bind(hl_open_file_t *, uint64_t, uint64_t);
void hl_wc_socket_dgram_connect(hl_open_file_t *, uint64_t, uint64_t);
int hl_wc_socket_dgram_peer_id(hl_open_file_t *, uint64_t *, uint64_t *);
void hl_wc_socket_dgram_cred_push(uint64_t, uint64_t, const hl_wc_ucred *);
void hl_wc_socket_dgram_write_cred(hl_open_file_t *, const hl_wc_ucred *);
int hl_wc_socket_dgram_cred_pop(hl_open_file_t *, hl_wc_ucred *);
#endif
