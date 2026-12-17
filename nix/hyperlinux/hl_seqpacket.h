#ifndef HL_WC_SEQPACKET_H
#define HL_WC_SEQPACKET_H
#include <sys/socket.h>
#include "hl_socket.h"
/* Supported pair ABI. All MSG_PEEK and named endpoints fail explicitly.
 * Every message is one native byte plus a private bounded record file and
 * original SCM_RIGHTS. Native stream buffering retains records and rights. */
#define HL_WC_SEQPACKET_MAX 16384u
#define HL_WC_SEQPACKET_BUFFER 256
int hl_wc_seqpacket_pair(int [2]);
ssize_t hl_wc_seqpacket_send(hl_open_file_t *, int, const struct msghdr *, int);
ssize_t hl_wc_seqpacket_recv(hl_open_file_t *, int, struct msghdr *, int, int);
/* As recv; a received record also reports its sender's identity. */
ssize_t hl_wc_seqpacket_recv_cred(hl_open_file_t *, int, struct msghdr *, int, int, hl_wc_ucred *);
ssize_t hl_wc_seqpacket_io(hl_open_file_t *, int, const struct iovec *, int, int);
#endif
