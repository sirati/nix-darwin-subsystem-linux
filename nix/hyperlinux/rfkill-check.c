/* Host-runnable unit check for virtual /dev/rfkill ABI layout and pipe-backed
 * non-blocking read -> EAGAIN -> quiet poll(0) semantics. */
#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define HL_RFKILL_TYPE_ALL        0u
#define HL_RFKILL_TYPE_WLAN       1u
#define HL_RFKILL_TYPE_BLUETOOTH  2u

#define HL_RFKILL_OP_ADD          0u
#define HL_RFKILL_OP_DEL          1u
#define HL_RFKILL_OP_CHANGE       2u
#define HL_RFKILL_OP_CHANGE_ALL   3u

typedef struct hl_rfkill_event {
    uint32_t idx;
    uint8_t  type;
    uint8_t  op;
    uint8_t  soft;
    uint8_t  hard;
} hl_rfkill_event_t;

_Static_assert(sizeof(hl_rfkill_event_t) == 8, "hl_rfkill_event_t must be 8 bytes");
_Static_assert(offsetof(hl_rfkill_event_t, idx)  == 0, "idx offset must be 0");
_Static_assert(offsetof(hl_rfkill_event_t, type) == 4, "type offset must be 4");
_Static_assert(offsetof(hl_rfkill_event_t, op)   == 5, "op offset must be 5");
_Static_assert(offsetof(hl_rfkill_event_t, soft) == 6, "soft offset must be 6");
_Static_assert(offsetof(hl_rfkill_event_t, hard) == 7, "hard offset must be 7");

static void fail(const char *msg) {
    fprintf(stderr, "FAIL: %s (errno=%d: %s)\n", msg, errno, strerror(errno));
    exit(1);
}

static void open_rfkill_pipe(int pfd[2]) {
    if (pipe(pfd) < 0) fail("pipe");
    if (fcntl(pfd[0], F_SETFD, FD_CLOEXEC) < 0 ||
        fcntl(pfd[1], F_SETFD, FD_CLOEXEC) < 0 ||
        fcntl(pfd[0], F_SETFL, O_NONBLOCK) < 0 ||
        fcntl(pfd[1], F_SETFL, O_NONBLOCK) < 0) {
        fail("fcntl");
    }
    hl_rfkill_event_t init_ev[2] = {
        { .idx = 0, .type = HL_RFKILL_TYPE_WLAN,      .op = HL_RFKILL_OP_ADD, .soft = 0, .hard = 0 },
        { .idx = 1, .type = HL_RFKILL_TYPE_BLUETOOTH, .op = HL_RFKILL_OP_ADD, .soft = 0, .hard = 0 },
    };
    ssize_t w = write(pfd[1], init_ev, sizeof(init_ev));
    if (w != (ssize_t)sizeof(init_ev)) fail("initial write");
}

static ssize_t aligned_read(int fd, void *buf, size_t count) {
    if (count < sizeof(hl_rfkill_event_t)) {
        errno = EINVAL;
        return -1;
    }
    size_t cap = count - (count % sizeof(hl_rfkill_event_t));
    return read(fd, buf, cap);
}

static void assert_poll_quiet(int fd, int timeout_ms) {
    struct pollfd p = { .fd = fd, .events = POLLIN, .revents = 0 };
    int rc = poll(&p, 1, timeout_ms);
    if (rc != 0 || p.revents != 0) {
        fprintf(stderr, "FAIL: expected quiet poll(rc=0, revents=0), got rc=%d revents=0x%x\n",
                rc, (unsigned)p.revents);
        exit(1);
    }
}

static void assert_poll_readable(int fd) {
    struct pollfd p = { .fd = fd, .events = POLLIN, .revents = 0 };
    int rc = poll(&p, 1, 0);
    if (rc != 1 || p.revents != POLLIN) {
        fprintf(stderr, "FAIL: expected POLLIN only, got rc=%d revents=0x%x\n",
                rc, (unsigned)p.revents);
        exit(1);
    }
}

int main(void) {
    /* 1. Verify exact 8-byte wire layout (little-endian). */
    hl_rfkill_event_t wire = {
        .idx = 1u, .type = HL_RFKILL_TYPE_BLUETOOTH,
        .op = HL_RFKILL_OP_ADD, .soft = 0u, .hard = 0u,
    };
    uint8_t raw[8];
    memcpy(raw, &wire, sizeof(raw));
    if (raw[0] != 1u || raw[1] != 0u || raw[2] != 0u || raw[3] != 0u ||
        raw[4] != HL_RFKILL_TYPE_BLUETOOTH || raw[5] != HL_RFKILL_OP_ADD ||
        raw[6] != 0u || raw[7] != 0u) {
        fail("wire layout mismatch");
    }

    /* 2. BluezQt pattern: two 8-byte reads -> EAGAIN -> quiet poll(0) & poll(20). */
    int pfd[2];
    open_rfkill_pipe(pfd);
    assert_poll_readable(pfd[0]);

    hl_rfkill_event_t ev;
    if (aligned_read(pfd[0], &ev, sizeof(ev)) != 8 ||
        ev.idx != 0u || ev.type != HL_RFKILL_TYPE_WLAN ||
        ev.op != HL_RFKILL_OP_ADD || ev.soft != 0u || ev.hard != 0u) {
        fail("first 8-byte read (WLAN)");
    }
    if (aligned_read(pfd[0], &ev, sizeof(ev)) != 8 ||
        ev.idx != 1u || ev.type != HL_RFKILL_TYPE_BLUETOOTH ||
        ev.op != HL_RFKILL_OP_ADD || ev.soft != 0u || ev.hard != 0u) {
        fail("second 8-byte read (Bluetooth)");
    }
    errno = 0;
    if (aligned_read(pfd[0], &ev, sizeof(ev)) != -1 || errno != EAGAIN) {
        fail("third read did not return EAGAIN");
    }
    assert_poll_quiet(pfd[0], 0);
    assert_poll_quiet(pfd[0], 20);

    /* 3. Soft-block change push wakes poll once, then returns to quiet idle. */
    hl_rfkill_event_t chg = {
        .idx = 1u, .type = HL_RFKILL_TYPE_BLUETOOTH,
        .op = HL_RFKILL_OP_CHANGE, .soft = 1u, .hard = 0u,
    };
    if (write(pfd[1], &chg, sizeof(chg)) != 8) fail("change write");
    assert_poll_readable(pfd[0]);
    if (aligned_read(pfd[0], &ev, sizeof(ev)) != 8 ||
        ev.idx != 1u || ev.type != HL_RFKILL_TYPE_BLUETOOTH ||
        ev.op != HL_RFKILL_OP_CHANGE || ev.soft != 1u || ev.hard != 0u) {
        fail("change event read");
    }
    errno = 0;
    if (aligned_read(pfd[0], &ev, sizeof(ev)) != -1 || errno != EAGAIN) {
        fail("post-change EAGAIN");
    }
    assert_poll_quiet(pfd[0], 0);
    close(pfd[0]);
    close(pfd[1]);

    /* 4. 9-byte rfkill_event_ext caller does not split the second 8-byte event. */
    open_rfkill_pipe(pfd);
    uint8_t ext_buf[9];
    if (aligned_read(pfd[0], ext_buf, sizeof(ext_buf)) != 8) fail("9-byte read #1");
    memcpy(&ev, ext_buf, 8);
    if (ev.idx != 0u || ev.type != HL_RFKILL_TYPE_WLAN) fail("9-byte read #1 content");
    if (aligned_read(pfd[0], ext_buf, sizeof(ext_buf)) != 8) fail("9-byte read #2");
    memcpy(&ev, ext_buf, 8);
    if (ev.idx != 1u || ev.type != HL_RFKILL_TYPE_BLUETOOTH) fail("9-byte read #2 content");
    assert_poll_quiet(pfd[0], 0);
    close(pfd[0]);
    close(pfd[1]);

    /* 5. Streaming 64-byte read returns both 8-byte events (16 bytes) then EAGAIN + quiet poll. */
    open_rfkill_pipe(pfd);
    hl_rfkill_event_t batch[8];
    if (aligned_read(pfd[0], batch, sizeof(batch)) != 16) fail("64-byte streaming read");
    if (batch[0].idx != 0u || batch[0].type != HL_RFKILL_TYPE_WLAN ||
        batch[1].idx != 1u || batch[1].type != HL_RFKILL_TYPE_BLUETOOTH) {
        fail("64-byte streaming read content");
    }
    errno = 0;
    if (aligned_read(pfd[0], batch, sizeof(batch)) != -1 || errno != EAGAIN) {
        fail("streaming post-drain EAGAIN");
    }
    assert_poll_quiet(pfd[0], 0);
    close(pfd[0]);
    close(pfd[1]);

    puts("rfkill-check: ok (ABI 8B layout, EAGAIN, quiet poll, ext-9B, batch-16B, change notify)");
    return 0;
}
