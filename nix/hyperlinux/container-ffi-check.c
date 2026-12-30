/* Linux host C-to-Rust FFI integration test for wc_hl_container_*,
 * wc_hl_cgroup_*, wc_hl_proc_*, wc_hl_eventfd_*, and wc_hl_bpf_* against a
 * real running wc-hl-manager daemon over AF_UNIX.
 */
#include "wc_hyperlinux.h"
#include <errno.h>

extern int32_t wc_hl_container_pid_exists(int32_t vpid);
extern int32_t wc_hl_eventfd_export_fds(const wc_hl_eventfd *handle, int32_t *out_fds);
extern int32_t wc_hl_eventfd_probe_backing_fd(int32_t raw_fd);
extern int32_t wc_hl_eventfd_adopt_fds(int32_t backing_fd, int32_t read_fd, int32_t write_fd,
    wc_hl_eventfd **out_handle, int32_t *out_poll_fd);
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FFI FAIL line %d: %s\n", __LINE__, #cond); \
        return 1; \
    } \
} while (0)

int main(int argc, char **argv) {
    CHECK(argc == 2);
    CHECK(wc_hl_container_connect(argv[1]) == 1);
    CHECK(wc_hl_container_is_connected() == 1);

    int32_t vpid = wc_hl_container_register((int32_t)getpid(), 0, 0, "systemd", "/sbin/init");
    CHECK(vpid == 1);

    CHECK(wc_hl_container_set_subreaper(vpid, 1) == 0);
    CHECK(wc_hl_container_get_subreaper(vpid) == 1);
    CHECK(wc_hl_container_mount(vpid, "cgroup2", "/sys/fs/cgroup", "cgroup2", "nsdelegate") == 0);

    CHECK(wc_hl_cgroup_mkdir("/system.slice") == 0);
    CHECK(wc_hl_cgroup_mkdir("/system.slice/kwin.service") == 0);

    int32_t watch_fd = -1;
    CHECK(wc_hl_cgroup_watch("/system.slice/kwin.service", &watch_fd) == 0);
    CHECK(watch_fd >= 0);

    int32_t child_vpid = wc_hl_container_register((int32_t)getpid() + 10000, vpid, 0, "kwin_wayland", "/usr/bin/kwin_wayland");
    CHECK(child_vpid == 2);

    const char *mv = "2\n";
    CHECK(wc_hl_cgroup_write(vpid, "/system.slice/kwin.service/cgroup.procs",
                             (const uint8_t *)mv, strlen(mv), NULL, 0, NULL) == 0);

    /* Watch fd becomes readable when populated flips 0 -> 1. */
    struct pollfd pfd = { .fd = watch_fd, .events = POLLIN, .revents = 0 };
    CHECK(poll(&pfd, 1, 200) == 1 && (pfd.revents & POLLIN));
    char drain[8];
    CHECK(read(watch_fd, drain, sizeof(drain)) >= 1);

    uint8_t buf[512];
    size_t out_len = 0;
    CHECK(wc_hl_proc_read(vpid, "/proc/2/cgroup", buf, sizeof(buf) - 1, &out_len) == 0);
    buf[out_len] = '\0';
    CHECK(strcmp((char *)buf, "0::/system.slice/kwin.service\n") == 0);

    /* cgroup_readdir check. */
    wc_hl_dir_entry ents[64];
    size_t nents = 0;
    CHECK(wc_hl_cgroup_readdir("/", ents, 64, &nents) == 0);
    int found_slice = 0;
    for (size_t i = 0; i < nents && i < 64; i++) {
        if (strcmp(ents[i].name, "system.slice") == 0 && ents[i].is_dir == 1) found_slice = 1;
    }
    CHECK(found_slice);

    /* Non-disclosing PID existence check via OP_PID_EXISTS. */
    CHECK(wc_hl_container_pid_exists(child_vpid) == 0);
    CHECK(wc_hl_container_pid_exists(99999) == -ESRCH);

    /* Peer-to-peer local CrossEventFd: create + 3-FD export/adopt + signal + poll + read. */
    wc_hl_eventfd *e1 = NULL, *e2 = NULL;
    int32_t p1 = -1, p2 = -1;
    uint64_t eid = 0;
    CHECK(wc_hl_eventfd_create(0, 0, &e1, &p1, &eid) == 0);
    CHECK(eid > 0 && e1 != NULL && p1 >= 0);
    int32_t efds[3] = { -1, -1, -1 };
    CHECK(wc_hl_eventfd_export_fds(e1, efds) == 0);
    CHECK(efds[0] >= 0 && efds[1] >= 0 && efds[2] >= 0);
    CHECK(wc_hl_eventfd_probe_backing_fd(efds[0]) == 1);
    CHECK(wc_hl_eventfd_adopt_fds(efds[0], efds[1], efds[2], &e2, &p2) == 1);
    close(efds[0]);
    close(efds[1]);
    close(efds[2]);
    CHECK(e2 != NULL && p2 >= 0);
    CHECK(wc_hl_eventfd_write(e1, 42) == 0);
    struct pollfd epfd = { .fd = p2, .events = POLLIN, .revents = 0 };
    CHECK(poll(&epfd, 1, 200) == 1 && (epfd.revents & POLLIN));
    uint64_t val = 0;
    CHECK(wc_hl_eventfd_read(e2, 1, &val) == 0 && val == 42);
    wc_hl_eventfd_release(e2);
    wc_hl_eventfd_release(e1);

    /* Android Binder C ABI: open, context mgr, transact, recv, reply, close. */
    int32_t b_wake1 = -1, b_wake2 = -1;
    CHECK(wc_hl_binder_open(0, vpid, &b_wake1) == 0 && b_wake1 >= 0);
    CHECK(wc_hl_binder_set_context_mgr(0, vpid) == 0);
    CHECK(wc_hl_binder_open(0, child_vpid, &b_wake2) == 0 && b_wake2 >= 0);
    const uint8_t req[] = "hello-lepton";
    CHECK(wc_hl_binder_transact(0, child_vpid, 1000, 0, 9, 0, req, sizeof(req) - 1, NULL, 0, NULL, 0) == vpid);
    struct pollfd bpfd = { .fd = b_wake1, .events = POLLIN, .revents = 0 };
    CHECK(poll(&bpfd, 1, 200) == 1 && (bpfd.revents & POLLIN));
    wc_hl_binder_msg bmsg;
    uint8_t bbuf[64];
    CHECK(wc_hl_binder_recv(0, vpid, &bmsg, bbuf, sizeof(bbuf), NULL, 0, NULL, 0) == 1);
    CHECK(bmsg.is_reply == 0 && bmsg.code == 9 && bmsg.payload_len == sizeof(req) - 1);
    CHECK(memcmp(bbuf, req, sizeof(req) - 1) == 0);
    const uint8_t rep[] = "ok";
    CHECK(wc_hl_binder_reply(0, vpid, 0, 0, 0, rep, 2, NULL, 0, NULL, 0) == child_vpid);
    CHECK(wc_hl_binder_recv(0, child_vpid, &bmsg, bbuf, sizeof(bbuf), NULL, 0, NULL, 0) == 1);
    CHECK(bmsg.is_reply == 1 && bmsg.payload_len == 2 && memcmp(bbuf, "ok", 2) == 0);
    CHECK(wc_hl_binder_close(0, child_vpid) == 0);
    CHECK(wc_hl_binder_close(0, vpid) == 0);
    close(b_wake1);
    close(b_wake2);

    /* Child exits; watch fd wakes on populated 1 -> 0; PID 1 reaps child. */
    CHECK(wc_hl_container_exit(child_vpid, 0x0500) == vpid);
    pfd.revents = 0;
    CHECK(poll(&pfd, 1, 200) == 1 && (pfd.revents & POLLIN));
    int32_t reaped_pid = 0, reaped_status = 0;
    CHECK(wc_hl_container_wait_child(vpid, -1, &reaped_pid, &reaped_status) == 1);
    CHECK(reaped_pid == 2 && reaped_status == 0x0500);

    CHECK(wc_hl_cgroup_rmdir("/system.slice/kwin.service") == 0);
    CHECK(wc_hl_cgroup_rmdir("/system.slice") == 0);
    close(watch_fd);

    CHECK(wc_hl_container_exit(vpid, 0) == 0);
    wc_hl_container_disconnect();
    puts("CONTAINER_FFI_PASS");
    return 0;
}
