/* ARM64 Linux guest test: Android Binder (/dev/binder, /dev/binderfs/binder)
 * + /dev/ashmem zero-copy fd passing across two forked/independent Hyper Linux
 * processes (simulating Valve Lepton / Android servicemanager + app). */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/statfs.h>
#include <sys/wait.h>
#include <unistd.h>

#define BINDER_WRITE_READ           0xc0306201U
#define BINDER_SET_MAX_THREADS      0x40046205U
#define BINDER_SET_CONTEXT_MGR      0x40046207U
#define BINDER_VERSION              0xc0046209U

#define BC_TRANSACTION              0x40406300U
#define BC_REPLY                    0x40406301U
#define BC_ENTER_LOOPER             0x0000630cU
#define BR_TRANSACTION              0x80407202U
#define BR_REPLY                    0x80407203U
#define BR_TRANSACTION_COMPLETE     0x00007206U
#define BINDER_TYPE_FD              0x66642a85U
#define TF_ACCEPT_FDS               0x10U

#define ASHMEM_SET_NAME             0x41007701U
#define ASHMEM_GET_NAME             0x81007702U
#define ASHMEM_SET_SIZE             0x40087703U
#define ASHMEM_GET_SIZE             0x00007704U

struct binder_write_read {
    uint64_t write_size;
    uint64_t write_consumed;
    uint64_t write_buffer;
    uint64_t read_size;
    uint64_t read_consumed;
    uint64_t read_buffer;
};

struct binder_txn_data {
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
};

struct flat_binder_obj {
    uint32_t type;
    uint32_t flags;
    uint64_t val;
    uint64_t cookie;
};

static int die(const char *msg) {
    fprintf(stderr, "binder-lepton-client FAIL: %s (errno=%d: %s)\n", msg, errno, strerror(errno));
    return 1;
}

static int run_server(const char *ready_file) {
    struct statfs sfs;
    if (statfs("/dev/binderfs", &sfs) != 0 || (uint64_t)sfs.f_type != 0x6c6f6f70ULL) {
        return die("statfs(/dev/binderfs) missing BINDERFS_SUPER_MAGIC");
    }
    int fd = open("/dev/binderfs/binder", O_RDWR | O_CLOEXEC);
    if (fd < 0) return die("open /dev/binderfs/binder");

    int32_t ver = 0;
    if (ioctl(fd, BINDER_VERSION, &ver) != 0 || ver != 8) return die("BINDER_VERSION != 8");

    uint32_t max_t = 15;
    if (ioctl(fd, BINDER_SET_MAX_THREADS, &max_t) != 0) return die("BINDER_SET_MAX_THREADS");

    void *ring = mmap(NULL, 128 * 1024, PROT_READ, MAP_PRIVATE, fd, 0);
    if (ring == MAP_FAILED) return die("mmap /dev/binder");

    int32_t zero = 0;
    if (ioctl(fd, BINDER_SET_CONTEXT_MGR, &zero) != 0) return die("BINDER_SET_CONTEXT_MGR");

    /* Signal client that servicemanager is ready. */
    int rf = open(ready_file, O_CREAT | O_WRONLY | O_TRUNC, 0600);
    if (rf < 0) return die("create ready file");
    if (write(rf, "1", 1) != 1) return die("write ready file");
    close(rf);

    /* Enter looper and wait for client transaction carrying an ashmem fd. */
    uint32_t wcmd = BC_ENTER_LOOPER;
    uint8_t rbuf[512];
    struct binder_write_read bwr;
    memset(&bwr, 0, sizeof(bwr));
    bwr.write_buffer = (uint64_t)(uintptr_t)&wcmd;
    bwr.write_size = sizeof(wcmd);
    bwr.read_buffer = (uint64_t)(uintptr_t)rbuf;
    bwr.read_size = sizeof(rbuf);
    if (ioctl(fd, BINDER_WRITE_READ, &bwr) != 0) return die("server BINDER_WRITE_READ");
    if (bwr.read_consumed < 4 + sizeof(struct binder_txn_data)) return die("short server read");

    uint32_t rcmd = 0;
    memcpy(&rcmd, rbuf, 4);
    if (rcmd != BR_TRANSACTION) return die("expected BR_TRANSACTION");
    struct binder_txn_data td;
    memcpy(&td, rbuf + 4, sizeof(td));
    if (td.code != 77 || td.data_size < sizeof(struct flat_binder_obj)) {
        return die("unexpected transaction payload");
    }
    struct flat_binder_obj obj;
    memcpy(&obj, (const void *)(uintptr_t)td.data_ptr, sizeof(obj));
    if (obj.type != BINDER_TYPE_FD) return die("expected BINDER_TYPE_FD");
    int ash_fd = (int)(uint32_t)obj.val;
    if (ash_fd < 0) return die("invalid received ashmem fd");

    char *ash_map = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, ash_fd, 0);
    if (ash_map == MAP_FAILED) return die("server mmap received ashmem");
    if (memcmp(ash_map, "LEPTON_ARM64_FRAME", 18) != 0) {
        return die("ashmem content mismatch");
    }
    memcpy(ash_map + 64, "SERVER_ACK_OK", 13);
    munmap(ash_map, 4096);
    close(ash_fd);

    /* Send synchronous BC_REPLY back to client. */
    uint8_t rep_buf[4 + sizeof(struct binder_txn_data)];
    uint32_t rep_cmd = BC_REPLY;
    const char *rep_payload = "SURFACE_BOUND";
    struct binder_txn_data rtd;
    memset(&rtd, 0, sizeof(rtd));
    rtd.data_ptr = (uint64_t)(uintptr_t)rep_payload;
    rtd.data_size = strlen(rep_payload);
    memcpy(rep_buf, &rep_cmd, 4);
    memcpy(rep_buf + 4, &rtd, sizeof(rtd));

    memset(&bwr, 0, sizeof(bwr));
    bwr.write_buffer = (uint64_t)(uintptr_t)rep_buf;
    bwr.write_size = sizeof(rep_buf);
    bwr.read_buffer = (uint64_t)(uintptr_t)rbuf;
    bwr.read_size = sizeof(rbuf);
    if (ioctl(fd, BINDER_WRITE_READ, &bwr) != 0) return die("server BC_REPLY");

    munmap(ring, 128 * 1024);
    close(fd);
    return 0;
}

static int run_client(const char *ready_file) {
    for (int i = 0; i < 200; i++) {
        if (access(ready_file, F_OK) == 0) break;
        usleep(10000);
    }
    int fd = open("/dev/binder", O_RDWR | O_CLOEXEC);
    if (fd < 0) return die("client open /dev/binder");
    void *ring = mmap(NULL, 128 * 1024, PROT_READ, MAP_PRIVATE, fd, 0);
    if (ring == MAP_FAILED) return die("client mmap /dev/binder");

    /* Create an Android /dev/ashmem buffer and write a frame signature. */
    int ash = open("/dev/ashmem", O_RDWR | O_CLOEXEC);
    if (ash < 0) return die("open /dev/ashmem");
    if (ioctl(ash, ASHMEM_SET_NAME, "lepton-surface") != 0) return die("ASHMEM_SET_NAME");
    char got_name[64] = "";
    if (ioctl(ash, ASHMEM_GET_NAME, got_name) != 0 || strcmp(got_name, "lepton-surface") != 0) {
        return die("ASHMEM_GET_NAME mismatch");
    }
    if (ioctl(ash, ASHMEM_SET_SIZE, (uint64_t)4096) != 0) return die("ASHMEM_SET_SIZE");
    if (ioctl(ash, ASHMEM_GET_SIZE, 0) != 4096) return die("ASHMEM_GET_SIZE mismatch");

    char *ash_map = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, ash, 0);
    if (ash_map == MAP_FAILED) return die("client mmap /dev/ashmem");
    memcpy(ash_map, "LEPTON_ARM64_FRAME", 18);

    struct flat_binder_obj obj;
    memset(&obj, 0, sizeof(obj));
    obj.type = BINDER_TYPE_FD;
    obj.val = (uint64_t)(uint32_t)ash;
    uint64_t off = 0;

    uint8_t wbuf[4 + sizeof(struct binder_txn_data)];
    uint32_t wcmd = BC_TRANSACTION;
    struct binder_txn_data td;
    memset(&td, 0, sizeof(td));
    td.target = 0; /* ContextManager */
    td.code = 77;
    td.flags = TF_ACCEPT_FDS;
    td.data_ptr = (uint64_t)(uintptr_t)&obj;
    td.data_size = sizeof(obj);
    td.offsets_ptr = (uint64_t)(uintptr_t)&off;
    td.offsets_size = sizeof(off);
    memcpy(wbuf, &wcmd, 4);
    memcpy(wbuf + 4, &td, sizeof(td));

    uint8_t rbuf[512];
    struct binder_write_read bwr;
    memset(&bwr, 0, sizeof(bwr));
    bwr.write_buffer = (uint64_t)(uintptr_t)wbuf;
    bwr.write_size = sizeof(wbuf);
    bwr.read_buffer = (uint64_t)(uintptr_t)rbuf;
    bwr.read_size = sizeof(rbuf);
    if (ioctl(fd, BINDER_WRITE_READ, &bwr) != 0) return die("client BC_TRANSACTION");

    /* Consume BR_TRANSACTION_COMPLETE and wait for BR_REPLY. */
    int got_reply = 0;
    for (int round = 0; round < 4 && !got_reply; round++) {
        uint64_t pos = 0;
        while (pos + 4 <= bwr.read_consumed) {
            uint32_t rc = 0;
            memcpy(&rc, rbuf + pos, 4);
            pos += 4;
            if (rc == BR_TRANSACTION_COMPLETE) continue;
            if (rc == BR_REPLY && pos + sizeof(struct binder_txn_data) <= bwr.read_consumed) {
                struct binder_txn_data rep;
                memcpy(&rep, rbuf + pos, sizeof(rep));
                pos += sizeof(rep);
                if (rep.data_size == 13 &&
                    memcmp((const void *)(uintptr_t)rep.data_ptr, "SURFACE_BOUND", 13) == 0) {
                    got_reply = 1;
                }
            }
        }
        if (!got_reply) {
            memset(&bwr, 0, sizeof(bwr));
            bwr.read_buffer = (uint64_t)(uintptr_t)rbuf;
            bwr.read_size = sizeof(rbuf);
            if (ioctl(fd, BINDER_WRITE_READ, &bwr) != 0) return die("client wait BR_REPLY");
        }
    }
    if (!got_reply) return die("did not receive BR_REPLY");
    if (memcmp(ash_map + 64, "SERVER_ACK_OK", 13) != 0) {
        return die("zero-copy ashmem mutation from server missing");
    }

    munmap(ash_map, 4096);
    close(ash);
    munmap(ring, 128 * 1024);
    close(fd);
    printf("LEPTON_ARM64_BINDER_ASHMEM_PASS\n");
    return 0;
}

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "usage: %s server|client <ready-file>\n", argv[0]);
        return 2;
    }
    if (strcmp(argv[1], "server") == 0) return run_server(argv[2]);
    if (strcmp(argv[1], "client") == 0) return run_client(argv[2]);
    return 2;
}
