/* Safe Apple Silicon Hypervisor.framework concurrent VM scaling probe.
 *
 * Spawns N child processes (each calling hv_vm_create + hv_vcpu_create + one
 * anonymous MAP_SHARED 16 KiB page mapped HV_MEMORY_READ|HV_MEMORY_WRITE —
 * NEVER MAP_PRIVATE or file-backed COW memory!) to empirically measure:
 *   1. Maximum concurrent HVF VM processes before HV_NO_RESOURCES / failure
 *   2. Per-VM physical memory footprint (proc_pid_rusage ri_phys_footprint)
 *   3. Clean teardown with zero leaked child processes
 *
 * Cross-compiled on Linux for aarch64-apple-darwin with -framework Hypervisor
 * and signed with entitlements.plist (com.apple.security.hypervisor).
 */
#include <Hypervisor/Hypervisor.h>
#include <errno.h>
#include <libproc.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

typedef struct {
    int32_t ok;
    int32_t hv_rc;
    int32_t stage; /* 1=vm_create, 2=mmap, 3=vm_map, 4=vcpu_create */
    uint64_t phys_footprint;
} worker_report;

static void run_worker(int report_wr, int hold_rd) {
    worker_report rep;
    memset(&rep, 0, sizeof(rep));

    hv_return_t rc = hv_vm_create(NULL);
    if (rc != HV_SUCCESS) {
        rep.stage = 1;
        rep.hv_rc = (int32_t)rc;
        (void)write(report_wr, &rep, sizeof(rep));
        _exit(0);
    }

    size_t page_len = 16384;
    /* Strictly anonymous MAP_SHARED; never MAP_PRIVATE/COW. */
    void *mem = mmap(NULL, page_len, PROT_READ | PROT_WRITE,
                     MAP_SHARED | MAP_ANON, -1, 0);
    if (mem == MAP_FAILED) {
        rep.stage = 2;
        rep.hv_rc = errno;
        hv_vm_destroy();
        (void)write(report_wr, &rep, sizeof(rep));
        _exit(0);
    }

    rc = hv_vm_map(mem, 0x40000000ULL, page_len,
                   HV_MEMORY_READ | HV_MEMORY_WRITE);
    if (rc != HV_SUCCESS) {
        rep.stage = 3;
        rep.hv_rc = (int32_t)rc;
        munmap(mem, page_len);
        hv_vm_destroy();
        (void)write(report_wr, &rep, sizeof(rep));
        _exit(0);
    }

    hv_vcpu_t vcpu = 0;
    hv_vcpu_exit_t *vcpu_exit = NULL;
    rc = hv_vcpu_create(&vcpu, &vcpu_exit, NULL);
    if (rc != HV_SUCCESS) {
        rep.stage = 4;
        rep.hv_rc = (int32_t)rc;
        hv_vm_unmap(0x40000000ULL, page_len);
        munmap(mem, page_len);
        hv_vm_destroy();
        (void)write(report_wr, &rep, sizeof(rep));
        _exit(0);
    }

    struct rusage_info_v4 ru;
    memset(&ru, 0, sizeof(ru));
    if (proc_pid_rusage(getpid(), RUSAGE_INFO_V4, (rusage_info_t *)&ru) == 0) {
        rep.phys_footprint = ru.ri_phys_footprint;
    }
    rep.ok = 1;
    (void)write(report_wr, &rep, sizeof(rep));

    /* Hold the VM alive until parent closes hold pipe. */
    char byte = 0;
    while (read(hold_rd, &byte, 1) > 0) {}

    hv_vcpu_destroy(vcpu);
    hv_vm_unmap(0x40000000ULL, page_len);
    munmap(mem, page_len);
    hv_vm_destroy();
    _exit(0);
}

static int probe_level(int target, int *out_ok, int *out_first_err, int *out_first_stage,
                       uint64_t *out_avg_footprint) {
    int hold_pipe[2];
    if (pipe(hold_pipe) != 0) {
        perror("pipe");
        return -1;
    }

    pid_t *pids = calloc((size_t)target, sizeof(pid_t));
    int *rep_fds = calloc((size_t)target, sizeof(int));
    if (!pids || !rep_fds) {
        free(pids);
        free(rep_fds);
        close(hold_pipe[0]);
        close(hold_pipe[1]);
        return -1;
    }

    int spawned = 0;
    for (int i = 0; i < target; i++) {
        int rpipe[2];
        if (pipe(rpipe) != 0) break;
        pid_t pid = fork();
        if (pid < 0) {
            close(rpipe[0]);
            close(rpipe[1]);
            break;
        }
        if (pid == 0) {
            close(hold_pipe[1]);
            close(rpipe[0]);
            for (int j = 0; j < spawned; j++) close(rep_fds[j]);
            run_worker(rpipe[1], hold_pipe[0]);
        }
        close(rpipe[1]);
        pids[spawned] = pid;
        rep_fds[spawned] = rpipe[0];
        spawned++;
    }

    int ok_count = 0;
    int first_err = 0;
    int first_stage = 0;
    uint64_t total_fp = 0;

    for (int i = 0; i < spawned; i++) {
        worker_report rep;
        memset(&rep, 0, sizeof(rep));
        ssize_t n = read(rep_fds[i], &rep, sizeof(rep));
        close(rep_fds[i]);
        if (n == (ssize_t)sizeof(rep) && rep.ok) {
            ok_count++;
            total_fp += rep.phys_footprint;
        } else if (!first_err) {
            first_err = (n == (ssize_t)sizeof(rep)) ? rep.hv_rc : -1;
            first_stage = (n == (ssize_t)sizeof(rep)) ? rep.stage : 0;
        }
    }

    /* Release all workers cleanly. */
    close(hold_pipe[1]);
    close(hold_pipe[0]);
    for (int i = 0; i < spawned; i++) {
        int st = 0;
        while (waitpid(pids[i], &st, 0) < 0 && errno == EINTR) {}
    }

    free(pids);
    free(rep_fds);

    *out_ok = ok_count;
    *out_first_err = first_err;
    *out_first_stage = first_stage;
    *out_avg_footprint = ok_count > 0 ? (total_fp / (uint64_t)ok_count) : 0;
    return 0;
}

int main(int argc, char **argv) {
    int default_steps[] = { 1, 4, 8, 16, 32, 48, 64, 96, 128 };
    int n_steps = (int)(sizeof(default_steps) / sizeof(default_steps[0]));
    int max_cap = 128;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--max") == 0 && i + 1 < argc) {
            max_cap = atoi(argv[++i]);
        }
    }

    printf("HL_VM_LIMIT_PROBE_START max_cap=%d\n", max_cap);
    fflush(stdout);

    int max_ok = 0;
    for (int i = 0; i < n_steps; i++) {
        int target = default_steps[i];
        if (target > max_cap) break;
        int ok = 0, err = 0, stage = 0;
        uint64_t avg_fp = 0;
        if (probe_level(target, &ok, &err, &stage, &avg_fp) != 0) {
            printf("STEP target=%d harness_error=1\n", target);
            return 1;
        }
        printf("STEP target=%d ok=%d first_stage=%d first_err=0x%x avg_footprint_kib=%llu\n",
               target, ok, stage, (unsigned)err, (unsigned long long)(avg_fp / 1024ULL));
        fflush(stdout);
        if (ok > max_ok) max_ok = ok;
        if (ok < target) {
            break;
        }
    }

    printf("HL_VM_LIMIT_PROBE_DONE max_concurrent_vms=%d\n", max_ok);
    fflush(stdout);
    return max_ok >= 1 ? 0 : 1;
}
