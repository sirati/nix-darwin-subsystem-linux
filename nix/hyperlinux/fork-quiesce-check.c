#define _GNU_SOURCE
#include <assert.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#define MAX_THREADS 2
#define SP_EL1_WORDS 1
typedef uintptr_t hv_vcpu_t;
typedef int hv_return_t;
#define HV_SUCCESS 0
typedef struct {int unused;} hv_vcpu_exit_t;
typedef struct {
    int active, vcpu_valid, vcpu_parked, host_thread_valid;
    uint64_t vcpu_park_count;
    int parked_state;
    uintptr_t vcpu; pthread_t host_thread; _Atomic int in_guest;
    int64_t guest_tid, seccomp_tgid; hv_vcpu_exit_t *vexit;
    uint64_t clear_child_tid, sp_el1, robust_list_head, robust_list_len;
    uint64_t timer_slack_ns, default_timer_slack_ns;
    void *files; char comm[16];
    int altstack_flags, on_altstack;
} thread_entry_t;
#define GUEST_IPA_BASE 0ULL
#define SHIM_DATA_BASE 0x200000ULL
#define BLOCK_2MB 0x200000ULL
#define LINUX_SS_DISABLE 2
static uint64_t sp_el1_allocated[SP_EL1_WORDS];
static uint64_t sp_el1_top_addr;
static int live_vcpu_count, vcpu_park_threshold = 4, vcpu_pool_limit = 8;
static _Atomic int live_vcpu_atomic, vcpu_waiters, active_thread_count, exit_group_requested;
static int thread_seccomp_terminated(void) { return 0; }
static void thread_vcpu_slot_acquire(void) {}
static void thread_vcpu_slot_release(void) {}
static hv_return_t hv_vcpu_create(hv_vcpu_t *v, hv_vcpu_exit_t **e, void *c) { *v = 0; *e = NULL; (void)c; return HV_SUCCESS; }
static void vcpu_save_state(hv_vcpu_t v, void *s) { (void)v; (void)s; }
static void vcpu_restore_state(hv_vcpu_t v, const void *s) { (void)v; (void)s; }
static void thread_publish_vcpu(thread_entry_t *t, hv_vcpu_t v, hv_vcpu_exit_t *e) { t->vcpu = v; t->vexit = e; t->vcpu_valid = 1; }
static void thread_retire_vcpu(thread_entry_t *t) { t->vcpu_valid = 0; }
static void *hl_fd_current(void) { return NULL; }
static const char *proc_get_elf_path(void) { return "hl"; }
static int pthread_cond_timedwait_relative_np(pthread_cond_t *c, pthread_mutex_t *m, const struct timespec *r) {
    struct timespec d; clock_gettime(CLOCK_REALTIME, &d);
    d.tv_sec += r->tv_sec; d.tv_nsec += r->tv_nsec;
    if (d.tv_nsec >= 1000000000L) { d.tv_sec++; d.tv_nsec -= 1000000000L; }
    return pthread_cond_timedwait(c, m, &d);
}
static void thread_ptrace_init(thread_entry_t *t) {(void)t;}
static thread_entry_t thread_table[MAX_THREADS];
static pthread_mutex_t thread_lock = PTHREAD_MUTEX_INITIALIZER;
static _Thread_local thread_entry_t *current_thread;
static void hv_vcpus_exit(uintptr_t *cpu, int count) { (void)cpu; (void)count; }
void thread_guest_leave(void);
void thread_quiesce_end(void);
/* Extracted verbatim from the fully patched product source at build time. */
#include "fork-quiesce.inc"
static _Atomic int allow, started, finished, memory_word;
static void interrupt(int sig) { (void)sig; }
static void *worker(void *unused) {
    (void)unused;
    current_thread = &thread_table[1];
    pthread_mutex_lock(&thread_lock);
    current_thread->host_thread = pthread_self();
    pthread_mutex_unlock(&thread_lock);
    atomic_store(&started, 1);
    /* Host syscall work remains active after hv_vcpu_run has returned. */
    while (!atomic_load(&allow)) usleep(1000);
    atomic_store(&memory_word, 20);
    thread_guest_enter();
    atomic_store(&memory_word, 30);
    pthread_mutex_lock(&thread_lock); current_thread->active = 0; pthread_mutex_unlock(&thread_lock);
    atomic_store(&finished, 1);
    return NULL;
}
static void *release_io(void *unused) {
    (void)unused; usleep(50000); atomic_store(&allow, 1); return NULL;
}
static void setup(pthread_t *t, int published) {
    atomic_store(&allow, 0); atomic_store(&started, 0); atomic_store(&finished, 0);
    atomic_store(&memory_word, 10);
    thread_table[1].active = 1; thread_table[1].vcpu_valid = published;
    atomic_store(&thread_table[1].in_guest, 1);
    assert(!pthread_create(t, NULL, worker, NULL));
    while (!atomic_load(&started)) usleep(1000);
}
static pthread_cond_t sleep_cond = PTHREAD_COND_INITIALIZER;
static pthread_mutex_t sleep_lock = PTHREAD_MUTEX_INITIALIZER;
static int wake_sleep;
static void *sleeping_worker(void *unused) {
    (void)unused; current_thread = &thread_table[1];
    pthread_mutex_lock(&sleep_lock);
    atomic_store(&started, 1);
    while (!wake_sleep) thread_cond_wait(&sleep_cond, &sleep_lock, NULL);
    atomic_store(&memory_word, 40);
    pthread_mutex_unlock(&sleep_lock);
    pthread_mutex_lock(&thread_lock); current_thread->active = 0; pthread_mutex_unlock(&thread_lock);
    return NULL;
}
static _Atomic int second_fork_rc = -99;
static void *concurrent_forker(void *unused) {
    (void)unused;
    current_thread = &thread_table[1];
    atomic_store(&thread_table[1].in_guest, 1);
    atomic_store(&started, 1);
    int rc = thread_quiesce_begin();
    atomic_store(&second_fork_rc, rc);
    if (rc == 0) thread_quiesce_end();
    pthread_mutex_lock(&thread_lock); current_thread->active = 0; pthread_mutex_unlock(&thread_lock);
    return NULL;
}
int main(void) {
    signal(SIGUSR2, interrupt);
    current_thread = &thread_table[0]; current_thread->active = 1;
    pthread_t t, wake; setup(&t, 1);
    assert(!pthread_create(&wake, NULL, release_io, NULL));
    assert(!thread_quiesce_begin());
    assert(atomic_load(&memory_word) == 20 && !atomic_load(&finished));
    /* A second fork fails without dropping the first fork's park. */
    assert(thread_quiesce_begin() < 0 && atomic_load(&quiesce_requested));
    usleep(20000); assert(atomic_load(&memory_word) == 20);
    thread_quiesce_end(); pthread_join(t, NULL); pthread_join(wake, NULL);
    assert(atomic_load(&memory_word) == 30);
    /* Startup and uninterruptible host work must never be treated as parked. */
    setup(&t, 0); assert(thread_quiesce_begin() < 0);
    assert(!atomic_load(&quiesce_requested));
    atomic_store(&allow, 1); pthread_join(t, NULL);
    assert(!thread_quiesce_begin()); thread_quiesce_end();
    thread_table[1].active = 1; thread_table[1].vcpu_valid = 0;
    atomic_store(&thread_table[1].in_guest, 1); atomic_store(&started, 0);
    atomic_store(&memory_word, 10);
    assert(!pthread_create(&t, NULL, sleeping_worker, NULL));
    while (!atomic_load(&started) || atomic_load(&thread_table[1].in_guest)) usleep(1000);
    assert(!thread_quiesce_begin());
    pthread_mutex_lock(&sleep_lock); wake_sleep = 1; pthread_cond_signal(&sleep_cond); pthread_mutex_unlock(&sleep_lock);
    usleep(20000); assert(atomic_load(&memory_word) == 10);
    thread_quiesce_end(); pthread_join(t, NULL);
    assert(atomic_load(&memory_word) == 40);
    puts("PASS sleeping futex/ptrace/wait continuation gate");
    /* Two distinct threads calling thread_quiesce_begin() concurrently serialize
     * without returning spurious EAGAIN to the second forker. */
    assert(!thread_quiesce_begin());
    thread_table[1].active = 1; thread_table[1].vcpu_valid = 1;
    atomic_store(&thread_table[1].in_guest, 0);
    atomic_store(&started, 0); atomic_store(&second_fork_rc, -99);
    assert(!pthread_create(&t, NULL, concurrent_forker, NULL));
    while (!atomic_load(&started)) usleep(1000);
    usleep(30000);
    assert(atomic_load(&second_fork_rc) == -99);
    thread_quiesce_end();
    pthread_join(t, NULL);
    assert(atomic_load(&second_fork_rc) == 0);
    puts("PASS concurrent sibling forkers serialize without spurious EAGAIN");
    uint64_t top=GUEST_IPA_BASE+SHIM_DATA_BASE+BLOCK_2MB;
    thread_register_main(0,NULL,100,top-4096-512);
    assert(sp_el1_allocated[0]==2);
    assert(thread_alloc_sp_el1()==top);
    assert(sp_el1_allocated[0]==3);
    puts("PASS worker-fork survivor reserves its actual EL1 slot before new thread allocation");
    puts("PASS syscall writer boundary + simultaneous fork refusal + startup timeout + park rollback");
}
