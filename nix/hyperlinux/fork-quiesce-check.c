#define _GNU_SOURCE
#include <assert.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <time.h>
#include <unistd.h>
#define MAX_THREADS 2
typedef uintptr_t hv_vcpu_t;
typedef struct {int unused;} hv_vcpu_exit_t;
typedef struct {
    int active, vcpu_valid; uintptr_t vcpu; pthread_t host_thread; _Atomic int in_guest;
    int64_t guest_tid, seccomp_tgid; hv_vcpu_exit_t *vexit;
    uint64_t clear_child_tid, sp_el1; int altstack_flags, on_altstack;
} thread_entry_t;
#define GUEST_IPA_BASE 0ULL
#define SHIM_DATA_BASE 0x200000ULL
#define BLOCK_2MB 0x200000ULL
#define LINUX_SS_DISABLE 2
static uint64_t sp_el1_allocated;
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
    uint64_t top=GUEST_IPA_BASE+SHIM_DATA_BASE+BLOCK_2MB;
    thread_register_main(0,NULL,100,top-4096-512);
    assert(sp_el1_allocated==2);
    assert(thread_alloc_sp_el1()==top);
    assert(sp_el1_allocated==3);
    puts("PASS worker-fork survivor reserves its actual EL1 slot before new thread allocation");
    puts("PASS syscall writer boundary + simultaneous fork refusal + startup timeout + park rollback");
}
