#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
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
#include "fork-quiesce.inc"
static int pipefd[2];
static _Atomic int started, result_errno, completed;
static void interrupt(int sig) { (void)sig; }
static void *reader(void *unused) {
    (void)unused;
    current_thread=&thread_table[1];
    pthread_mutex_lock(&thread_lock);
    current_thread->host_thread=pthread_self();
    pthread_mutex_unlock(&thread_lock);
    atomic_store(&started,1);
    char byte;
    /* sys_read's native operation and errno-to-guest-result behavior. */
    ssize_t result=read(pipefd[0],&byte,1);
    atomic_store(&result_errno,result<0?errno:0);
    thread_guest_enter();
    atomic_store(&completed,1);
    pthread_mutex_lock(&thread_lock); current_thread->active=0; pthread_mutex_unlock(&thread_lock);
    return NULL;
}
int main(void) {
    struct sigaction action={0}; action.sa_handler=interrupt;
    sigemptyset(&action.sa_mask); assert(!sigaction(SIGUSR2,&action,NULL));
    assert(!pipe(pipefd));
    current_thread=&thread_table[0]; current_thread->active=1;
    thread_table[1].active=1; thread_table[1].vcpu_valid=1;
    atomic_store(&thread_table[1].in_guest,1);
    pthread_t worker; assert(!pthread_create(&worker,NULL,reader,NULL));
    while(!atomic_load(&started)) usleep(1000);
    usleep(20000);
    assert(thread_quiesce_begin() < 0);
    assert(!atomic_load(&quiesce_requested));
    assert(!atomic_load(&result_errno));
    assert(!atomic_load(&completed));
    assert(write(pipefd[1],"x",1)==1);
    assert(!pthread_join(worker,NULL));
    assert(!atomic_load(&result_errno));
    puts("PASS busy native read refuses fork without internal signal/EINTR and completes after input");
    close(pipefd[0]); close(pipefd[1]);
}
