#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#undef si_pid
#undef si_uid
#undef si_status
#define PROC_TABLE_SIZE 64
#define LINUX_NSIG 64
#define LINUX_SIGKILL 9
#define LINUX_SIGCHLD 17
#define LINUX_SIGRTMIN 32
#define RT_SIGQUEUE_MAX 32
#define LINUX_SI_USER 0
#define LINUX_SI_TKILL (-6)
#include "notify-types.inc"
typedef struct { int64_t guest_tid; } thread_entry_t;
static thread_entry_t *current_thread = NULL;
static proc_entry_t proc_table[PROC_TABLE_SIZE];
static pthread_mutex_t pid_lock=PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t pid_cond=PTHREAD_COND_INITIALIZER;
static int child_watcher_started;
static int child_watch_scanning;
static int child_watch_kq = -1;
static int local_subreaper_rd = -1;
static int32_t subreaper_vpid = 0;
static int64_t guest_pid = 100;
static void *proc_child_watch(void *unused);
typedef struct { int64_t pid; int status; } child_notice;
static child_notice child_notices[PROC_TABLE_SIZE];
static unsigned child_notice_count;
static struct { uint64_t pending; unsigned rt_queue[33]; } sig_state;
static pthread_mutex_t sig_lock=PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t sig_cond=PTHREAD_COND_INITIALIZER;
static int64_t sig_target_tid[LINUX_NSIG+1];
static int32_t sig_si_code[LINUX_NSIG+1];
static linux_siginfo_t sig_child_info;
static int sig_child_info_valid;
static _Atomic unsigned notifications;
static uint64_t sig_bit(int n) {return 1ULL<<(n-1);}
static int64_t proc_get_pid(void) {return 100;}
static unsigned hl_ns_uid(void) {return 1000;}
static int32_t signal_self_uid(void) {return (int32_t)hl_ns_uid();}
static void signalfd_notify(int n) {assert(n==LINUX_SIGCHLD);atomic_fetch_add(&notifications,1);}
static void wakeup_pipe_signal(void) {}
static int signal_is_interrupting_locked(int signum) {(void)signum; return 1;}
static void wake_io_locked(int sig, int64_t tid) {(void)sig; (void)tid;}
static int thread_tid_alive(int64_t tid) {(void)tid; return 0;}
static void thread_interrupt_signal(int64_t tid) {(void)tid;}
static void proc_interrupt_wait(int64_t tid) {(void)tid;}
static void futex_interrupt_signal(int sig, int64_t tid) {(void)sig; (void)tid;}
static uint64_t tkill_pending_locked(void) {return 0;}
static int take_tkill_locked(int signum) {(void)signum; return 0;}
static int sig_timer_peek_locked(int s, int64_t me, linux_siginfo_t *o) {(void)s;(void)me;(void)o;return 0;}
static int sig_info_peek_locked(int s, int64_t me, linux_siginfo_t *o) {(void)s;(void)me;(void)o;return 0;}
static int sig_timer_pop_locked(int s, int64_t me, linux_siginfo_t *o) {(void)s;(void)me;(void)o;return 0;}
static int sig_info_pop_locked(int s, int64_t me, linux_siginfo_t *o) {(void)s;(void)me;(void)o;return 0;}
static int sig_timer_count_for_sig_locked(int s) {(void)s; return 0;}
void signal_queue_directed(int,int64_t,int);
/* Exact production queue, counted observer and serialized cache functions. */
#include "notify-signals.inc"
static int hl_status_collect(int fd,int status) {assert(fd==-1);return status;}
static int hl_container_active(void) {return 0;}
static int32_t hl_container_vpid(void) {return 0;}
static int32_t hl_container_get_pgid(int32_t pid) {(void)pid; return -1;}
static int wc_hl_container_wait_child(int32_t w, int32_t t, int32_t *p, int32_t *s) {
    (void)w;(void)t;(void)p;(void)s; return -1;
}
static void proc_pending_retire_add_unlocked(int32_t vpid) {(void)vpid;}
static void proc_drain_local_subreaper_unlocked(void) {}
static int proc_adopt_unlocked(int target) {(void)target; return 0;}
static int proc_watch_adopted(int32_t c, const int32_t *d, pid_t *h, int *n) {
    (void)c;(void)d;(void)h;(void)n; return 1;
}
static void proc_wake_child_watch_unlocked(void) {}
static void proc_publish_exit_unlocked(proc_entry_t *p) {
    if (child_notice_count < PROC_TABLE_SIZE)
        child_notices[child_notice_count++] = (child_notice){p->guest_pid, p->exit_status};
    pthread_cond_broadcast(&pid_cond);
}
static int proc_ensure_child_watcher_unlocked(void) {
    if (child_watcher_started) return 0;
    pthread_t thr;
    if (pthread_create(&thr, NULL, proc_child_watch, NULL) != 0) return -1;
    pthread_detach(thr);
    child_watcher_started = 1;
    return 0;
}
#ifndef __APPLE__
#define EVFILT_PROC (-5)
#define EVFILT_READ (-1)
#define EV_ADD 0x0001
#define EV_ONESHOT 0x0010
#define EV_RECEIPT 0x0040
#define EV_ERROR 0x4000
#define NOTE_EXIT 0x80000000U
struct kevent {
    uintptr_t ident;
    int16_t filter;
    uint16_t flags;
    uint32_t fflags;
    intptr_t data;
    void *udata;
};
#define EV_SET(kevp, a, b, c, d, e, f) do { \
    (kevp)->ident = (a); (kevp)->filter = (b); (kevp)->flags = (c); \
    (kevp)->fflags = (d); (kevp)->data = (e); (kevp)->udata = (f); \
} while (0)
static int kevent(int kq, const struct kevent *ch, int nch,
                  struct kevent *ev, int nev, const struct timespec *to) {
    (void)kq;(void)ch;(void)nch;(void)ev;(void)nev;(void)to;
    return -1;
}
#endif
#include "notify-observer.inc"
#include "notify-register.inc"
static void wait_notice(void) {
    for(int i=0;i<2000;i++) {
        pthread_mutex_lock(&sig_lock);int ready=(sig_state.pending&sig_bit(LINUX_SIGCHLD))!=0;pthread_mutex_unlock(&sig_lock);
        if(ready)return;
        usleep(1000);
    }
    assert(!"child exit notification missing before wait syscall");
}
static void one_child(int value, int killed, int64_t guest_pid) {
    pid_t child=fork();assert(child>=0);
    if(!child) {
        volatile unsigned long spin=0;for(unsigned long i=0;i<20000000;i++)spin+=i;
        (void)spin;
        if(killed)raise(SIGTERM);
        _exit(value);
    }
    assert(!proc_register_child_status(child,guest_pid,-1));
    wait_notice();
    linux_siginfo_t info;signal_pending_info(LINUX_SIGCHLD,&info);
    int32_t status;memcpy(&status,info._pad,sizeof(status));
    assert(info.si_pid==guest_pid && info.si_uid==1000 && info.si_code==(killed?2:1) && status==(killed?SIGTERM:value));
    pthread_mutex_lock(&pid_lock);
    proc_entry_t *p=NULL;for(int i=0;i<PROC_TABLE_SIZE;i++)if(proc_table[i].active&&proc_table[i].guest_pid==guest_pid)p=&proc_table[i];
    assert(p && p->exited && p->status_fd==-1);
    assert(killed?WIFSIGNALED(p->exit_status)&&WTERMSIG(p->exit_status)==SIGTERM:WIFEXITED(p->exit_status)&&WEXITSTATUS(p->exit_status)==value);
    assert(p->usage.ru_utime.tv_sec || p->usage.ru_utime.tv_usec || p->usage.ru_stime.tv_sec || p->usage.ru_stime.tv_usec);
    /* Re-observation cannot enqueue another notification; identity remains
     * active until the actual guest wait consumes it. */
    unsigned before=child_notice_count;
    assert(proc_collect_status_unlocked(p,p->exit_status,&p->usage)==p->exit_status);
    assert(child_notice_count==before);
    p->active=0;pthread_mutex_unlock(&pid_lock);
    signal_consume(LINUX_SIGCHLD);usleep(30000);
    pthread_mutex_lock(&sig_lock);assert(!(sig_state.pending&sig_bit(LINUX_SIGCHLD)));pthread_mutex_unlock(&sig_lock);
}
int main(void) {
    alarm(10);
    one_child(42,0,701);assert(atomic_load(&notifications)==1);
    one_child(0,1,702);assert(atomic_load(&notifications)==2);
    signal_queue_child_exit(801,7<<8);signal_queue_child_exit(802,8<<8);
    linux_siginfo_t info;signal_pending_info(LINUX_SIGCHLD,&info);
    assert(info.si_pid==801 && atomic_load(&notifications)==3);
    signal_consume(LINUX_SIGCHLD);signal_queue_child_exit(802,8<<8);
    signal_pending_info(LINUX_SIGCHLD,&info);assert(info.si_pid==802 && atomic_load(&notifications)==4);
    puts("PASS actual child observer notifies before guest waits, caches status/rusage, preserves identity and child siginfo, and coalesces pending standard signals");
}
