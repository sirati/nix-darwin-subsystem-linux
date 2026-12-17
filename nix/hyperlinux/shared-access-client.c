/* Stock Linux syscall acceptance for the integrated Hyper Linux runtime.
 * No compositor, native service, frame copy or real GPU is required. */
#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <linux/futex.h>
#include <signal.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>

static void output_denied(void *map) {
    struct timeval *tv = map;
    errno=0; assert(syscall(SYS_gettimeofday,tv,NULL)==-1 && errno==EFAULT);
    int pair[2]; assert(!socketpair(AF_UNIX,SOCK_STREAM,0,pair));
    assert(write(pair[0],"x",1)==1);
    struct iovec iov={map,1};
    errno=0; assert(readv(pair[1],&iov,1)==-1 && errno==EFAULT);
    struct msghdr msg={.msg_iov=&iov,.msg_iovlen=1};
    errno=0; assert(recvmsg(pair[1],&msg,MSG_DONTWAIT)==-1 && errno==EFAULT);
    close(pair[0]);close(pair[1]);
}
static void guest_fault(int signal) {
    const char *message=signal==SIGBUS ? "GUEST_SIGBUS\n" : "GUEST_SIGSEGV\n";
    size_t length=signal==SIGBUS ? 13 : 14;
    ssize_t written=write(1,message,length);
    _exit(written==(ssize_t)length ? 0 : 98);
}
static volatile void *expected_fault;
static int expected_signal, expected_code;
static void checked_fault(int signal, siginfo_t *info, void *context) {
    (void)context;
    int ok=signal==expected_signal && info->si_code==expected_code && info->si_addr==expected_fault;
    const char *message=!ok ? "GUEST_FAULT_MISMATCH\n" : signal==SIGBUS ? "GUEST_SIGBUS\n" : "GUEST_SIGSEGV\n";
    ssize_t written=write(1,message,strlen(message));
    _exit(ok && written==(ssize_t)strlen(message) ? 0 : 97);
}
static void expect_fault(volatile void *address, int signal, int code) {
    expected_fault=address;expected_signal=signal;expected_code=code;
    struct sigaction action={.sa_sigaction=checked_fault,.sa_flags=SA_SIGINFO};
    sigemptyset(&action.sa_mask);assert(!sigaction(signal,&action,NULL));
}
/* O_RDONLY MAP_SHARED PROT_READ of a file with a path and no writable
 * descriptor in this process. Returns the read-only descriptor. */
static volatile uint32_t *readonly_view(char *path, int *ro) {
    int rw=mkstemp(path);assert(rw>=0);assert(!ftruncate(rw,16384));
    uint32_t value=0x11111111;assert(pwrite(rw,&value,4,0)==4);assert(!close(rw));
    *ro=open(path,O_RDONLY);assert(*ro>=0);
    volatile uint32_t *map=mmap(NULL,16384,PROT_READ,MAP_SHARED,*ro,0);
    assert(map!=MAP_FAILED);assert(map[0]==0x11111111);
    return map;
}
static void readonly_shared(void) {
    char path[]="/tmp/hl-ro-shared-XXXXXX";int ro;
    volatile uint32_t *map=readonly_view(path,&ro);
    /* Writes through another descriptor reach the mapped original pages. */
    int rw=open(path,O_RDWR);assert(rw>=0);
    uint32_t value=0x22222222;assert(pwrite(rw,&value,4,0)==4);assert(map[0]==0x22222222);
    value=0x33333333;assert(pwrite(rw,&value,4,16380)==4);assert(map[4095]==0x33333333);
    errno=0;assert(mprotect((void *)map,16384,PROT_READ|PROT_WRITE)==-1 && errno==EACCES);
    output_denied((void *)map);
    int pair[2];assert(!socketpair(AF_UNIX,SOCK_STREAM,0,pair));
    assert(write(pair[0],(void *)map,4)==4);
    uint32_t got=0;assert(read(pair[1],&got,4)==4 && got==0x22222222);
    close(pair[0]);close(pair[1]);
    /* A write-only descriptor gains no read access from borrowed authority. */
    int wronly=open(path,O_WRONLY);assert(wronly>=0);
    errno=0;assert(mmap(NULL,16384,PROT_READ,MAP_SHARED,wronly,0)==MAP_FAILED && errno==EACCES);
    assert(!close(wronly));
    assert(!munmap((void *)map,16384));
    /* The path is gone, but this process still holds write access. */
    assert(!unlink(path));
    map=mmap(NULL,16384,PROT_READ,MAP_SHARED,ro,0);assert(map!=MAP_FAILED);
    value=0x44444444;assert(pwrite(rw,&value,4,0)==4);assert(map[0]==0x44444444);
    /* A fork child keeps the admitted view after the parent's writable
     * descriptor closes; later writes still reach it. */
    int ready[2],done[2];assert(!pipe(ready));assert(!pipe(done));
    pid_t child=fork();assert(child>=0);
    if(!child) {
        char byte;close(ready[1]);close(done[0]);close(rw);
        if(read(ready[0],&byte,1)!=1 || map[0]!=0x55555555) _exit(31);
        _exit(write(done[1],"k",1)==1 ? 0 : 32);
    }
    close(ready[0]);close(done[1]);
    value=0x55555555;assert(pwrite(rw,&value,4,0)==4);assert(!close(rw));
    assert(write(ready[1],"g",1)==1);
    char ack;assert(read(done[0],&ack,1)==1);
    int wstatus;assert(waitpid(child,&wstatus,0)==child && WIFEXITED(wstatus) && !WEXITSTATUS(wstatus));
    close(ready[1]);close(done[0]);
    assert(!munmap((void *)map,16384));
    /* No path and no writable descriptor: HVF cannot admit the view. */
    errno=0;assert(mmap(NULL,16384,PROT_READ,MAP_SHARED,ro,0)==MAP_FAILED && errno==ENODEV);
    assert(!close(ro));
    /* A file this user cannot write is refused the same way. */
    char locked[]="/tmp/hl-ro-locked-XXXXXX";
    int fd=mkstemp(locked);assert(fd>=0);assert(!ftruncate(fd,16384));assert(!close(fd));
    assert(!chmod(locked,0444));
    errno=0;assert(open(locked,O_RDWR)==-1 && errno==EACCES);
    ro=open(locked,O_RDONLY);assert(ro>=0);
    errno=0;assert(mmap(NULL,16384,PROT_READ,MAP_SHARED,ro,0)==MAP_FAILED && errno==ENODEV);
    assert(!close(ro));assert(!unlink(locked));
    puts("shared-access-client: read-only shared reopen, holder, refusal and coherence passed");
}
int main(int argc,char **argv) {
    if(argc==2 && (!strcmp(argv[1],"--guest-readonly-write") ||
                   !strcmp(argv[1],"--guest-readonly-exec"))) {
        int execute=!strcmp(argv[1],"--guest-readonly-exec");
        char name[]="/tmp/hl-guest-access-XXXXXX";
        int fd=mkstemp(name);assert(fd>=0);assert(!unlink(name));
        assert(!ftruncate(fd,16384));
        /* AArch64 RET. The producer writes the original backing before the
         * consumer view becomes read-only. No copied or executable alias. */
        uint32_t ret=0xd65f03c0;
        assert(pwrite(fd,&ret,sizeof(ret),0)==sizeof(ret));
        void *p=mmap(NULL,16384,PROT_READ|PROT_WRITE,MAP_SHARED,fd,0);
        assert(p!=MAP_FAILED);assert(!mprotect(p,16384,PROT_READ));
        errno=0;assert(mprotect(p,16384,PROT_READ|PROT_EXEC)==-1 && errno==EACCES);
        struct sigaction action={.sa_handler=guest_fault};sigemptyset(&action.sa_mask);
        assert(!sigaction(SIGSEGV,&action,NULL));
        if(execute) ((void (*)(void))p)();
        else *(volatile uint32_t *)p=0;
        _exit(99);
    }
    if(argc==2 && !strcmp(argv[1],"--readonly-shared")) { readonly_shared(); return 0; }
    if(argc==2 && (!strcmp(argv[1],"--readonly-shared-write") ||
                   !strcmp(argv[1],"--readonly-shared-truncate"))) {
        char path[]="/tmp/hl-ro-fault-XXXXXX";int ro;
        volatile uint32_t *map=readonly_view(path,&ro);
        if(!strcmp(argv[1],"--readonly-shared-write")) {
            expect_fault(map,SIGSEGV,SEGV_ACCERR);
            map[0]=0;
        } else {
            int rw=open(path,O_RDWR);assert(rw>=0);assert(!ftruncate(rw,0));
            expect_fault(map,SIGBUS,BUS_ADRERR);
            (void)map[0];
        }
        _exit(99);
    }
    if(argc==2 && !strcmp(argv[1],"--guest-map-fault")) {
        char name[]="/tmp/hl-guest-fault-XXXXXX";int fd=mkstemp(name);assert(fd>=0);
        assert(!unlink(name));assert(!ftruncate(fd,16384));
        void *p=mmap(NULL,16384,PROT_READ|PROT_WRITE,MAP_SHARED,fd,0);assert(p!=MAP_FAILED);
        struct sigaction action={.sa_handler=guest_fault};sigemptyset(&action.sa_mask);
        assert(!sigaction(SIGBUS,&action,NULL));assert(!sigaction(SIGSEGV,&action,NULL));
        assert(!ftruncate(fd,0));
        (void)*(volatile uint32_t *)p;
        _exit(99);
    }
    assert(argc==1);
    char path[]="/tmp/hl-access-XXXXXX";
    int rw=mkstemp(path);assert(rw>=0);assert(!ftruncate(rw,16384));
    int ro=open(path,O_RDONLY);assert(ro>=0);assert(!unlink(path));
    void *map=mmap(NULL,16384,PROT_READ,MAP_SHARED,ro,0);assert(map!=MAP_FAILED);
    output_denied(map);assert(!munmap(map,16384));close(ro);
    map=mmap(NULL,16384,PROT_READ|PROT_WRITE,MAP_SHARED,rw,0);assert(map!=MAP_FAILED);
    assert(!mprotect(map,16384,PROT_READ));output_denied(map);
    assert(!mprotect(map,16384,PROT_NONE));output_denied(map);
    int pair[2];assert(!socketpair(AF_UNIX,SOCK_STREAM,0,pair));
    struct iovec iov={map,1};struct msghdr msg={.msg_iov=&iov,.msg_iovlen=1};
    errno=0;assert(writev(pair[0],&iov,1)==-1 && errno==EFAULT);
    errno=0;assert(sendmsg(pair[0],&msg,MSG_DONTWAIT)==-1 && errno==EFAULT);
    assert(!mprotect(map,16384,PROT_READ|PROT_WRITE));
    assert(!syscall(SYS_gettimeofday,map,NULL));
    assert(write(pair[0],"y",1)==1);assert(readv(pair[1],&iov,1)==1);
    assert(*(char *)map=='y');close(pair[0]);close(pair[1]);
    assert(!munmap(map,16384));
    map=mmap(NULL,16384,PROT_READ|PROT_WRITE,MAP_SHARED,rw,0);assert(map!=MAP_FAILED);
    *(uint32_t *)map=0;
    struct timespec timeout={0,0};errno=0;
    assert(syscall(SYS_futex,map,FUTEX_WAIT,0,&timeout,NULL,0)==-1 && errno==ETIMEDOUT);
    assert(!ftruncate(rw,0));output_denied(map);
    errno=0;assert(syscall(SYS_futex,map,FUTEX_WAIT,0,&timeout,NULL,0)==-1 && errno==EFAULT);
    errno=0;assert(syscall(SYS_futex,map,FUTEX_WAKE_OP,1,1,map,FUTEX_OP(FUTEX_OP_ADD,1,FUTEX_OP_CMP_EQ,0))==-1 && errno==EFAULT);
    errno=0;assert(syscall(SYS_futex,map,FUTEX_TRYLOCK_PI,0,NULL,NULL,0)==-1 && errno==EFAULT);
    errno=0;assert(syscall(SYS_futex,map,FUTEX_UNLOCK_PI,0,NULL,NULL,0)==-1 && errno==EFAULT);
    errno=0;assert(syscall(SYS_openat,AT_FDCWD,map,O_RDONLY,0)==-1 && errno==EFAULT);
    assert(!munmap(map,16384));close(rw);
    puts("shared-access-client: O_RDONLY, PROT_READ, PROT_NONE EFAULT and vectored/message/futex truncate direction passed");
}
